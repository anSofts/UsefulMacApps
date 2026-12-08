import Foundation

public struct AnalysisOptions: Sendable {
    public var dkimSelectors: [String] = []
    public var extraIPs: [String] = []
    public var checkCertificates = true
    public var checkBlacklists = true
    public init() {}
}

/// Orchestra tutti i controlli: quelli indipendenti in parallelo, poi quelli che dipendono
/// dai risultati dei primi (MX → MTA-STS, certificati, blacklist; DMARC → BIMI).
public final class DomainAnalyzer {
    public let resolver: Resolver
    let dns = DNSClient()

    public init(resolver: Resolver) {
        self.resolver = resolver
    }

    /// Accetta "esempio.it", "https://www.esempio.it/pagina", "mario@esempio.it".
    public static func normalize(_ input: String) -> String? {
        var text = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let at = text.lastIndex(of: "@") { text = String(text[text.index(after: at)...]) }
        if let scheme = text.range(of: "://") { text = String(text[scheme.upperBound...]) }
        if let slash = text.firstIndex(of: "/") { text = String(text[..<slash]) }
        if let colon = text.firstIndex(of: ":") { text = String(text[..<colon]) }
        while text.hasSuffix(".") { text.removeLast() }
        guard text.contains("."), text.count <= 253,
              text.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "." || $0 == "_") }),
              !text.split(separator: ".", omittingEmptySubsequences: false).contains(where: { $0.isEmpty || $0.count > 63 })
        else { return nil }
        return text
    }

    public func run(domain: String, options: AnalysisOptions,
                    onResult: @escaping @Sendable (CheckResult) -> Void) async -> DomainReport {
        self.dns.clearCache()
        let dns = self.dns
        let resolver = self.resolver

        // Fase 1: controlli indipendenti, in parallelo.
        async let dnsHealth = runBlocking { () -> CheckResult in
            let result = DNSHealthAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain)
            onResult(result)
            return result
        }
        async let mxPair = runBlocking { () -> (CheckResult, MXInfo) in
            let pair = MXAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain)
            onResult(pair.0)
            return pair
        }
        async let spf = runBlocking { () -> CheckResult in
            let result = SPFAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain)
            onResult(result)
            return result
        }
        async let dmarcPair = runBlocking { () -> (CheckResult, DMARCPolicy) in
            let pair = DMARCAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain)
            onResult(pair.0)
            return pair
        }
        async let dkim = runBlocking { () -> CheckResult in
            let result = DKIMAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain, extraSelectors: options.dkimSelectors)
            onResult(result)
            return result
        }

        async let registration = runRegistration(domain: domain, onResult: onResult)

        let (mxResult, mxInfo) = await mxPair
        let (dmarcResult, dmarcPolicy) = await dmarcPair

        // Fase 2: controlli che dipendono da MX e DMARC.
        async let transport = runTransport(domain: domain, mx: mxInfo, onResult: onResult)
        async let bimi = runBlocking { () -> CheckResult in
            let result = BIMIAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain, dmarc: dmarcPolicy)
            onResult(result)
            return result
        }
        async let certificates = runCertificates(domain: domain, mx: mxInfo, options: options, onResult: onResult)
        async let blacklist = runBlacklist(domain: domain, mx: mxInfo, options: options, onResult: onResult)

        let registrationResult = await registration
        let healthResult = await dnsHealth
        let spfResult = await spf
        let dkimResult = await dkim
        let transportResult = await transport
        let bimiResult = await bimi
        let certificateResult = await certificates
        let blacklistResult = await blacklist
        let all: [CheckResult?] = [registrationResult, healthResult, mxResult, spfResult, dkimResult, dmarcResult,
                                   transportResult, bimiResult, certificateResult, blacklistResult]
        var report = DomainReport(domain: domain, date: Date(), resolver: resolver, results: all.compactMap { $0 })
        report.dmarc = dmarcPolicy
        report.mx = mxInfo
        return report
    }

    private func runRegistration(domain: String,
                                 onResult: @escaping @Sendable (CheckResult) -> Void) async -> CheckResult {
        let result = await RegistrationAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain)
        onResult(result)
        return result
    }

    private func runTransport(domain: String, mx: MXInfo,
                              onResult: @escaping @Sendable (CheckResult) -> Void) async -> CheckResult {
        let result = await TransportAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain, mx: mx)
        onResult(result)
        return result
    }

    private func runCertificates(domain: String, mx: MXInfo, options: AnalysisOptions,
                                 onResult: @escaping @Sendable (CheckResult) -> Void) async -> CheckResult? {
        guard options.checkCertificates else { return nil }
        let result = await CertificateAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain, mx: mx)
        onResult(result)
        return result
    }

    private func runBlacklist(domain: String, mx: MXInfo, options: AnalysisOptions,
                              onResult: @escaping @Sendable (CheckResult) -> Void) async -> CheckResult? {
        guard options.checkBlacklists else { return nil }
        let dns = self.dns
        let resolver = self.resolver
        let result = await runBlocking {
            BlacklistAnalyzer(dns: dns, resolver: resolver).analyze(domain: domain, mx: mx, extraIPs: options.extraIPs)
        }
        onResult(result)
        return result
    }
}

public enum ReportExporter {
    /// Report in Markdown, comodo da allegare a un ticket o da mandare a un cliente.
    public static func markdown(_ report: DomainReport) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .long
        formatter.timeStyle = .short
        formatter.locale = Locale(identifier: "it_IT")

        var out = "# Analisi di \(report.domain)\n\n"
        out += "- **Data:** \(formatter.string(from: report.date))\n"
        out += "- **Resolver:** \(report.resolver.name) (\(report.resolver.address))\n"
        out += "- **Punteggio:** \(report.score)/100 (voto \(report.grade))\n\n"

        out += "## Riepilogo\n\n| Controllo | Esito | Dettaglio |\n|---|---|---|\n"
        for result in report.results {
            out += "| \(result.id.title) | \(result.severity.emoji) \(result.severity.label) | \(escape(result.summary)) |\n"
        }

        let advice = Advisor.advise(report)
        out += "\n## Piano d'azione\n\n**\(advice.headline)** — \(advice.message)\n\n"
        if advice.recommendations.isEmpty {
            out += "Nessun intervento necessario.\n"
        }
        for (index, item) in advice.recommendations.enumerated() {
            out += "\(index + 1). **\(item.title)** (\(item.priorityLabel), \(item.effort.label)"
            out += item.gain > 0 ? ", +\(item.gain) punti)\n" : ")\n"
            out += "   \(item.why)\n"
            for step in item.steps { out += "   - \(step.replacingOccurrences(of: "\n", with: " "))\n" }
        }

        for result in report.results {
            out += "\n## \(result.id.title)\n\n_\(result.summary)_\n\n"
            for finding in result.findings {
                out += "- \(finding.severity.emoji) **\(finding.title)**"
                if !finding.detail.isEmpty { out += " — \(finding.detail.replacingOccurrences(of: "\n", with: " "))" }
                if let reference = finding.reference { out += " _(\(reference))_" }
                out += "\n"
                if let fix = finding.fix { out += "\n  ```\n" + fix.split(separator: "\n").map { "  " + $0 }.joined(separator: "\n") + "\n  ```\n\n" }
            }
            if !result.records.isEmpty {
                out += "\n```\n" + result.records.joined(separator: "\n") + "\n```\n"
            }
        }
        out += "\n---\nGenerato con Mercurius.\n"
        return out
    }

    private static func escape(_ text: String) -> String { text.replacingOccurrences(of: "|", with: "\\|") }
}
