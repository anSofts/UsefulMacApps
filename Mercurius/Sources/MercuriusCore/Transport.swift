import Foundation

public struct MTASTSPolicy: Equatable, Sendable {
    public var version: String?
    public var mode: String?
    public var maxAge: Int?
    public var mx: [String] = []
}

public enum MTASTS {
    public static let maxAgeLimit = 31_557_600   // un anno (RFC 8461 §3.2)

    public static func parsePolicy(_ text: String) -> MTASTSPolicy {
        var policy = MTASTSPolicy()
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "version": policy.version = value
            case "mode": policy.mode = value.lowercased()
            case "max_age": policy.maxAge = Int(value)
            case "mx": policy.mx.append(value.lowercased())
            default: break
            }
        }
        return policy
    }

    /// "*.example.net" copre esattamente UN livello in più (RFC 8461 §4.1).
    public static func matches(host: String, pattern: String) -> Bool {
        var h = host.lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        var p = pattern.lowercased()
        if p.hasSuffix(".") { p.removeLast() }
        if p.hasPrefix("*.") {
            let suffix = String(p.dropFirst(1))   // ".example.net"
            guard h.hasSuffix(suffix) else { return false }
            let label = h.dropLast(suffix.count)
            return !label.isEmpty && !label.contains(".")
        }
        return h == p
    }

    /// Valore di un tag in record tipo "v=STSv1; id=2026110801".
    static func tag(_ name: String, in record: String) -> String? {
        for part in record.split(separator: ";") {
            let pair = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if pair.count == 2, pair[0].lowercased() == name { return pair[1] }
        }
        return nil
    }
}

/// Impedisce di seguire i redirect: per la policy MTA-STS sono vietati (RFC 8461 §3.3).
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

public final class TransportAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String, mx: MXInfo) async -> CheckResult {
        var findings: [Finding] = []
        var records: [String] = []
        let dns = self.dns
        let resolver = self.resolver

        let stsTXT = await runBlocking { dns.txt("_mta-sts.\(domain)", via: resolver).values }
            .filter { $0.lowercased().hasPrefix("v=stsv1") }
        let rptTXT = await runBlocking { dns.txt("_smtp._tls.\(domain)", via: resolver).values }
            .filter { $0.lowercased().hasPrefix("v=tlsrptv1") }

        for record in stsTXT { records.append("_mta-sts.\(domain).  TXT  \"\(record)\"") }
        for record in rptTXT { records.append("_smtp._tls.\(domain).  TXT  \"\(record)\"") }

        // --- MTA-STS ---
        let policyURL = URL(string: "https://mta-sts.\(domain)/.well-known/mta-sts.txt")!
        let fetched = await fetchPolicy(policyURL)
        var stsMode: String?

        if stsTXT.isEmpty && fetched.policy == nil {
            findings.append(Finding(.info, "MTA-STS non configurato",
                                    "MTA-STS obbliga i server mittenti a consegnare la posta solo via TLS con certificato valido, impedendo gli attacchi di downgrade.",
                                    fix: "_mta-sts.\(domain). TXT \"v=STSv1; id=\(Self.todayID())\"\n+ file https://mta-sts.\(domain)/.well-known/mta-sts.txt con:\nversion: STSv1\nmode: testing\nmx: \(mx.hosts.first?.name ?? "mail.\(domain)")\nmax_age: 86400",
                                    reference: "RFC 8461"))
        } else {
            if stsTXT.count > 1 {
                findings.append(Finding(.error, "Più record _mta-sts", "Deve essercene uno solo.", reference: "RFC 8461 §3.1"))
            }
            if stsTXT.isEmpty {
                findings.append(Finding(.warning, "Policy presente ma manca il record _mta-sts",
                                        "Senza il TXT i mittenti non scoprono la policy.",
                                        fix: "_mta-sts.\(domain). TXT \"v=STSv1; id=\(Self.todayID())\""))
            } else if let id = MTASTS.tag("id", in: stsTXT[0]) {
                let valid = !id.isEmpty && id.count <= 32 && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
                if !valid {
                    findings.append(Finding(.error, "id non valido: \(id)", "Da 1 a 32 caratteri alfanumerici.",
                                            reference: "RFC 8461 §3.1"))
                }
            } else {
                findings.append(Finding(.error, "Manca id nel record _mta-sts", reference: "RFC 8461 §3.1"))
            }

            if let error = fetched.error {
                findings.append(Finding(.error, "Policy MTA-STS non scaricabile", error,
                                        fix: "Pubblica il file su \(policyURL.absoluteString) con un certificato HTTPS valido per mta-sts.\(domain)."))
            } else if let policy = fetched.policy {
                records.append("— \(policyURL.absoluteString)")
                records += fetched.body.split(whereSeparator: \.isNewline).map { "    " + $0 }
                if let type = fetched.contentType, !type.lowercased().hasPrefix("text/plain") {
                    findings.append(Finding(.warning, "Content-Type \(type)", "La policy deve essere servita come text/plain.",
                                            reference: "RFC 8461 §3.2"))
                }
                analyzePolicy(policy, mx: mx, findings: &findings)
                stsMode = policy.mode
            }
        }

        // --- TLS-RPT ---
        if let record = rptTXT.first {
            let rua = MTASTS.tag("rua", in: record) ?? ""
            let destinations = rua.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            let valid = !destinations.isEmpty && destinations.allSatisfy {
                $0.lowercased().hasPrefix("mailto:") || $0.lowercased().hasPrefix("https:")
            }
            findings.append(valid
                ? Finding(.ok, "TLS-RPT attivo", rua, reference: "RFC 8460")
                : Finding(.error, "TLS-RPT: rua non valido", "Servono URI mailto: o https:.", reference: "RFC 8460"))
        } else {
            findings.append(Finding(stsMode == nil ? .info : .warning, "TLS-RPT non configurato",
                                    "Con TLS-RPT ricevi report quotidiani sui fallimenti TLS verso i tuoi MX: indispensabile prima di passare MTA-STS in enforce.",
                                    fix: "_smtp._tls.\(domain). TXT \"v=TLSRPTv1; rua=mailto:tlsrpt@\(domain)\"",
                                    reference: "RFC 8460"))
        }

        let summary: String
        switch stsMode {
        case "enforce"?: summary = "MTA-STS in enforce"
        case "testing"?: summary = "MTA-STS in testing"
        case "none"?: summary = "MTA-STS disattivato (mode: none)"
        default: summary = stsTXT.isEmpty ? "MTA-STS non configurato" : "MTA-STS incompleto"
        }
        return CheckResult(id: .transport, summary: summary, findings: findings, records: records)
    }

    private func analyzePolicy(_ policy: MTASTSPolicy, mx: MXInfo, findings: inout [Finding]) {
        if policy.version != "STSv1" {
            findings.append(Finding(.error, "version non valida: \(policy.version ?? "assente")", "Deve essere STSv1.",
                                    reference: "RFC 8461 §3.2"))
        }
        switch policy.mode {
        case "enforce"?:
            findings.append(Finding(.ok, "mode: enforce", "I mittenti compatibili consegnano solo via TLS verificato."))
        case "testing"?:
            findings.append(Finding(.info, "mode: testing",
                                    "Solo report, nessun blocco. Quando i report TLS-RPT sono puliti passa a enforce."))
        case "none"?:
            findings.append(Finding(.info, "mode: none", "La policy è disattivata."))
        default:
            findings.append(Finding(.error, "mode non valido: \(policy.mode ?? "assente")",
                                    "Valori ammessi: enforce, testing, none.", reference: "RFC 8461 §3.2"))
        }
        if let maxAge = policy.maxAge {
            if maxAge > MTASTS.maxAgeLimit {
                findings.append(Finding(.error, "max_age troppo alto (\(maxAge))", "Il massimo è 31557600 secondi (un anno).",
                                        reference: "RFC 8461 §3.2"))
            } else if policy.mode == "enforce", maxAge < 86_400 {
                findings.append(Finding(.warning, "max_age breve in enforce (\(maxAge) s)",
                                        "Con un valore basso la protezione decade presto: in enforce si usano settimane (es. 604800)."))
            }
        } else {
            findings.append(Finding(.error, "max_age assente o non numerico", reference: "RFC 8461 §3.2"))
        }

        guard policy.mode != "none" else { return }
        if policy.mx.isEmpty {
            findings.append(Finding(.error, "Nessuna riga mx nella policy", reference: "RFC 8461 §3.2"))
            return
        }
        for host in mx.hosts where !policy.mx.contains(where: { MTASTS.matches(host: host.name, pattern: $0) }) {
            if policy.mode == "enforce" {
                findings.append(Finding(.error, "MX \(host.name) non coperto dalla policy",
                                        "In enforce i mittenti compatibili RIFIUTANO di consegnare a questo MX: posta persa senza avvisi.",
                                        fix: "Aggiungi \"mx: \(host.name)\" alla policy e cambia l'id nel record _mta-sts."))
            } else {
                findings.append(Finding(.warning, "MX \(host.name) non coperto dalla policy",
                                        "Correggilo prima di passare a enforce.",
                                        fix: "Aggiungi \"mx: \(host.name)\" alla policy."))
            }
        }
    }

    private struct FetchResult {
        var policy: MTASTSPolicy?
        var body = ""
        var contentType: String?
        var error: String?
    }

    private func fetchPolicy(_ url: URL) async -> FetchResult {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
        request.setValue("Mercurius/1.0", forHTTPHeaderField: "User-Agent")
        do {
            let (data, response) = try await URLSession.shared.data(for: request, delegate: NoRedirectDelegate())
            guard let http = response as? HTTPURLResponse else {
                return FetchResult(error: "Risposta non HTTP")
            }
            guard http.statusCode == 200 else {
                let hint = (300..<400).contains(http.statusCode) ? " (i redirect non sono ammessi per la policy)" : ""
                return FetchResult(error: "Il server ha risposto HTTP \(http.statusCode)\(hint).")
            }
            let body = String(decoding: data, as: UTF8.self)
            return FetchResult(policy: MTASTS.parsePolicy(body), body: body,
                               contentType: http.value(forHTTPHeaderField: "Content-Type"))
        } catch {
            return FetchResult(error: error.localizedDescription)
        }
    }

    static func todayID() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        return formatter.string(from: Date()) + "01"
    }
}

/// BIMI: il logo del brand nelle caselle di posta (richiede DMARC in enforcement).
public final class BIMIAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String, dmarc: DMARCPolicy) -> CheckResult {
        let name = "default._bimi.\(domain)"
        let records = dns.txt(name, via: resolver).values.filter { $0.lowercased().hasPrefix("v=bimi1") }
        var findings: [Finding] = []

        guard let record = records.first else {
            var detail = "BIMI mostra il logo dell'azienda accanto ai messaggi in Gmail, Apple Mail e Yahoo. È opzionale."
            if !dmarc.isEnforced {
                detail += " Prerequisito: DMARC in quarantine o reject, al 100% e senza modalità test."
            }
            findings.append(Finding(.info, "BIMI non configurato", detail))
            return CheckResult(id: .bimi, summary: "Non configurato (opzionale)", findings: findings)
        }

        let logo = MTASTS.tag("l", in: record) ?? ""
        let authority = MTASTS.tag("a", in: record) ?? ""

        if !dmarc.isEnforced {
            findings.append(Finding(.error, "DMARC non è in enforcement",
                                    "BIMI viene ignorato se DMARC non è quarantine/reject al 100% (e senza t=y).",
                                    fix: "Porta DMARC almeno a p=quarantine."))
        }
        if logo.isEmpty {
            findings.append(Finding(.info, "Record BIMI di rinuncia (l vuoto)", "Il dominio dichiara di non voler mostrare un logo."))
        } else if !logo.lowercased().hasPrefix("https://") {
            findings.append(Finding(.error, "Il logo deve essere servito in HTTPS", logo))
        } else if !logo.lowercased().hasSuffix(".svg") {
            findings.append(Finding(.warning, "Il logo dovrebbe essere un file .svg (profilo SVG Tiny PS)", logo))
        } else {
            findings.append(Finding(.ok, "Logo: \(logo)"))
        }
        if authority.isEmpty, !logo.isEmpty {
            findings.append(Finding(.warning, "Nessun certificato VMC/CMC (tag a)",
                                    "Gmail e Apple Mail mostrano il logo solo con un certificato di marchio (VMC o CMC)."))
        } else if !authority.isEmpty {
            findings.append(Finding(.ok, "Certificato di marchio: \(authority)"))
        }

        return CheckResult(id: .bimi, summary: dmarc.isEnforced ? "BIMI configurato" : "BIMI senza prerequisiti",
                           findings: findings, records: ["\(name).  TXT  \"\(record)\""])
    }
}
