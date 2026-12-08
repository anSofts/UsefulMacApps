import Foundation

/// Una riga <record> di un report aggregato DMARC (RFC 7489 Appendice C / RFC 9990).
public struct DMARCReportRow: Sendable {
    public var sourceIP = ""
    public var count = 0
    public var disposition = ""
    public var dkimEvaluation = ""     // policy_evaluated/dkim: pass = DKIM allineato
    public var spfEvaluation = ""      // policy_evaluated/spf: pass = SPF allineato
    public var headerFrom = ""
    public var envelopeFrom = ""
    public var dkimDomains: [String] = []
    public var spfDomains: [String] = []

    public var dmarcPass: Bool { dkimEvaluation == "pass" || spfEvaluation == "pass" }
}

public struct DMARCReportFile: Sendable {
    public var organization = ""
    public var reportID = ""
    public var begin: Date?
    public var end: Date?
    public var policyDomain = ""
    public var policy = ""
    public var rows: [DMARCReportRow] = []
}

/// Parser tollerante: guarda il nome locale degli elementi, quindi funziona con o senza namespace.
final class DMARCReportXMLParser: NSObject, XMLParserDelegate {
    private var path: [String] = []
    private var text = ""
    private var report = DMARCReportFile()
    private var row: DMARCReportRow?
    private var authDomain = ""
    private var authResult = ""
    private var sawFeedback = false

    static func parse(_ data: Data) -> DMARCReportFile? {
        let delegate = DMARCReportXMLParser()
        let parser = XMLParser(data: data)
        parser.shouldProcessNamespaces = true
        parser.delegate = delegate
        guard parser.parse() || !delegate.report.rows.isEmpty, delegate.sawFeedback else { return nil }
        return delegate.report
    }

    private static func local(_ name: String) -> String {
        (name.split(separator: ":").last.map(String.init) ?? name).lowercased()
    }

    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
        let name = Self.local(elementName)
        path.append(name)
        text = ""
        switch name {
        case "feedback": sawFeedback = true
        case "record": row = DMARCReportRow()
        case "dkim", "spf":
            if path.contains("auth_results") { authDomain = ""; authResult = "" }
        default: break
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        let name = Self.local(elementName)
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parent = path.count >= 2 ? path[path.count - 2] : ""

        if path.contains("report_metadata") {
            switch name {
            case "org_name": report.organization = value
            case "report_id": report.reportID = value
            case "begin": report.begin = TimeInterval(value).map { Date(timeIntervalSince1970: $0) }
            case "end": report.end = TimeInterval(value).map { Date(timeIntervalSince1970: $0) }
            default: break
            }
        } else if parent == "policy_published" {
            if name == "domain" { report.policyDomain = value.lowercased() }
            if name == "p" { report.policy = value.lowercased() }
        } else if row != nil {
            if path.contains("auth_results") {
                switch name {
                case "domain": authDomain = value.lowercased()
                case "result": authResult = value.lowercased()
                case "dkim" where parent == "auth_results":
                    row?.dkimDomains.append("\(authDomain)=\(authResult)")
                case "spf" where parent == "auth_results":
                    row?.spfDomains.append("\(authDomain)=\(authResult)")
                default: break
                }
            } else {
                switch (parent, name) {
                case ("row", "source_ip"): row?.sourceIP = value
                case ("row", "count"): row?.count = Int(value) ?? 0
                case ("policy_evaluated", "disposition"): row?.disposition = value.lowercased()
                case ("policy_evaluated", "dkim"): row?.dkimEvaluation = value.lowercased()
                case ("policy_evaluated", "spf"): row?.spfEvaluation = value.lowercased()
                case ("identifiers", "header_from"): row?.headerFrom = value.lowercased()
                case ("identifiers", "envelope_from"): row?.envelopeFrom = value.lowercased()
                default: break
                }
            }
            if name == "record", let finished = row {
                report.rows.append(finished)
                row = nil
            }
        }
        path.removeLast()
        text = ""
    }
}

public enum DMARCReportLoader {
    /// Carica XML, .gz e .zip (riconosciuti anche dai "magic bytes", non solo dall'estensione).
    public static func load(_ urls: [URL]) -> (reports: [DMARCReportFile], errors: [String]) {
        var reports: [DMARCReportFile] = []
        var errors: [String] = []
        for url in urls {
            guard let data = try? Data(contentsOf: url) else {
                errors.append("\(url.lastPathComponent): impossibile leggere il file")
                continue
            }
            let documents: [Data]
            if data.starts(with: [0x1F, 0x8B]) {
                documents = run("/usr/bin/gunzip", ["-c", url.path]).map { [$0] } ?? []
            } else if data.starts(with: [0x50, 0x4B]) {
                documents = run("/usr/bin/unzip", ["-p", url.path]).map(splitConcatenated) ?? []
            } else {
                documents = [data]
            }
            let parsed = documents.compactMap(DMARCReportXMLParser.parse)
            if parsed.isEmpty {
                errors.append("\(url.lastPathComponent): non è un report DMARC aggregato")
            }
            reports += parsed
        }
        return (reports, errors)
    }

    private static func run(_ tool: String, _ arguments: [String]) -> Data? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return process.terminationStatus == 0 && !data.isEmpty ? data : nil
    }

    /// `unzip -p` concatena i file dell'archivio: li separiamo sulle dichiarazioni XML.
    static func splitConcatenated(_ data: Data) -> [Data] {
        let text = String(decoding: data, as: UTF8.self)
        let parts = text.components(separatedBy: "<?xml").filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if parts.count <= 1 { return [data] }
        return parts.map { Data(("<?xml" + $0).utf8) }
    }
}

/// Riepilogo per IP di origine.
public struct DMARCSource: Identifiable, Sendable {
    public var id: String { ip }
    public let ip: String
    public var messages = 0
    public var passing = 0
    public var dkimAligned = 0
    public var spfAligned = 0
    public var rejected = 0
    public var quarantined = 0
    public var headerFroms = Set<String>()
    public var reporters = Set<String>()
    public var reverseName: String?

    public var passRate: Double { messages == 0 ? 0 : Double(passing) / Double(messages) }
}

public struct DMARCAggregate: Sendable {
    public var reportCount = 0
    public var reporters = Set<String>()
    public var domains = Set<String>()
    public var policies = Set<String>()
    public var begin: Date?
    public var end: Date?
    public var totalMessages = 0
    public var passingMessages = 0
    public var sources: [DMARCSource] = []
    public var findings: [Finding] = []

    public var passRate: Double { totalMessages == 0 ? 0 : Double(passingMessages) / Double(totalMessages) }
}

public enum DMARCAggregator {
    public static func aggregate(_ reports: [DMARCReportFile]) -> DMARCAggregate {
        var result = DMARCAggregate()
        var byIP: [String: DMARCSource] = [:]
        result.reportCount = reports.count

        for report in reports {
            if !report.organization.isEmpty { result.reporters.insert(report.organization) }
            if !report.policyDomain.isEmpty { result.domains.insert(report.policyDomain) }
            if !report.policy.isEmpty { result.policies.insert(report.policy) }
            if let begin = report.begin { result.begin = min(result.begin ?? begin, begin) }
            if let end = report.end { result.end = max(result.end ?? end, end) }

            for row in report.rows where !row.sourceIP.isEmpty {
                var source = byIP[row.sourceIP] ?? DMARCSource(ip: row.sourceIP)
                source.messages += row.count
                if row.dmarcPass { source.passing += row.count }
                if row.dkimEvaluation == "pass" { source.dkimAligned += row.count }
                if row.spfEvaluation == "pass" { source.spfAligned += row.count }
                if row.disposition == "reject" { source.rejected += row.count }
                if row.disposition == "quarantine" { source.quarantined += row.count }
                if !row.headerFrom.isEmpty { source.headerFroms.insert(row.headerFrom) }
                if !report.organization.isEmpty { source.reporters.insert(report.organization) }
                byIP[row.sourceIP] = source

                result.totalMessages += row.count
                if row.dmarcPass { result.passingMessages += row.count }
            }
        }
        result.sources = byIP.values.sorted { $0.messages > $1.messages }
        result.findings = assess(result)
        return result
    }

    /// Il verdetto: si può stringere la policy? Chi va autorizzato?
    public static func assess(_ data: DMARCAggregate) -> [Finding] {
        var findings: [Finding] = []
        guard data.totalMessages > 0 else {
            return [Finding(.info, "Nessun messaggio nei report", "I report non contengono righe con traffico.")]
        }
        let percent = String(format: "%.1f%%", data.passRate * 100)
        let failingSources = data.sources.filter { $0.messages - $0.passing > 0 }
        let failingMessages = data.totalMessages - data.passingMessages
        let policy = data.policies.count == 1 ? data.policies.first! : data.policies.sorted().joined(separator: "/")

        if data.passRate >= 0.98 {
            findings.append(Finding(.ok, "\(percent) dei messaggi supera DMARC",
                                    "\(data.passingMessages) su \(data.totalMessages) messaggi, da \(data.sources.count) fonti."))
        } else if data.passRate >= 0.8 {
            findings.append(Finding(.warning, "\(percent) dei messaggi supera DMARC",
                                    "\(failingMessages) messaggi non autenticati: verifica le fonti qui sotto prima di stringere la policy."))
        } else {
            findings.append(Finding(.error, "Solo \(percent) dei messaggi supera DMARC",
                                    "Una parte importante della posta non è autenticata: alzare la policy ora farebbe perdere messaggi legittimi, oppure il dominio è sotto spoofing intenso."))
        }

        switch policy {
        case "none":
            if data.passRate >= 0.98 {
                findings.append(Finding(.ok, "Pronto per p=quarantine",
                                        "Quasi tutta la posta legittima è autenticata: puoi stringere la policy.",
                                        fix: "v=DMARC1; p=quarantine; rua=…   (poi, dopo qualche settimana pulita, p=reject)"))
            } else {
                findings.append(Finding(.info, "Resta su p=none per ora",
                                        "Prima autentica le fonti legittime elencate: altrimenti con quarantine/reject i loro messaggi finirebbero nello spam o verrebbero rifiutati."))
            }
        case "quarantine":
            if data.passRate >= 0.99 {
                findings.append(Finding(.ok, "Pronto per p=reject", fix: "v=DMARC1; p=reject; rua=…"))
            }
        default:
            break
        }

        for source in failingSources.prefix(10) {
            let failed = source.messages - source.passing
            let name = source.reverseName.map { " (\($0))" } ?? ""
            let blocked = source.rejected + source.quarantined
            var detail = "\(failed) messaggi non autenticati su \(source.messages)"
            if blocked > 0 { detail += ", di cui \(blocked) già bloccati dalla policy" }
            detail += ". Segnalato da: \(source.reporters.sorted().joined(separator: ", "))."
            let legit = source.passing > 0
            findings.append(Finding(legit ? .warning : .info, "Fonte \(source.ip)\(name)",
                                    detail + (legit
                                        ? " Invia anche posta autenticata: probabilmente è un servizio legittimo configurato a metà."
                                        : " Se la riconosci (gestionale, CRM, newsletter, stampante) va autorizzata; altrimenti è spoofing."),
                                    fix: legit ? "Attiva la firma DKIM con il tuo dominio su questo servizio." :
                                        "Se è legittima: aggiungila all'SPF (ip4:\(source.ip) o l'include del servizio) e configura DKIM."))
        }
        return findings
    }
}
