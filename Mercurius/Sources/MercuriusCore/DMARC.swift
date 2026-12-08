import Foundation

/// Riepilogo della policy DMARC, usato anche dal controllo BIMI.
public struct DMARCPolicy: Sendable {
    public var policy: String?        // none | quarantine | reject
    public var testing = false        // t=y (RFC 9989)
    public var pct: Int?              // tag storico (rimosso da RFC 9989)
    public var inheritedFrom: String?

    /// BIMI richiede enforcement pieno.
    public var isEnforced: Bool {
        (policy == "quarantine" || policy == "reject") && !testing && (pct ?? 100) == 100
    }
}

public enum DMARCParser {
    /// Restituisce i tag (chiavi minuscole, valori ripuliti) oppure nil se non è un record DMARC.
    public static func parse(_ record: String) -> [String: String]? {
        let parts = record.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard let first = parts.first else { return nil }
        let firstPair = first.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        guard firstPair.count == 2, firstPair[0].lowercased() == "v", firstPair[1].uppercased() == "DMARC1" else { return nil }
        var tags: [String: String] = [:]
        for part in parts {
            let pair = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard pair.count == 2 else { continue }
            tags[pair[0].lowercased()] = pair[1]
        }
        return tags
    }

    public static func isDMARC(_ record: String) -> Bool { parse(record) != nil }

    /// Estrae i domini dagli URI mailto: di rua/ruf.
    public static func reportDomains(_ value: String) -> [String] {
        value.split(separator: ",").compactMap { uri in
            let trimmed = uri.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix("mailto:"), let at = trimmed.lastIndex(of: "@") else { return nil }
            var domain = String(trimmed[trimmed.index(after: at)...])
            if let bang = domain.firstIndex(of: "!") { domain = String(domain[..<bang]) }   // limite di dimensione "!10m"
            return domain.lowercased()
        }
    }
}

public final class DMARCAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    static let known: Set<String> = ["v", "p", "sp", "np", "t", "psd", "rua", "ruf", "adkim", "aspf", "fo", "pct", "rf", "ri"]

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String) -> (CheckResult, DMARCPolicy) {
        var findings: [Finding] = []
        var records: [String] = []
        var policy = DMARCPolicy()

        let ownName = "_dmarc.\(domain)"
        let (txts, response) = dns.txt(ownName, via: resolver)
        guard response != nil else {
            return (CheckResult(id: .dmarc, summary: "Impossibile interrogare il DNS",
                                findings: [Finding(.error, "Il resolver non ha risposto")]), policy)
        }
        var dmarc = txts.filter(DMARCParser.isDMARC)
        var source = ownName

        // Nessun record proprio: cerca quello di un dominio superiore (tree walk, RFC 9989 §4.10).
        if dmarc.isEmpty {
            var labels = domain.split(separator: ".").map(String.init)
            while labels.count > 2 {
                labels.removeFirst()
                let parent = labels.joined(separator: ".")
                let found = dns.txt("_dmarc.\(parent)", via: resolver).values.filter(DMARCParser.isDMARC)
                if !found.isEmpty {
                    dmarc = found
                    source = "_dmarc.\(parent)"
                    policy.inheritedFrom = parent
                    break
                }
            }
        }

        if dmarc.isEmpty {
            findings.append(Finding(.error, "Record DMARC assente",
                                    "Senza DMARC i destinatari non sanno cosa fare con i messaggi falsificati, e dal 2024 Gmail e Yahoo lo richiedono a chi spedisce in volume.",
                                    fix: "_dmarc.\(domain). TXT \"v=DMARC1; p=none; rua=mailto:dmarc@\(domain)\"   ← parti da p=none e leggi i report",
                                    reference: "RFC 9989"))
            return (CheckResult(id: .dmarc, summary: "Nessun record DMARC", findings: findings), policy)
        }

        records.append("\(source).  TXT  \"\(dmarc[0])\"")
        if dmarc.count > 1 {
            findings.append(Finding(.error, "Più record DMARC (\(dmarc.count))",
                                    "Con più record i destinatari ignorano DMARC.", fix: "Lasciane uno solo.",
                                    reference: "RFC 9989"))
        }
        guard let tags = DMARCParser.parse(dmarc[0]) else {
            return (CheckResult(id: .dmarc, summary: "Record non valido", findings: findings, records: records), policy)
        }

        if let parent = policy.inheritedFrom {
            let effective = tags["sp"] ?? tags["p"] ?? "?"
            findings.append(Finding(.info, "Policy ereditata da \(parent)",
                                    "\(domain) non ha un record proprio: per i sottodomini vale sp (qui: \(effective))."))
        }

        // p
        let p = tags["p"]?.lowercased()
        policy.policy = p
        switch p {
        case "reject"?:
            findings.append(Finding(.ok, "p=reject: i messaggi falsificati vengono rifiutati"))
        case "quarantine"?:
            findings.append(Finding(.ok, "p=quarantine: i messaggi falsificati finiscono nello spam",
                                    "Quando i report sono puliti, il passo successivo è p=reject."))
        case "none"?:
            findings.append(Finding(.warning, "p=none: solo monitoraggio",
                                    "I messaggi falsificati vengono comunque consegnati. Va bene per iniziare, non come stato finale.",
                                    fix: "Dopo qualche settimana di report puliti passa a p=quarantine, poi a p=reject."))
        case nil:
            findings.append(Finding(.error, "Manca il tag p", "La policy principale è obbligatoria.", reference: "RFC 9989"))
        default:
            findings.append(Finding(.error, "Valore di p non valido: \(p ?? "")", "Valori ammessi: none, quarantine, reject."))
        }

        // sp e np (np introdotto da RFC 9989)
        let strength = ["none": 0, "quarantine": 1, "reject": 2]
        if let sp = tags["sp"]?.lowercased(), let spLevel = strength[sp], let pLevel = strength[p ?? ""], spLevel < pLevel {
            findings.append(Finding(.warning, "sp=\(sp) è più debole di p=\(p ?? "")",
                                    "I sottodomini sono protetti meno del dominio principale: è lì che spesso si fa spoofing."))
        }
        if tags["np"] == nil, p == "quarantine" || p == "reject" {
            findings.append(Finding(.info, "Puoi aggiungere np=reject",
                                    "np (RFC 9989) blocca i sottodomini inesistenti inventati dagli spoofer.",
                                    fix: "Aggiungi \"np=reject\" al record.", reference: "RFC 9989"))
        }

        // t=y (modalità test, RFC 9989)
        if tags["t"]?.lowercased() == "y" {
            policy.testing = true
            findings.append(Finding(.warning, "t=y: policy in modalità test",
                                    "I destinatari applicano la policy in forma attenuata. Toglilo quando hai finito il rodaggio.",
                                    reference: "RFC 9989"))
        }

        // Tag rimossi da RFC 9989
        if let pctText = tags["pct"] {
            let pct = Int(pctText) ?? 100
            policy.pct = pct
            if pct < 100 {
                findings.append(Finding(.warning, "pct=\(pct): tag rimosso da DMARCbis",
                                        "RFC 9989 (maggio 2026) ha eliminato pct: i destinatari aggiornati lo ignorano e applicano la policy al 100%.",
                                        fix: "Per un rodaggio usa t=y al posto di pct.", reference: "RFC 9989"))
            } else {
                findings.append(Finding(.info, "pct è obsoleto", "Con pct=100 non cambia nulla, ma puoi rimuoverlo.",
                                        reference: "RFC 9989"))
            }
        }
        for obsolete in ["rf", "ri"] where tags[obsolete] != nil {
            findings.append(Finding(.info, "\(obsolete) è obsoleto", "Rimosso da RFC 9989: i destinatari lo ignorano.",
                                    reference: "RFC 9989"))
        }

        // Report
        if let rua = tags["rua"] {
            findings.append(Finding(.ok, "Report aggregati attivi (rua)", rua))
            checkExternalReports(domain: domain, uris: rua, tag: "rua", findings: &findings)
        } else {
            findings.append(Finding(.warning, "Nessun indirizzo rua",
                                    "Senza report aggregati non sai chi spedisce a nome del dominio, né se puoi passare a reject in sicurezza.",
                                    fix: "Aggiungi \"rua=mailto:dmarc@\(domain)\" (o l'indirizzo di un servizio di analisi report)."))
        }
        if let ruf = tags["ruf"] {
            checkExternalReports(domain: domain, uris: ruf, tag: "ruf", findings: &findings)
        }

        // Allineamento
        let adkim = tags["adkim"]?.lowercased() == "s" ? "strict" : "relaxed"
        let aspf = tags["aspf"]?.lowercased() == "s" ? "strict" : "relaxed"
        findings.append(Finding(.info, "Allineamento: DKIM \(adkim), SPF \(aspf)"))

        let unknown = tags.keys.filter { !Self.known.contains($0) }.sorted()
        if !unknown.isEmpty {
            findings.append(Finding(.warning, "Tag sconosciuti: \(unknown.joined(separator: ", "))",
                                    "Probabile refuso: i destinatari li ignorano."))
        }

        let summary = "p=\(p ?? "?")" + (policy.testing ? " (test)" : "") + (policy.inheritedFrom != nil ? " · ereditato" : "")
        return (CheckResult(id: .dmarc, summary: summary, findings: findings, records: records), policy)
    }

    /// Se i report vanno a un altro dominio, quel dominio deve autorizzarlo con
    /// <dominio>._report._dmarc.<destinatario>  TXT "v=DMARC1".
    private func checkExternalReports(domain: String, uris: String, tag: String, findings: inout [Finding]) {
        let target = domain.lowercased()
        for reportDomain in Set(DMARCParser.reportDomains(uris)) {
            let isSame = reportDomain == target || reportDomain.hasSuffix("." + target) || target.hasSuffix("." + reportDomain)
            guard !isSame else { continue }
            let name = "\(target)._report._dmarc.\(reportDomain)"
            let authorized = dns.txt(name, via: resolver).values.contains { $0.lowercased().hasPrefix("v=dmarc1") }
            if authorized {
                findings.append(Finding(.ok, "\(reportDomain) è autorizzato a ricevere i report \(tag)"))
            } else {
                findings.append(Finding(.warning, "\(reportDomain) non autorizza i report \(tag)",
                                        "Manca il record di autorizzazione esterna: molti destinatari non invieranno i report.",
                                        fix: "\(name). TXT \"v=DMARC1\"   ← va pubblicato da chi gestisce \(reportDomain)",
                                        reference: "RFC 9990"))
            }
        }
    }
}
