import Foundation

public struct HeaderField: Sendable {
    public let name: String
    public let value: String
}

/// Un passaggio tra server, dalla riga Received (in ordine cronologico: il primo è il mittente).
public struct ReceivedHop: Identifiable, Sendable {
    public let id: Int
    public let from: String?
    public let by: String?
    public let protocolName: String?
    public let ip: String?
    public let date: Date?
    public var delay: TimeInterval?

    /// ESMTPS/ESMTPSA/SMTPS/UTF8SMTPS o menzione di TLS: il passaggio era cifrato.
    public var isEncrypted: Bool {
        guard let name = protocolName?.uppercased() else { return false }
        return name.contains("SMTPS") || name.contains("TLS")
    }
}

public struct AuthVerdict: Sendable {
    public let method: String          // spf, dkim, dmarc, arc...
    public let result: String          // pass, fail, softfail, none...
    public let properties: [String: String]
}

public struct HeaderAnalysis: Sendable {
    public var fields: [HeaderField] = []
    public var hops: [ReceivedHop] = []
    public var verdicts: [AuthVerdict] = []
    public var authServer: String?
    public var dkimSignatures: [(domain: String, selector: String)] = []
    public var from: String?
    public var fromDomain: String?
    public var returnPathDomain: String?
    public var replyToDomain: String?
    public var subject: String?
    public var date: Date?
    public var messageID: String?
    public var totalTransit: TimeInterval?
    public var findings: [Finding] = []

    public func value(_ name: String) -> String? {
        fields.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    public func verdict(_ method: String) -> AuthVerdict? {
        verdicts.first { $0.method == method }
    }
}

public enum HeaderAnalyzer {
    // MARK: Lettura

    /// Separa le intestazioni dal corpo e "srotola" le righe ripiegate (RFC 5322 §2.2.3).
    public static func parseFields(_ raw: String) -> [HeaderField] {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var lines: [String] = []
        for line in normalized.components(separatedBy: "\n") {
            if line.trimmingCharacters(in: .whitespaces).isEmpty {
                if lines.isEmpty { continue }      // righe vuote iniziali (copia/incolla)
                break                              // fine delle intestazioni: inizia il corpo
            }
            if let first = line.first, first == " " || first == "\t", !lines.isEmpty {
                lines[lines.count - 1] += " " + line.trimmingCharacters(in: .whitespaces)
            } else {
                lines.append(line)
            }
        }
        return lines.compactMap { line in
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, !name.contains(" ") else { return nil }
            return HeaderField(name: name, value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces))
        }
    }

    static func firstGroup(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1, let range = Range(match.range(at: 1), in: text) else { return nil }
        return String(text[range])
    }

    /// Data RFC 5322, togliendo i commenti tipo "(PST)".
    public static func parseDate(_ text: String) -> Date? {
        var value = text.replacingOccurrences(of: #"\([^)]*\)"#, with: "", options: .regularExpression)
        value = value.replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespaces)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        for format in ["EEE, d MMM yyyy HH:mm:ss Z", "d MMM yyyy HH:mm:ss Z", "EEE, d MMM yyyy HH:mm:ss zzz",
                       "d MMM yyyy HH:mm:ss zzz", "EEE, d MMM yyyy HH:mm Z", "EEE, d MMM yy HH:mm:ss Z"] {
            formatter.dateFormat = format
            if let date = formatter.date(from: value) { return date }
        }
        return nil
    }

    static func parseHop(_ value: String, index: Int) -> ReceivedHop {
        let semicolon = value.lastIndex(of: ";")
        let body = semicolon.map { String(value[..<$0]) } ?? value
        let date = semicolon.flatMap { parseDate(String(value[value.index(after: $0)...])) }
        let ip = firstGroup(#"\[(?:IPv6:)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)\]"#, in: body)
        return ReceivedHop(id: index,
                           from: firstGroup(#"\bfrom\s+([^\s;()]+)"#, in: body),
                           by: firstGroup(#"\bby\s+([^\s;()]+)"#, in: body),
                           protocolName: firstGroup(#"\bwith\s+([A-Za-z0-9]+)"#, in: body),
                           ip: ip, date: date, delay: nil)
    }

    /// "mx.google.com; dkim=pass header.d=x.it; spf=pass (commento) smtp.mailfrom=a@x.it; dmarc=pass header.from=x.it"
    public static func parseAuthenticationResults(_ value: String) -> (server: String?, verdicts: [AuthVerdict]) {
        let cleaned = value.replacingOccurrences(of: #"\([^)]*\)"#, with: " ", options: .regularExpression)
        let parts = cleaned.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }
        guard let first = parts.first else { return (nil, []) }
        let server = first.split(separator: " ").first.map(String.init)
        var verdicts: [AuthVerdict] = []
        for part in parts.dropFirst() {
            let tokens = part.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let head = tokens.first, let equal = head.firstIndex(of: "=") else { continue }
            let method = head[..<equal].lowercased()
            let result = head[head.index(after: equal)...].lowercased()
            var properties: [String: String] = [:]
            for token in tokens.dropFirst() {
                let pair = token.split(separator: "=", maxSplits: 1).map(String.init)
                if pair.count == 2 { properties[pair[0].lowercased()] = pair[1] }
            }
            verdicts.append(AuthVerdict(method: method, result: result, properties: properties))
        }
        return (server, verdicts)
    }

    static func domain(ofAddress text: String?) -> String? {
        guard let text else { return nil }
        let address = firstGroup(#"<([^>]+)>"#, in: text) ?? text
        guard let at = address.lastIndex(of: "@") else { return nil }
        let domain = address[address.index(after: at)...]
            .trimmingCharacters(in: CharacterSet(charactersIn: " >\"'"))
            .lowercased()
        return domain.isEmpty ? nil : domain
    }

    /// Allineamento "relaxed" di DMARC: stesso dominio o uno sottodominio dell'altro.
    public static func aligned(_ a: String?, _ b: String?) -> Bool {
        guard let a, let b else { return false }
        return a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a)
    }

    // MARK: Analisi

    public static func analyze(_ raw: String) -> HeaderAnalysis {
        var analysis = HeaderAnalysis()
        analysis.fields = parseFields(raw)
        guard !analysis.fields.isEmpty else {
            analysis.findings = [Finding(.error, "Nessuna intestazione riconosciuta",
                                         "Incolla le intestazioni complete: in Mail è Vista › Messaggio › Tutte le intestazioni, in Outlook \"Visualizza origine\", in Gmail \"Mostra originale\".")]
            return analysis
        }
        var findings: [Finding] = []

        analysis.from = analysis.value("From")
        analysis.fromDomain = domain(ofAddress: analysis.from)
        analysis.returnPathDomain = domain(ofAddress: analysis.value("Return-Path"))
        analysis.replyToDomain = domain(ofAddress: analysis.value("Reply-To"))
        analysis.subject = analysis.value("Subject")
        analysis.messageID = analysis.value("Message-ID")
        analysis.date = analysis.value("Date").flatMap(parseDate)

        // Percorso: le Received si leggono dal basso verso l'alto.
        let received = analysis.fields.filter { $0.name.lowercased() == "received" }.map(\.value)
        var hops = received.reversed().enumerated().map { parseHop($0.element, index: $0.offset + 1) }
        for index in hops.indices.dropFirst() {
            if let current = hops[index].date, let previous = hops[index - 1].date {
                hops[index].delay = current.timeIntervalSince(previous)
            }
        }
        analysis.hops = hops
        let dated = hops.compactMap(\.date)
        if let first = analysis.date ?? dated.first, let last = dated.last {
            analysis.totalTransit = last.timeIntervalSince(first)
        }

        // Autenticazione: vale l'Authentication-Results più in alto (del server che ha consegnato).
        if let header = analysis.fields.first(where: { $0.name.lowercased() == "authentication-results" }) {
            let parsed = parseAuthenticationResults(header.value)
            analysis.authServer = parsed.server
            analysis.verdicts = parsed.verdicts
        }

        // Firme DKIM presenti nel messaggio
        for field in analysis.fields where field.name.lowercased() == "dkim-signature" {
            let tags = DKIMParser.parse(field.value)
            if let d = tags["d"], let s = tags["s"] {
                analysis.dkimSignatures.append((d.lowercased(), s))
            }
        }

        // --- Verdetti ---
        if analysis.verdicts.isEmpty {
            findings.append(Finding(.info, "Nessun Authentication-Results",
                                    "Il server che ha ricevuto il messaggio non ha registrato i controlli SPF/DKIM/DMARC (o le intestazioni sono incomplete)."))
        }
        if let dmarc = analysis.verdict("dmarc") {
            switch dmarc.result {
            case "pass": findings.append(Finding(.ok, "DMARC: pass", "Il mittente è autenticato e allineato al dominio del From."))
            case "fail": findings.append(Finding(.error, "DMARC: fail",
                                                 "Né SPF né DKIM sono allineati con il dominio del From: messaggio falsificato o configurazione errata del mittente."))
            case "none": findings.append(Finding(.warning, "DMARC: none", "Il dominio del mittente non pubblica DMARC."))
            default: findings.append(Finding(.warning, "DMARC: \(dmarc.result)"))
            }
        }
        if let spf = analysis.verdict("spf") {
            let mailFrom = spf.properties["smtp.mailfrom"].flatMap { Self.domain(ofAddress: $0) ?? $0 } ?? "?"
            switch spf.result {
            case "pass": findings.append(Finding(.ok, "SPF: pass (\(mailFrom))"))
            case "fail": findings.append(Finding(.error, "SPF: fail (\(mailFrom))", "Il server di invio non è autorizzato dal record SPF."))
            case "softfail": findings.append(Finding(.warning, "SPF: softfail (\(mailFrom))", "Server non autorizzato, ma il record usa ~all."))
            case "permerror", "temperror": findings.append(Finding(.warning, "SPF: \(spf.result) (\(mailFrom))",
                                                                    "Errore nel record SPF del mittente (spesso: più di 10 lookup)."))
            default: findings.append(Finding(.info, "SPF: \(spf.result) (\(mailFrom))"))
            }
        }
        let dkimVerdicts = analysis.verdicts.filter { $0.method == "dkim" }
        if dkimVerdicts.isEmpty, !analysis.verdicts.isEmpty {
            findings.append(Finding(.warning, "Nessun risultato DKIM", "Il messaggio non risulta firmato."))
        }
        for dkim in dkimVerdicts {
            let signer = dkim.properties["header.d"] ?? dkim.properties["header.i"].flatMap { Self.domain(ofAddress: $0) } ?? "?"
            switch dkim.result {
            case "pass": findings.append(Finding(.ok, "DKIM: pass (\(signer))"))
            case "fail": findings.append(Finding(.error, "DKIM: fail (\(signer))", "La firma non è valida: messaggio alterato o chiave errata."))
            default: findings.append(Finding(.info, "DKIM: \(dkim.result) (\(signer))"))
            }
        }

        // Allineamento (utile quando DMARC manca o fallisce)
        if analysis.verdict("dmarc")?.result != "pass", let fromDomain = analysis.fromDomain {
            let dkimAligned = dkimVerdicts.contains {
                $0.result == "pass" && aligned($0.properties["header.d"]?.lowercased(), fromDomain)
            }
            let spfDomain = analysis.verdict("spf")?.properties["smtp.mailfrom"].flatMap { Self.domain(ofAddress: $0) ?? $0.lowercased() }
            let spfAligned = analysis.verdict("spf")?.result == "pass" && aligned(spfDomain, fromDomain)
            if !dkimAligned && !spfAligned && !analysis.verdicts.isEmpty {
                findings.append(Finding(.warning, "Nessun meccanismo allineato con \(fromDomain)",
                                        "Per superare DMARC serve SPF o DKIM \"pass\" su un dominio uguale (o sottodominio) a quello del From.",
                                        fix: "Fai firmare DKIM al servizio di invio con il dominio \(fromDomain)."))
            }
        }

        // --- Segnali di phishing ---
        if let replyTo = analysis.replyToDomain, let fromDomain = analysis.fromDomain, !aligned(replyTo, fromDomain) {
            findings.append(Finding(.warning, "Reply-To verso un altro dominio (\(replyTo))",
                                    "Le risposte andranno a \(replyTo), non a \(fromDomain). Tipico del phishing e delle frodi \"del CEO\"; legittimo solo con alcuni servizi di newsletter o helpdesk."))
        }
        if let returnPath = analysis.returnPathDomain, let fromDomain = analysis.fromDomain, !aligned(returnPath, fromDomain) {
            findings.append(Finding(.info, "Return-Path su \(returnPath)",
                                    "Normale per newsletter e servizi di invio (gestiscono i rimbalzi), ma l'SPF non sarà allineato con \(fromDomain)."))
        }

        // --- Tempi ---
        for hop in hops {
            guard let delay = hop.delay else { continue }
            if delay < -120 {
                findings.append(Finding(.info, "Orologi non sincronizzati al passaggio \(hop.id)",
                                        "Ritardo negativo (\(formatDuration(delay))): uno dei server ha l'ora sbagliata."))
            } else if delay > 300 {
                findings.append(Finding(.warning, "Ritardo di \(formatDuration(delay)) al passaggio \(hop.id)",
                                        "Su \(hop.by ?? "?"): coda, greylisting, antispam lento o server sovraccarico."))
            }
        }
        if let total = analysis.totalTransit {
            findings.append(total > 900
                ? Finding(.warning, "Consegna lenta: \(formatDuration(total))")
                : Finding(.ok, "Tempo di consegna: \(formatDuration(max(0, total)))"))
        }
        let plain = hops.filter { $0.protocolName != nil && !$0.isEncrypted && !isLocal($0) }
        if !plain.isEmpty {
            findings.append(Finding(.info, "\(plain.count) passaggi senza TLS",
                                    "Passaggi \(plain.map { String($0.id) }.joined(separator: ", ")): il messaggio è transitato in chiaro."))
        }

        // --- Mittenti massivi (requisiti Gmail/Yahoo 2024) ---
        let isBulk = analysis.value("List-Unsubscribe") != nil || analysis.value("List-Id") != nil
            || analysis.value("Precedence")?.lowercased() == "bulk"
        if isBulk {
            if analysis.value("List-Unsubscribe-Post")?.lowercased().contains("one-click") == true {
                findings.append(Finding(.ok, "Disiscrizione con un clic (RFC 8058)"))
            } else {
                findings.append(Finding(.warning, "Manca la disiscrizione con un clic",
                                        "Gmail e Yahoo la richiedono a chi spedisce in volume.",
                                        fix: "List-Unsubscribe-Post: List-Unsubscribe=One-Click", reference: "RFC 8058"))
            }
        }
        if let spam = analysis.value("X-Spam-Status") ?? analysis.value("X-Spam-Score") ?? analysis.value("X-Spam-Flag") {
            findings.append(Finding(.info, "Valutazione antispam", spam))
        }
        if analysis.value("ARC-Seal") != nil {
            findings.append(Finding(.info, "Catena ARC presente",
                                    "Il messaggio è passato da un inoltro o una lista che ha conservato i risultati di autenticazione."))
        }

        analysis.findings = findings.sorted { $0.severity > $1.severity }
        return analysis
    }

    static func isLocal(_ hop: ReceivedHop) -> Bool {
        guard let ip = hop.ip else { return hop.from == nil }
        return ip.hasPrefix("127.") || ip == "::1" || IPv4Info.isPrivate(ip)
    }

    public static func formatDuration(_ seconds: TimeInterval) -> String {
        let value = Int(seconds.rounded())
        let sign = value < 0 ? "-" : ""
        let absolute = abs(value)
        if absolute < 60 { return "\(sign)\(absolute) s" }
        if absolute < 3600 { return "\(sign)\(absolute / 60) min \(absolute % 60) s" }
        return "\(sign)\(absolute / 3600) h \((absolute % 3600) / 60) min"
    }
}
