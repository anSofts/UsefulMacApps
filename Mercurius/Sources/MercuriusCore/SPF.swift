import Foundation

public struct SPFTerm: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case mechanism(String)   // all, include, a, mx, ptr, ip4, ip6, exists
        case modifier(String)    // redirect, exp, altri
    }
    public let kind: Kind
    public let qualifier: Character   // + - ~ ?  (solo per i meccanismi)
    public let value: String?
    public let raw: String
}

public struct SPFParseResult: Sendable {
    public var terms: [SPFTerm] = []
    public var errors: [String] = []
}

public enum SPFParser {
    static let mechanisms: Set<String> = ["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"]

    public static func spfRecords(in txts: [String]) -> [String] {
        txts.filter {
            let lower = $0.lowercased()
            return lower == "v=spf1" || lower.hasPrefix("v=spf1 ")
        }
    }

    public static func parse(_ record: String) -> SPFParseResult {
        var result = SPFParseResult()
        let tokens = record.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let first = tokens.first, first.lowercased() == "v=spf1" else {
            result.errors.append("Il record non inizia con v=spf1")
            return result
        }
        for token in tokens.dropFirst() {
            let equal = token.firstIndex(of: "=")
            let colon = token.firstIndex(of: ":")
            // È un modificatore se c'è un "=" prima di qualunque ":" (es. redirect=..., exp=...).
            if let equal, colon == nil || equal < colon! {
                let name = token[..<equal].lowercased()
                let value = String(token[token.index(after: equal)...])
                result.terms.append(SPFTerm(kind: .modifier(name), qualifier: "+", value: value, raw: token))
                continue
            }
            var body = Substring(token)
            var qualifier: Character = "+"
            if let firstChar = body.first, "+-~?".contains(firstChar) {
                qualifier = firstChar
                body = body.dropFirst()
            }
            let separator = body.firstIndex(where: { $0 == ":" || $0 == "/" })
            let name = String(separator.map { body[..<$0] } ?? body).lowercased()
            var value: String?
            if let separator, body[separator] == ":" {
                value = String(body[body.index(after: separator)...])
            } else if let separator {
                value = String(body[separator...])   // es. "a/24": tiene il prefisso CIDR
            }
            guard mechanisms.contains(name) else {
                result.errors.append("Meccanismo sconosciuto: \(token)")
                continue
            }
            if (name == "include" || name == "exists" || name == "ip4" || name == "ip6"), (value ?? "").isEmpty {
                result.errors.append("\(name) richiede un valore: \(token)")
                continue
            }
            result.terms.append(SPFTerm(kind: .mechanism(name), qualifier: qualifier, value: value, raw: token))
        }
        return result
    }
}

/// Analisi statica di SPF con risoluzione ricorsiva di include e redirect.
public final class SPFAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    private final class Context {
        var lookups = 0
        var voidLookups = 0
        var visited = Set<String>()
        var lines: [String] = []
        var findings: [Finding] = []
        var hasMacros = false
        var topAll: Character?
        var topHasRedirect = false
        var usesPtr = false
    }

    public func analyze(domain: String) -> CheckResult {
        let ctx = Context()
        let (txts, response) = dns.txt(domain, via: resolver)

        if response == nil {
            return CheckResult(id: .spf, summary: "Impossibile interrogare il DNS",
                               findings: [Finding(.error, "Il resolver non ha risposto", "Riprova o cambia resolver.")])
        }
        let records = SPFParser.spfRecords(in: txts)
        if records.isEmpty {
            return CheckResult(
                id: .spf, summary: "Nessun record SPF",
                findings: [Finding(.error, "Record SPF assente",
                                   "Senza SPF chiunque può spedire a nome del dominio e Gmail/Yahoo/Microsoft penalizzano i messaggi.",
                                   fix: "\(domain). TXT \"v=spf1 mx -all\"   ← adattalo ai servizi che spediscono per te",
                                   reference: "RFC 7208")])
        }
        if records.count > 1 {
            ctx.findings.append(Finding(.error, "Più record SPF (\(records.count))",
                                        "RFC 7208 §4.5: con più di un record il risultato è permerror e SPF fallisce sempre.",
                                        fix: "Unisci i record in uno solo.", reference: "RFC 7208 §4.5"))
        }

        evaluate(domain: domain, record: records[0], depth: 0, ctx: ctx)

        // Limite dei 10 lookup
        if ctx.lookups > 10 {
            ctx.findings.append(Finding(.error, "Troppi lookup DNS: \(ctx.lookups)/10",
                                        "Oltre 10 lookup (include, a, mx, ptr, exists, redirect, anche annidati) il risultato è permerror: SPF fallisce anche per i mittenti legittimi.",
                                        fix: "Rimuovi gli include inutilizzati, sostituisci a/mx con ip4/ip6, oppure usa un servizio di SPF flattening.",
                                        reference: "RFC 7208 §4.6.4"))
        } else if ctx.lookups >= 8 {
            ctx.findings.append(Finding(.warning, "Lookup DNS vicini al limite: \(ctx.lookups)/10",
                                        "Basta che un fornitore aggiunga un include al suo record e si supera il limite.",
                                        reference: "RFC 7208 §4.6.4"))
        } else {
            ctx.findings.append(Finding(.ok, "Lookup DNS: \(ctx.lookups)/10", reference: "RFC 7208 §4.6.4"))
        }
        if ctx.voidLookups > 2 {
            ctx.findings.append(Finding(.warning, "Lookup a vuoto: \(ctx.voidLookups) (massimo consigliato 2)",
                                        "Lookup che non restituiscono nulla: molti server oltre 2 restituiscono permerror.",
                                        reference: "RFC 7208 §4.6.4"))
        }
        if ctx.hasMacros {
            ctx.findings.append(Finding(.info, "Il record usa macro (%{…})",
                                        "Le macro dipendono dal singolo messaggio: il conteggio dei lookup è approssimato."))
        }
        if ctx.usesPtr {
            ctx.findings.append(Finding(.warning, "Uso del meccanismo ptr",
                                        "È sconsigliato dalla RFC: lento, poco affidabile e alcuni server lo ignorano.",
                                        fix: "Sostituiscilo con ip4/ip6 o include.", reference: "RFC 7208 §5.5"))
        }

        switch ctx.topAll {
        case "+"?:
            ctx.findings.append(Finding(.error, "+all: chiunque è autorizzato",
                                        "Equivale a non avere SPF, anzi peggio: autorizza esplicitamente tutto Internet.",
                                        fix: "Usa -all (o ~all durante la transizione)."))
        case "?"?:
            ctx.findings.append(Finding(.warning, "?all (neutral)", "Non dà alcuna indicazione ai server riceventi.",
                                        fix: "Usa -all o ~all."))
        case "~"?:
            ctx.findings.append(Finding(.ok, "~all (softfail)",
                                        "Va bene se DMARC è in quarantine/reject; -all è più rigoroso."))
        case "-"?:
            ctx.findings.append(Finding(.ok, "-all (fail): solo i mittenti elencati sono autorizzati"))
        default:
            if !ctx.topHasRedirect {
                ctx.findings.append(Finding(.warning, "Manca il meccanismo all",
                                            "Senza all né redirect il risultato predefinito è neutral.",
                                            fix: "Aggiungi -all alla fine del record."))
            }
        }

        let severity = ctx.findings.map(\.severity).max() ?? .ok
        let summary = severity >= .error ? "SPF presente ma con errori" : "SPF presente · \(ctx.lookups)/10 lookup"
        return CheckResult(id: .spf, summary: summary, findings: ctx.findings, records: ctx.lines)
    }

    private func evaluate(domain: String, record: String, depth: Int, ctx: Context) {
        let indent = String(repeating: "    ", count: depth)
        ctx.lines.append("\(indent)\(domain)")
        ctx.lines.append("\(indent)  \"\(record)\"")
        ctx.visited.insert(domain.lowercased())

        let parsed = SPFParser.parse(record)
        for error in parsed.errors {
            ctx.findings.append(Finding(.error, "Errore di sintassi in \(domain)", error, reference: "RFC 7208 §4.6"))
        }
        if record.contains("%{") { ctx.hasMacros = true }

        let hasAll = parsed.terms.contains { $0.kind == .mechanism("all") }

        for term in parsed.terms {
            guard ctx.lookups <= 30 else { return }   // freno di sicurezza su record patologici
            switch term.kind {
            case .mechanism(let name):
                switch name {
                case "all":
                    if depth == 0 { ctx.topAll = term.qualifier }
                case "include":
                    ctx.lookups += 1
                    let target = term.value ?? ""
                    ctx.lines.append("\(indent)  ├ include:\(target)  (+1 → \(ctx.lookups))")
                    follow(target, from: domain, label: "include", depth: depth, ctx: ctx)
                case "a", "mx", "exists", "ptr":
                    ctx.lookups += 1
                    ctx.lines.append("\(indent)  ├ \(term.raw)  (+1 → \(ctx.lookups))")
                    if name == "ptr" { ctx.usesPtr = true }
                    checkVoid(term: term, name: name, domain: domain, ctx: ctx)
                default:
                    break   // ip4/ip6: nessun lookup
                }
            case .modifier(let name):
                guard name == "redirect" else { continue }
                if hasAll {
                    ctx.findings.append(Finding(.info, "redirect ignorato in \(domain)",
                                                "Con il meccanismo all presente, redirect non viene mai applicato.",
                                                reference: "RFC 7208 §6.1"))
                    continue
                }
                if depth == 0 { ctx.topHasRedirect = true }
                ctx.lookups += 1
                let target = term.value ?? ""
                ctx.lines.append("\(indent)  ├ redirect=\(target)  (+1 → \(ctx.lookups))")
                follow(target, from: domain, label: "redirect", depth: depth, ctx: ctx)
            }
        }
    }

    private func follow(_ target: String, from domain: String, label: String, depth: Int, ctx: Context) {
        let key = target.lowercased()
        if target.contains("%{") { return }
        if ctx.visited.contains(key) {
            ctx.findings.append(Finding(.error, "Ciclo SPF: \(domain) → \(target)",
                                        "Un include/redirect punta a un dominio già visitato.", reference: "RFC 7208 §5.2"))
            return
        }
        guard depth < 10 else { return }
        let (txts, response) = dns.txt(target, via: resolver)
        let records = SPFParser.spfRecords(in: txts)
        if records.isEmpty {
            if response?.isNXDomain == true || txts.isEmpty { ctx.voidLookups += 1 }
            ctx.findings.append(Finding(.error, "\(label):\(target) non ha un record SPF",
                                        "Il dominio incluso non pubblica SPF: il risultato è permerror.",
                                        fix: "Verifica il nome con il fornitore o rimuovi l'\(label).",
                                        reference: "RFC 7208 §5.2"))
            return
        }
        evaluate(domain: target, record: records[0], depth: depth + 1, ctx: ctx)
    }

    private func checkVoid(term: SPFTerm, name: String, domain: String, ctx: Context) {
        guard name != "ptr" else { return }
        var target = domain
        if let value = term.value, !value.hasPrefix("/") {
            target = value.split(separator: "/").first.map(String.init) ?? domain
        }
        if target.contains("%{") { return }
        switch name {
        case "mx":
            let response = try? dns.query(target, .mx, server: resolver)
            let hosts = response?.records(.mx) ?? []
            if hosts.isEmpty { ctx.voidLookups += 1 }
            if hosts.count > 10 {
                ctx.findings.append(Finding(.error, "mx di \(target) ha \(hosts.count) host (max 10)",
                                            reference: "RFC 7208 §4.6.4"))
            }
        case "a", "exists":
            let v4 = dns.addresses(target, via: resolver)
            let v6 = name == "a" ? dns.ipv6Addresses(target, via: resolver) : []
            if v4.isEmpty && v6.isEmpty { ctx.voidLookups += 1 }
        default:
            break
        }
    }
}
