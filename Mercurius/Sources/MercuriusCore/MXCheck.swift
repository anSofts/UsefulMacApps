import Foundation

public struct MXHost: Sendable {
    public let preference: UInt16
    public let name: String
    public var ipv4: [String] = []
    public var ipv6: [String] = []
}

public struct MXInfo: Sendable {
    public var hosts: [MXHost] = []
    public var provider: String?
    /// Provider con infrastruttura condivisa: la blacklist dei loro MX non dice nulla su di te.
    public var isLargeProvider = false
    public var isNullMX = false

    public var allIPv4: [String] { uniqued(hosts.flatMap(\.ipv4)) }
}

enum MailProviders {
    static let known: [(suffix: String, name: String, large: Bool)] = [
        ("google.com", "Google Workspace", true),
        ("googlemail.com", "Google Workspace", true),
        ("mail.protection.outlook.com", "Microsoft 365", true),
        ("outlook.com", "Microsoft 365 / Outlook", true),
        ("icloud.com", "iCloud Mail", true),
        ("zoho.eu", "Zoho Mail", true),
        ("zoho.com", "Zoho Mail", true),
        ("protonmail.ch", "Proton Mail", true),
        ("messagingengine.com", "Fastmail", true),
        ("pphosted.com", "Proofpoint", true),
        ("mimecast.com", "Mimecast", true),
        ("barracudanetworks.com", "Barracuda", true),
        ("aruba.it", "Aruba", true),
        ("register.it", "Register.it", true),
        ("ovh.net", "OVHcloud", true),
        ("secureserver.net", "GoDaddy", true),
        ("serverdata.net", "Intermedia", true)
    ]

    static func detect(_ hosts: [String]) -> (name: String, large: Bool)? {
        for host in hosts {
            let lower = host.lowercased()
            if let match = known.first(where: { lower == $0.suffix || lower.hasSuffix("." + $0.suffix) }) {
                return (match.name, match.large)
            }
        }
        return nil
    }
}

enum IPv4Info {
    static func octets(_ ip: String) -> [Int]? {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        return parts.count == 4 ? parts : nil
    }

    static func isPrivate(_ ip: String) -> Bool {
        guard let o = octets(ip) else { return false }
        return o[0] == 10 || o[0] == 127 || (o[0] == 172 && (16...31).contains(o[1]))
            || (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64...127).contains(o[1]))
    }

    static func prefix24(_ ip: String) -> String {
        guard let o = octets(ip) else { return ip }
        return "\(o[0]).\(o[1]).\(o[2])"
    }
}

public final class MXAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String) -> (CheckResult, MXInfo) {
        var info = MXInfo()
        var findings: [Finding] = []
        var records: [String] = []

        guard let response = try? dns.query(domain, .mx, server: resolver) else {
            return (CheckResult(id: .mx, summary: "Impossibile interrogare il DNS",
                                findings: [Finding(.error, "Il resolver non ha risposto")]), info)
        }
        if response.isNXDomain {
            return (CheckResult(id: .mx, summary: "Dominio inesistente",
                                findings: [Finding(.error, "Il dominio non esiste (NXDOMAIN)",
                                                   "Controlla di averlo scritto correttamente.")]), info)
        }

        let mx = response.records(.mx).sorted { ($0.preference ?? 0) < ($1.preference ?? 0) }

        // Null MX (RFC 7505): "0 ." = il dominio non riceve posta.
        if mx.count == 1, (mx[0].target ?? "").isEmpty {
            info.isNullMX = true
            return (CheckResult(id: .mx, summary: "Null MX: il dominio non riceve posta",
                                findings: [Finding(.info, "Null MX (RFC 7505)",
                                                   "Il dominio dichiara esplicitamente di non accettare email. Corretto per domini che non usano la posta.",
                                                   reference: "RFC 7505")],
                                records: [mx[0].digLine]), info)
        }

        if mx.isEmpty {
            let fallback = dns.addresses(domain, via: resolver)
            findings.append(Finding(fallback.isEmpty ? .error : .warning, "Nessun record MX",
                                    fallback.isEmpty
                                        ? "Il dominio non può ricevere posta."
                                        : "I mittenti useranno il record A (\(fallback.joined(separator: ", "))) come ripiego implicito: funziona, ma è una configurazione fragile.",
                                    fix: "Pubblica un MX esplicito, oppure \"\(domain). MX 0 .\" se il dominio non usa la posta.",
                                    reference: "RFC 5321 §5.1"))
            return (CheckResult(id: .mx, summary: "Nessun MX", findings: findings), info)
        }

        let collected = LockedArray<(index: Int, host: MXHost, findings: [Finding], lines: [String])>()
        let client = self.dns
        let server = self.resolver

        DispatchQueue.concurrentPerform(iterations: mx.count) { index in
            let record = mx[index]
            let name = record.target ?? ""
            var host = MXHost(preference: record.preference ?? 0, name: name)
            var local: [Finding] = []
            var lines = ["\(record.preference ?? 0)  \(name)"]

            if Resolver.isIPv4(name) {
                local.append(Finding(.error, "MX \(name) è un indirizzo IP",
                                     "Un MX deve contenere un nome host, non un IP.", reference: "RFC 5321 §5.1"))
            }
            let aResponse = try? client.query(name, .a, server: server)
            if aResponse?.records(.cname).isEmpty == false {
                local.append(Finding(.warning, "MX \(name) punta a un CNAME",
                                     "La RFC vieta che un MX punti a un alias: alcuni server rifiutano la consegna.",
                                     reference: "RFC 2181 §10.3"))
            }
            host.ipv4 = aResponse?.records(.a).map(\.value) ?? []
            host.ipv6 = client.ipv6Addresses(name, via: server)

            if host.ipv4.isEmpty && host.ipv6.isEmpty {
                local.append(Finding(.error, "MX \(name) non si risolve",
                                     "Il nome host non ha record A né AAAA: la posta verso questo MX fallisce."))
            }
            for ip in host.ipv4 {
                if IPv4Info.isPrivate(ip) {
                    local.append(Finding(.error, "MX \(name) → IP privato \(ip)",
                                         "Un MX pubblico non può avere un indirizzo privato: da Internet non è raggiungibile."))
                }
                let ptrs = client.ptr(ip, via: server)
                if let ptrName = ptrs.first {
                    let forward = client.addresses(ptrName, via: server)
                    let confirmed = forward.contains(ip)
                    lines.append("    \(ip)  PTR \(ptrName)\(confirmed ? "  ✓ confermato" : "  ✗ non torna all'IP")")
                    if !confirmed {
                        local.append(Finding(.warning, "Reverse DNS di \(ip) non confermato",
                                             "Il PTR (\(ptrName)) non risolve di nuovo verso \(ip): alcuni server lo considerano sospetto (FCrDNS)."))
                    }
                } else {
                    lines.append("    \(ip)  PTR —")
                    local.append(Finding(.warning, "\(ip) senza reverse DNS (PTR)",
                                         "Se questo server spedisce anche posta, molti destinatari la rifiuteranno.",
                                         fix: "Chiedi al provider della connettività di impostare il PTR di \(ip) su \(name)."))
                }
            }
            for ip in host.ipv6 { lines.append("    \(ip)") }

            collected.append((index, host, local, lines))
        }

        let ordered = collected.all.sorted { $0.index < $1.index }   // mantiene l'ordine per priorità
        info.hosts = ordered.map { $0.host }
        findings += ordered.flatMap { $0.findings }
        records = ordered.flatMap { $0.lines }

        if let provider = MailProviders.detect(info.hosts.map(\.name)) {
            info.provider = provider.name
            info.isLargeProvider = provider.large
            findings.append(Finding(.info, "Provider rilevato: \(provider.name)"))
        }
        if info.hosts.count == 1 && !info.isLargeProvider {
            findings.append(Finding(.info, "Un solo MX",
                                    "Nessuna ridondanza: se il server è giù, la posta resta in coda presso i mittenti (di solito fino a 5 giorni)."))
        }
        if !findings.contains(where: { $0.severity >= .warning }) {
            findings.append(Finding(.ok, "MX configurati correttamente"))
        }

        let summary = "\(info.hosts.count) MX" + (info.provider.map { " · \($0)" } ?? "")
        return (CheckResult(id: .mx, summary: summary, findings: findings, records: records), info)
    }
}
