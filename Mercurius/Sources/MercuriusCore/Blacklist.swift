import Foundation

public struct DNSBLZone: Sendable {
    public let zone: String
    public let name: String
    public let note: String?
}

public final class BlacklistAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    /// Liste di IP ancora attive (SORBS ha chiuso nel giugno 2024 ed è stata rimossa).
    public static let ipZones = [
        DNSBLZone(zone: "zen.spamhaus.org", name: "Spamhaus ZEN", note: nil),
        DNSBLZone(zone: "bl.spamcop.net", name: "SpamCop", note: nil),
        DNSBLZone(zone: "b.barracudacentral.org", name: "Barracuda",
                  note: "Barracuda risponde solo ai resolver registrati gratuitamente sul suo sito."),
        DNSBLZone(zone: "bl.mailspike.net", name: "Mailspike", note: nil),
        DNSBLZone(zone: "psbl.surriel.com", name: "PSBL", note: nil),
        DNSBLZone(zone: "dnsbl-1.uceprotect.net", name: "UCEPROTECT L1",
                  note: "Lista molto aggressiva: pochi server la usano per rifiutare la posta.")
    ]

    /// Liste di domini.
    public static let domainZones = [
        DNSBLZone(zone: "dbl.spamhaus.org", name: "Spamhaus DBL", note: nil),
        DNSBLZone(zone: "multi.surbl.org", name: "SURBL", note: nil)
    ]

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    enum Outcome {
        case clean
        case listed(code: String, reason: String?)
        case refused(String)
        case unexpected(String)
        case unknown
    }

    /// Interpreta la risposta di una DNSBL.
    static func interpret(zone: String, addresses: [String], nxdomain: Bool) -> Outcome {
        if nxdomain || addresses.isEmpty { return .clean }
        guard let code = addresses.first else { return .clean }
        if code.hasPrefix("127.255.255.") {
            switch code {
            case "127.255.255.254":
                return .refused("Spamhaus rifiuta le interrogazioni da resolver pubblici (Google, Cloudflare, Quad9…)")
            case "127.255.255.255":
                return .refused("Limite di interrogazioni superato per questo resolver")
            default:
                return .refused("Interrogazione rifiutata (\(code))")
            }
        }
        if zone.hasSuffix("surbl.org"), code == "127.0.0.1" {
            return .refused("SURBL ha bloccato l'interrogazione da questo resolver")
        }
        guard code.hasPrefix("127.") else {
            // Un IP pubblico come risposta = il DNS del provider "dirotta" i nomi inesistenti.
            return .unexpected(code)
        }
        return .listed(code: code, reason: nil)
    }

    public func analyze(domain: String, mx: MXInfo, extraIPs: [String]) -> CheckResult {
        var findings: [Finding] = []
        var records: [String] = []

        // Le DNSBL rifiutano i resolver pubblici: usiamo quello di sistema se possibile.
        let blResolver = Resolver.system().first(where: { !$0.isPublic }) ?? resolver
        if blResolver.isPublic {
            findings.append(Finding(.info, "Il resolver in uso è pubblico (\(blResolver.address))",
                                    "Spamhaus e altre liste rifiutano queste interrogazioni: alcuni risultati potrebbero mancare. Per un controllo completo usa il DNS del provider o un resolver locale."))
        }

        var ips = extraIPs.filter(Resolver.isIPv4)
        if mx.isLargeProvider {
            findings.append(Finding(.info, "MX di \(mx.provider ?? "un grande provider"): IP esclusi",
                                    "I server di Google, Microsoft & co. sono condivisi: la loro reputazione non dipende da te. Aggiungi nelle opzioni l'IP da cui spedisci davvero, se ne hai uno tuo."))
        } else {
            ips += mx.allIPv4.filter { !IPv4Info.isPrivate($0) }
        }
        ips = uniqued(ips)

        var jobs: [(subject: String, query: String, zone: DNSBLZone)] = []
        for ip in ips {
            let reversed = ip.split(separator: ".").reversed().joined(separator: ".")
            for zone in Self.ipZones { jobs.append((ip, "\(reversed).\(zone.zone)", zone)) }
        }
        for zone in Self.domainZones { jobs.append((domain, "\(domain).\(zone.zone)", zone)) }

        let collected = LockedArray<(index: Int, outcome: Outcome)>()
        let dns = self.dns
        let queries = jobs   // copia immutabile per il lavoro parallelo
        DispatchQueue.concurrentPerform(iterations: queries.count) { index in
            let job = queries[index]
            guard let response = try? dns.query(job.query, .a, server: blResolver) else {
                collected.append((index, Outcome.unknown))
                return
            }
            var outcome = Self.interpret(zone: job.zone.zone, addresses: response.records(.a).map(\.value),
                                         nxdomain: response.isNXDomain)
            if case .listed(let code, _) = outcome {
                let reason = (try? dns.query(job.query, .txt, server: blResolver))?.txtValues.first
                outcome = .listed(code: code, reason: reason)
            }
            collected.append((index, outcome))
        }

        var listed = 0
        var refusedZones = Set<String>()
        var unexpected = false
        for item in collected.all.sorted(by: { $0.index < $1.index }) {
            let job = jobs[item.index]
            let label = "\(job.subject) @ \(job.zone.name)"
            switch item.outcome {
            case .clean:
                records.append("✓ \(label)")
            case .listed(let code, let reason):
                listed += 1
                records.append("✗ \(label)  → \(code)")
                findings.append(Finding(.error, "\(job.subject) è in \(job.zone.name)",
                                        [reason, job.zone.note].compactMap { $0 }.joined(separator: "\n"),
                                        fix: "Individua la causa (account compromesso, open relay, form di contatto abusato), poi chiedi la rimozione sul sito di \(job.zone.name)."))
            case .refused(let message):
                records.append("? \(label)  → \(message)")
                refusedZones.insert(job.zone.name)
            case .unexpected(let code):
                records.append("? \(label)  → risposta anomala \(code)")
                unexpected = true
            case .unknown:
                records.append("? \(label)  → nessuna risposta")
            }
        }

        if !refusedZones.isEmpty {
            findings.append(Finding(.info, "Interrogazioni rifiutate da: \(refusedZones.sorted().joined(separator: ", "))",
                                    "Non è un inserimento in lista: la lista non accetta query da questo resolver."))
        }
        if unexpected {
            findings.append(Finding(.warning, "Il DNS in uso restituisce risposte anomale",
                                    "Probabilmente il provider reindirizza i domini inesistenti (NXDOMAIN hijacking): i risultati delle blacklist non sono affidabili.",
                                    fix: "Ripeti l'analisi con un altro resolver di sistema."))
        }
        if listed == 0 {
            let subjects = ips.isEmpty ? "il dominio" : "\(ips.count) IP e il dominio"
            findings.append(Finding(.ok, "Nessuna presenza in blacklist", "Controllati \(subjects) su \(jobs.count) interrogazioni."))
        }

        let summary = listed == 0 ? "Pulito" : "\(listed) presenze in blacklist"
        return CheckResult(id: .blacklist, summary: summary, findings: findings, records: records)
    }
}
