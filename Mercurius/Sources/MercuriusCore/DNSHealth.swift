import Foundation

/// Salute della zona: nameserver, sincronizzazione, server "lame", DNSSEC, CAA.
public final class DNSHealthAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    private struct NSProbe {
        let name: String
        let address: String
        let responded: Bool
        let authoritative: Bool
        let serial: UInt32?
        let ms: Double
    }

    public func analyze(domain: String) -> CheckResult {
        var findings: [Finding] = []
        var records: [String] = []

        guard let zone = dns.locateZone(for: domain, via: resolver) else {
            return CheckResult(id: .dns, summary: "Zona non trovata",
                               findings: [Finding(.error, "Impossibile trovare la zona DNS",
                                                  "Il dominio potrebbe non esistere o non essere delegato correttamente.")])
        }
        if let soa = zone.soa { records.append("SOA  \(soa.value)") }
        if zone.apex.lowercased() != domain.lowercased() {
            findings.append(Finding(.info, "\(domain) fa parte della zona \(zone.apex)"))
        }

        // Nameserver
        let servers = zone.nameservers
        if servers.isEmpty {
            findings.append(Finding(.error, "Nessun record NS per \(zone.apex)"))
        } else if servers.count < 2 {
            findings.append(Finding(.error, "Un solo nameserver",
                                    "Se quel server cade, il dominio sparisce da Internet (sito, posta, tutto).",
                                    fix: "Aggiungi almeno un secondo nameserver, meglio se su un'altra rete.",
                                    reference: "RFC 1034 §4.1"))
        } else {
            findings.append(Finding(.ok, "\(servers.count) nameserver"))
        }

        // Interroga ogni nameserver direttamente, senza ricorsione.
        let targets = servers.compactMap { ns in ns.addresses.first.map { (ns.name, $0) } }
        let probes = LockedArray<NSProbe>()
        let client = self.dns
        DispatchQueue.concurrentPerform(iterations: targets.count) { index in
            let (name, address) = targets[index]
            if let response = try? client.query(zone.apex, typeCode: RRType.soa.rawValue, server: address, recursion: false) {
                probes.append(NSProbe(name: name, address: address, responded: true,
                                      authoritative: response.authoritative,
                                      serial: response.records(.soa).first?.soaSerial, ms: response.elapsedMs))
            } else {
                probes.append(NSProbe(name: name, address: address, responded: false, authoritative: false, serial: nil, ms: 0))
            }
        }
        let results = probes.all.sorted { $0.name < $1.name }

        for ns in servers where ns.addresses.isEmpty {
            findings.append(Finding(.error, "\(ns.name) non si risolve", "Il nameserver delegato non ha un indirizzo IP."))
            records.append("NS   \(ns.name)  → nessun indirizzo")
        }
        for probe in results {
            let serial = probe.serial.map(String.init) ?? "—"
            let status = !probe.responded ? "NON RISPONDE" : (probe.authoritative ? "autoritativo" : "NON autoritativo")
            records.append("NS   \(probe.name)  \(probe.address)  seriale \(serial)  \(status)  \(probe.responded ? String(format: "%.0f ms", probe.ms) : "")")
            if !probe.responded {
                findings.append(Finding(.error, "\(probe.name) non risponde",
                                        "Il nameserver non ha risposto alle query su \(zone.apex)."))
            } else if !probe.authoritative {
                findings.append(Finding(.error, "\(probe.name) è un server \"lame\"",
                                        "È delegato per la zona ma non risponde come autoritativo: i resolver perdono tempo o falliscono.",
                                        fix: "Configura la zona su quel server o rimuovilo dalla delega."))
            }
        }

        let serials = Set(results.compactMap(\.serial))
        if serials.count > 1 {
            findings.append(Finding(.warning, "Nameserver non sincronizzati",
                                    "Seriali SOA diversi (\(serials.sorted().map(String.init).joined(separator: ", "))): i server danno risposte diverse.",
                                    fix: "Verifica il trasferimento di zona (AXFR/IXFR) o la replica tra i server."))
        } else if serials.count == 1, results.count > 1 {
            findings.append(Finding(.ok, "Nameserver sincronizzati (seriale \(serials.first!))"))
        }

        let networks = Set(results.map { IPv4Info.prefix24($0.address) })
        if results.count > 1, networks.count == 1 {
            findings.append(Finding(.info, "Tutti i nameserver sono nella stessa rete /24",
                                    "Un guasto di rete li rende irraggiungibili insieme."))
        }

        checkDNSSEC(apex: zone.apex, findings: &findings, records: &records)
        checkCAA(domain: domain, apex: zone.apex, findings: &findings, records: &records)

        let v4 = dns.addresses(domain, via: resolver)
        let v6 = dns.ipv6Addresses(domain, via: resolver)
        if !v4.isEmpty { records.append("A    \(domain)  \(v4.joined(separator: ", "))") }
        if !v6.isEmpty { records.append("AAAA \(domain)  \(v6.joined(separator: ", "))") }

        let severity = findings.map(\.severity).max() ?? .ok
        let summary = "Zona \(zone.apex) · \(servers.count) NS" + (severity >= .error ? " · problemi" : "")
        return CheckResult(id: .dns, summary: summary, findings: findings, records: records)
    }

    private func checkDNSSEC(apex: String, findings: inout [Finding], records: inout [String]) {
        let ds = (try? dns.query(apex, .ds, server: resolver))?.records(.ds) ?? []
        for record in ds { records.append("DS   \(record.value)") }
        guard !ds.isEmpty else {
            findings.append(Finding(.info, "DNSSEC non attivo",
                                    "Senza DNSSEC le risposte DNS possono essere falsificate (cache poisoning). Attivarlo dal registrar è spesso un clic.",
                                    reference: "RFC 4033"))
            return
        }
        // Cloudflare valida DNSSEC: il flag AD conferma che la catena di firme è corretta.
        let validated = try? dns.query(apex, .soa, server: .cloudflare)
        if validated?.authenticatedData == true {
            findings.append(Finding(.ok, "DNSSEC attivo e validato", reference: "RFC 4033"))
        } else if validated?.rcode == 2 {
            findings.append(Finding(.error, "DNSSEC rotto: la validazione fallisce (SERVFAIL)",
                                    "I resolver che validano (Cloudflare, Google, Quad9, molti provider) NON risolvono il dominio. Causa tipica: DS al registrar che non corrisponde alle chiavi della zona.",
                                    fix: "Allinea il record DS dal registrar con la DNSKEY attuale, o rimuovi il DS."))
        } else {
            findings.append(Finding(.warning, "DS presente ma risposta non validata",
                                    "Il record DS esiste ma il resolver non ha confermato la firma."))
        }
    }

    /// CAA si eredita risalendo l'albero: vale il primo livello che ne pubblica (RFC 8659 §3).
    private func checkCAA(domain: String, apex: String, findings: inout [Finding], records: inout [String]) {
        var labels = domain.lowercased().split(separator: ".").map(String.init)
        let apexLabels = apex.lowercased().split(separator: ".").count
        while labels.count >= max(apexLabels, 2) {
            let name = labels.joined(separator: ".")
            let caa = (try? dns.query(name, .caa, server: resolver))?.records(.caa) ?? []
            if !caa.isEmpty {
                for record in caa { records.append("CAA  \(name)  \(record.value)") }
                let issuers = caa.filter { $0.caaTag == "issue" || $0.caaTag == "issuewild" }.compactMap(\.caaValue)
                findings.append(Finding(.ok, "CAA: CA autorizzate", issuers.isEmpty ? "—" : issuers.joined(separator: ", ")))
                if !caa.contains(where: { $0.caaTag == "iodef" }) {
                    findings.append(Finding(.info, "Nessun contatto iodef nel CAA",
                                            "Con iodef le CA ti avvisano se qualcuno chiede un certificato non autorizzato."))
                }
                return
            }
            labels.removeFirst()
        }
        findings.append(Finding(.info, "Nessun record CAA",
                                "Qualsiasi autorità di certificazione può emettere certificati per il dominio.",
                                fix: "\(apex). CAA 0 issue \"letsencrypt.org\"   ← indica le CA che usi davvero",
                                reference: "RFC 8659"))
    }
}
