import Foundation

public enum DKIMParser {
    /// Tag del record (chiavi minuscole). Dal valore di p vengono tolti gli spazi.
    public static func parse(_ record: String) -> [String: String] {
        var tags: [String: String] = [:]
        for part in record.split(separator: ";") {
            let pair = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard pair.count == 2 else {
                if pair.count == 1, part.contains("=") { tags[pair[0].lowercased()] = "" }   // es. "p="
                continue
            }
            let key = pair[0].lowercased()
            tags[key] = key == "p" ? pair[1].filter { !$0.isWhitespace } : pair[1]
        }
        return tags
    }

    public static func isDKIM(_ record: String) -> Bool {
        let tags = parse(record)
        if let v = tags["v"], v != "DKIM1" { return false }
        return tags["p"] != nil
    }

    /// Lunghezza in bit della chiave pubblica (RSA: dal modulo; Ed25519: 256).
    public static func keyBits(base64 p: String, keyType: String) -> Int? {
        if keyType.lowercased() == "ed25519" { return 256 }
        var text = p
        while text.count % 4 != 0 { text += "=" }
        guard let data = Data(base64Encoded: text) else { return nil }
        return DER.rsaModulusBits(Array(data))
    }
}

/// Lettore DER minimo: quanto basta per trovare il modulo RSA in una chiave pubblica.
enum DER {
    static func readTLV(_ d: [UInt8], _ i: inout Int) -> (tag: UInt8, start: Int, length: Int)? {
        guard i < d.count else { return nil }
        let tag = d[i]
        i += 1
        guard i < d.count else { return nil }
        var length = Int(d[i])
        i += 1
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard count > 0, count <= 4, i + count <= d.count else { return nil }
            length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(d[i])
                i += 1
            }
        }
        guard i + length <= d.count else { return nil }
        return (tag, i, length)
    }

    /// Accetta sia SubjectPublicKeyInfo (il formato previsto da RFC 6376) sia PKCS#1 RSAPublicKey.
    static func rsaModulusBits(_ d: [UInt8]) -> Int? {
        var i = 0
        guard let outer = readTLV(d, &i), outer.tag == 0x30 else { return nil }
        i = outer.start
        guard i < d.count else { return nil }

        if d[i] == 0x30 {
            // SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING { RSAPublicKey } }
            guard let algorithm = readTLV(d, &i) else { return nil }
            i = algorithm.start + algorithm.length
            guard let bitString = readTLV(d, &i), bitString.tag == 0x03, bitString.length > 1 else { return nil }
            i = bitString.start + 1   // salta il byte "bit inutilizzati"
            guard let inner = readTLV(d, &i), inner.tag == 0x30 else { return nil }
            i = inner.start
        }

        guard let modulus = readTLV(d, &i), modulus.tag == 0x02 else { return nil }
        var start = modulus.start
        var length = modulus.length
        while length > 0, d[start] == 0 {   // zero iniziale di segno
            start += 1
            length -= 1
        }
        guard length > 0 else { return nil }
        return (length - 1) * 8 + (8 - d[start].leadingZeroBitCount)
    }
}

public final class DKIMAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    /// Selettori comuni dei principali provider. Il vero selettore si legge nell'intestazione
    /// DKIM-Signature (s=...) di un messaggio inviato dal dominio.
    public static let commonSelectors = [
        "default", "dkim", "mail", "email", "selector1", "selector2", "google", "k1", "k2", "k3",
        "s1", "s2", "smtp", "mx", "key1", "key2", "fm1", "fm2", "fm3", "zoho", "zmail",
        "protonmail", "protonmail2", "protonmail3", "mandrill", "mailjet", "sendgrid", "smtpapi",
        "everlytickey1", "everlytickey2", "mxvault", "sig1", "dk", "cm", "ovh", "aruba", "register"
    ]

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String, extraSelectors: [String]) -> CheckResult {
        let custom = extraSelectors.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
        let selectors = uniqued(custom + Self.commonSelectors)

        // Le query sono indipendenti: in parallelo.
        let collector = LockedArray<(selector: String, record: String)>()
        let dns = self.dns
        let resolver = self.resolver
        DispatchQueue.concurrentPerform(iterations: selectors.count) { index in
            let selector = selectors[index]
            let values = dns.txt("\(selector)._domainkey.\(domain)", via: resolver).values
            if let record = values.first(where: DKIMParser.isDKIM) {
                collector.append((selector, record))
            }
        }
        let found = collector.all.sorted { $0.selector < $1.selector }

        var findings: [Finding] = []
        var records: [String] = []

        if found.isEmpty {
            findings.append(Finding(.warning, "Nessun selettore DKIM trovato",
                                    "Ho provato \(selectors.count) selettori comuni. DKIM può comunque esserci con un selettore diverso: lo trovi nell'intestazione DKIM-Signature (s=…) di un messaggio inviato dal dominio.",
                                    fix: "Inserisci il selettore nelle opzioni dell'analisi e ripeti.",
                                    reference: "RFC 6376"))
            return CheckResult(id: .dkim, summary: "Nessun selettore trovato", findings: findings)
        }

        for (selector, record) in found {
            let tags = DKIMParser.parse(record)
            let name = "\(selector)._domainkey.\(domain)"
            let display = record.count > 140 ? String(record.prefix(140)) + "…" : record
            records.append("\(name).  TXT  \"\(display)\"")

            let keyType = tags["k"] ?? "rsa"
            let p = tags["p"] ?? ""
            if p.isEmpty {
                findings.append(Finding(.info, "\(selector): chiave revocata (p vuoto)",
                                        "Un p vuoto indica una chiave ritirata: è corretto se il selettore non è più in uso."))
                continue
            }
            if tags["t"]?.split(separator: ":").contains(where: { $0.trimmingCharacters(in: .whitespaces) == "y" }) == true {
                findings.append(Finding(.warning, "\(selector): modalità test (t=y)",
                                        "I destinatari possono trattare le firme come non vincolanti.", fix: "Rimuovi t=y."))
            }
            if let hashes = tags["h"], hashes.lowercased().contains("sha1"), !hashes.lowercased().contains("sha256") {
                findings.append(Finding(.warning, "\(selector): consente solo SHA-1",
                                        "SHA-1 è deprecato per DKIM.", reference: "RFC 8301"))
            }
            guard let bits = DKIMParser.keyBits(base64: p, keyType: keyType) else {
                findings.append(Finding(.warning, "\(selector): chiave non leggibile",
                                        "Il valore di p non è una chiave pubblica valida (base64 o DER corrotto)."))
                continue
            }
            if keyType.lowercased() == "ed25519" {
                findings.append(Finding(.ok, "\(selector): chiave Ed25519",
                                        "Moderna ma non ancora verificata da tutti: affiancala a una chiave RSA.",
                                        reference: "RFC 8463"))
            } else if bits < 1024 {
                findings.append(Finding(.error, "\(selector): chiave RSA da \(bits) bit",
                                        "Sotto i 1024 bit le firme vanno considerate non valide.",
                                        fix: "Genera una nuova chiave a 2048 bit.", reference: "RFC 8301"))
            } else if bits < 2048 {
                findings.append(Finding(.warning, "\(selector): chiave RSA da \(bits) bit",
                                        "Accettata, ma lo standard attuale è 2048 bit.",
                                        fix: "Ruota la chiave a 2048 bit.", reference: "RFC 8301"))
            } else {
                findings.append(Finding(.ok, "\(selector): chiave RSA da \(bits) bit"))
            }
        }

        let active = found.filter { !(DKIMParser.parse($0.record)["p"] ?? "").isEmpty }.map { $0.selector }
        let summary = active.isEmpty ? "Solo chiavi revocate" : "Selettori: \(active.joined(separator: ", "))"
        return CheckResult(id: .dkim, summary: summary, findings: findings, records: records)
    }
}
