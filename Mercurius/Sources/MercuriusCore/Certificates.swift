import Foundation
import Security

public struct CertSummary: Sendable {
    public let subject: String
    public let issuer: String
    public let notBefore: Date?
    public let notAfter: Date?
    public let dnsNames: [String]
    public let keyBits: Int?
    public let isRSA: Bool

    public var daysRemaining: Int? {
        notAfter.map { Int(floor($0.timeIntervalSinceNow / 86_400)) }
    }
}

public struct TLSEndpoint: Sendable {
    public let label: String          // "Web" o "Posta (STARTTLS)"
    public let host: String
    public let port: Int
    public var reachable = false
    public var error: String?
    public var chain: [CertSummary] = []
    public var trusted = false
    public var trustError: String?
    public var hostnameMatches = false
    /// La catena è valida se si ignora il nome host (serve a distinguere "nome sbagliato" da "catena rotta").
    public var trustedIgnoringHostname = false
    public var protocolVersion: String?
}

enum CertificateReader {
    static func summary(_ certificate: SecCertificate) -> CertSummary {
        let subject = (SecCertificateCopySubjectSummary(certificate) as String?) ?? "?"
        let keys = [kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter,
                    kSecOIDSubjectAltName, kSecOIDX509V1IssuerName] as CFArray
        let values = (SecCertificateCopyValues(certificate, keys, nil) as? [String: Any]) ?? [:]

        func value(_ oid: CFString) -> Any? {
            (values[oid as String] as? [String: Any])?[kSecPropertyKeyValue as String]
        }
        func date(_ oid: CFString) -> Date? {
            let raw = value(oid)
            if let date = raw as? Date { return date }
            if let number = raw as? NSNumber { return Date(timeIntervalSinceReferenceDate: number.doubleValue) }
            return nil
        }

        var dnsNames: [String] = []
        if let entries = value(kSecOIDSubjectAltName) as? [[String: Any]] {
            for entry in entries {
                let label = entry[kSecPropertyKeyLabel as String] as? String ?? ""
                if label.lowercased().contains("dns"), let name = entry[kSecPropertyKeyValue as String] as? String {
                    dnsNames.append(name.lowercased())
                }
            }
        }

        var issuer = "?"
        if let parts = value(kSecOIDX509V1IssuerName) as? [[String: Any]] {
            let commonName = parts.first { ($0[kSecPropertyKeyLabel as String] as? String) == "2.5.4.3" }
            let organization = parts.first { ($0[kSecPropertyKeyLabel as String] as? String) == "2.5.4.10" }
            let cn = commonName?[kSecPropertyKeyValue as String] as? String
            let org = organization?[kSecPropertyKeyValue as String] as? String
            issuer = [org, cn].compactMap { $0 }.joined(separator: " · ")
            if issuer.isEmpty { issuer = "?" }
        }

        var bits: Int?
        var isRSA = false
        if let key = SecCertificateCopyKey(certificate),
           let attributes = SecKeyCopyAttributes(key) as? [String: Any] {
            bits = attributes[kSecAttrKeySizeInBits as String] as? Int
            isRSA = (attributes[kSecAttrKeyType as String] as? String) == (kSecAttrKeyTypeRSA as String)
        }

        return CertSummary(subject: subject, issuer: issuer,
                           notBefore: date(kSecOIDX509V1ValidityNotBefore),
                           notAfter: date(kSecOIDX509V1ValidityNotAfter),
                           dnsNames: dnsNames, keyBits: bits, isRSA: isRSA)
    }

    /// Valuta la fiducia con le regole di macOS. Restituisce (ok, motivo).
    static func evaluate(_ certificates: [SecCertificate], host: String?) -> (Bool, String?) {
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, host.map { $0 as CFString })
        guard SecTrustCreateWithCertificates(certificates as CFArray, policy, &trust) == errSecSuccess,
              let trust else { return (false, "Impossibile valutare il certificato") }
        var error: CFError?
        let ok = SecTrustEvaluateWithError(trust, &error)
        return (ok, ok ? nil : (error.map { CFErrorCopyDescription($0) as String } ?? "Certificato non attendibile"))
    }

    static func chain(of trust: SecTrust) -> [SecCertificate] {
        (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
    }

    /// Estrae i certificati PEM dall'output di `openssl s_client -showcerts`.
    static func pemCertificates(in text: String) -> [SecCertificate] {
        var result: [SecCertificate] = []
        let begin = "-----BEGIN CERTIFICATE-----"
        let end = "-----END CERTIFICATE-----"
        var remaining = Substring(text)
        while let start = remaining.range(of: begin), let stop = remaining.range(of: end, range: start.upperBound..<remaining.endIndex) {
            let base64 = remaining[start.upperBound..<stop.lowerBound].filter { !$0.isWhitespace }
            if let data = Data(base64Encoded: String(base64)),
               let certificate = SecCertificateCreateWithData(nil, data as CFData) {
                result.append(certificate)
            }
            remaining = remaining[stop.upperBound...]
        }
        return result
    }

    static func hostMatches(_ host: String, names: [String]) -> Bool {
        names.contains { MTASTS.matches(host: host, pattern: $0) }
    }
}

/// Recupera il certificato di un sito via HTTPS: ci serve solo il SecTrust, poi annulliamo.
private final class TrustCapture: NSObject, URLSessionDelegate {
    var trust: SecTrust?

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let serverTrust = challenge.protectionSpace.serverTrust {
            trust = serverTrust
            completionHandler(.cancelAuthenticationChallenge, nil)
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

public enum TLSProbe {
    public static func https(host: String) async -> TLSEndpoint {
        var endpoint = TLSEndpoint(label: "Web", host: host, port: 443)
        let capture = TrustCapture()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 10
        let session = URLSession(configuration: configuration, delegate: capture, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: URL(string: "https://\(host)/")!)
        request.httpMethod = "HEAD"
        let failure: String? = await withCheckedContinuation { continuation in
            session.dataTask(with: request) { _, _, error in
                continuation.resume(returning: error?.localizedDescription)
            }.resume()
        }

        guard let trust = capture.trust else {
            endpoint.error = failure ?? "Nessuna risposta TLS"
            return endpoint
        }
        let certificates = CertificateReader.chain(of: trust)
        fill(&endpoint, certificates: certificates)
        return endpoint
    }

    /// STARTTLS su SMTP tramite /usr/bin/openssl (LibreSSL su macOS): ci servono solo i PEM.
    public static func smtp(host: String, timeout: TimeInterval = 12) -> TLSEndpoint {
        var endpoint = TLSEndpoint(label: "Posta (STARTTLS)", host: host, port: 25)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = ["s_client", "-starttls", "smtp", "-connect", "\(host):25",
                             "-servername", host, "-showcerts"]
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.standardInput = FileHandle.nullDevice   // EOF subito: chiude dopo l'handshake

        do { try process.run() } catch {
            endpoint.error = "Impossibile avviare openssl: \(error.localizedDescription)"
            return endpoint
        }
        let watchdog = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)

        let stdout = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let stderr = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        watchdog.cancel()

        let certificates = CertificateReader.pemCertificates(in: stdout)
        guard !certificates.isEmpty else {
            let text = (stderr + stdout).lowercased()
            if text.contains("refused") {
                endpoint.error = "Connessione rifiutata sulla porta 25"
            } else if text.contains("starttls") || text.contains("didn't find") {
                endpoint.error = "Il server non offre STARTTLS"
            } else {
                endpoint.error = "Porta 25 non raggiungibile da questa rete (molti provider la bloccano in uscita)"
            }
            return endpoint
        }
        if let range = stdout.range(of: #"Protocol\s*:\s*(TLSv[0-9.]+|SSLv3)"#, options: .regularExpression) {
            endpoint.protocolVersion = stdout[range].components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces)
        }
        fill(&endpoint, certificates: certificates)
        return endpoint
    }

    private static func fill(_ endpoint: inout TLSEndpoint, certificates: [SecCertificate]) {
        endpoint.reachable = true
        endpoint.chain = certificates.map(CertificateReader.summary)
        let (trusted, reason) = CertificateReader.evaluate(certificates, host: endpoint.host)
        endpoint.trusted = trusted
        endpoint.trustError = reason
        endpoint.hostnameMatches = CertificateReader.hostMatches(endpoint.host, names: endpoint.chain.first?.dnsNames ?? [])
        endpoint.trustedIgnoringHostname = trusted || CertificateReader.evaluate(certificates, host: nil).0
    }
}

public final class CertificateAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    public func analyze(domain: String, mx: MXInfo) async -> CheckResult {
        let dns = self.dns
        let resolver = self.resolver

        // Web: dominio e www, se risolvono.
        let webHosts = await runBlocking { () -> [String] in
            [domain, "www.\(domain)"].filter {
                !dns.addresses($0, via: resolver).isEmpty || !dns.ipv6Addresses($0, via: resolver).isEmpty
            }
        }
        let mailHosts = Array(mx.hosts.map(\.name).prefix(mx.isLargeProvider ? 1 : 3))

        var endpoints: [TLSEndpoint] = []
        await withTaskGroup(of: TLSEndpoint.self) { group in
            for host in webHosts { group.addTask { await TLSProbe.https(host: host) } }
            for host in mailHosts { group.addTask { await runBlocking { TLSProbe.smtp(host: host) } } }
            for await endpoint in group { endpoints.append(endpoint) }
        }
        endpoints.sort { ($0.port, $0.host) < ($1.port, $1.host) }

        var findings: [Finding] = []
        var records: [String] = []

        if endpoints.isEmpty {
            return CheckResult(id: .certificates, summary: "Nessun servizio da verificare",
                               findings: [Finding(.info, "Né sito web né MX da controllare")])
        }

        for endpoint in endpoints {
            let where_ = "\(endpoint.host):\(endpoint.port)"
            records.append("[\(endpoint.label)] \(where_)" + (endpoint.protocolVersion.map { "  \($0)" } ?? ""))
            guard endpoint.reachable else {
                records.append("    \(endpoint.error ?? "non raggiungibile")")
                findings.append(Finding(endpoint.port == 25 ? .info : .warning,
                                        "\(where_): \(endpoint.error ?? "non raggiungibile")"))
                continue
            }
            for (index, cert) in endpoint.chain.enumerated() {
                let expiry = cert.notAfter.map { Self.dateFormatter.string(from: $0) } ?? "?"
                let bits = cert.keyBits.map { " · \($0) bit" } ?? ""
                records.append("    \(index == 0 ? "●" : "└") \(cert.subject)  (da \(cert.issuer), scade \(expiry)\(bits))")
            }

            guard let leaf = endpoint.chain.first else { continue }
            if let days = leaf.daysRemaining {
                if days < 0 {
                    findings.append(Finding(.error, "\(where_): certificato SCADUTO da \(-days) giorni"))
                } else if days <= 14 {
                    findings.append(Finding(.warning, "\(where_): il certificato scade tra \(days) giorni",
                                            fix: "Controlla il rinnovo automatico (certbot, ACME del NAS/firewall)."))
                } else if days <= 30 {
                    findings.append(Finding(.info, "\(where_): scade tra \(days) giorni"))
                } else {
                    findings.append(Finding(.ok, "\(where_): valido ancora \(days) giorni"))
                }
            }

            if !endpoint.trusted {
                let mismatchOnly = !endpoint.hostnameMatches && endpoint.trustedIgnoringHostname
                if endpoint.port == 25 && mismatchOnly {
                    findings.append(Finding(.warning, "\(where_): il certificato non riporta il nome \(endpoint.host)",
                                            "Per SMTP spesso è tollerato (TLS opportunistico), ma con MTA-STS in enforce la consegna fallisce.",
                                            fix: "Includi \(endpoint.host) tra i nomi (SAN) del certificato del server di posta."))
                } else {
                    findings.append(Finding(.error, "\(where_): certificato non attendibile",
                                            endpoint.trustError ?? "La catena non è valida."))
                }
            }
            if let version = endpoint.protocolVersion, ["TLSv1", "TLSv1.1", "SSLv3"].contains(version) {
                findings.append(Finding(.warning, "\(where_): protocollo obsoleto \(version)",
                                        "TLS 1.0 e 1.1 sono deprecati (RFC 8996).", reference: "RFC 8996"))
            }
            if leaf.isRSA, let bits = leaf.keyBits, bits < 2048 {
                findings.append(Finding(.warning, "\(where_): chiave RSA da \(bits) bit", "Il minimo attuale è 2048 bit."))
            }
        }

        let problems = findings.filter { $0.severity >= .warning }.count
        let summary = "\(endpoints.count) endpoint" + (problems > 0 ? " · \(problems) da sistemare" : " · tutto ok")
        return CheckResult(id: .certificates, summary: summary, findings: findings, records: records)
    }

    static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.locale = Locale(identifier: "it_IT")
        return formatter
    }()
}
