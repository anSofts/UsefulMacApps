import Foundation

/// Tipi di record supportati dall'interfaccia (gli altri vengono comunque mostrati come TYPEnnn).
public enum RRType: UInt16, CaseIterable, Sendable {
    case a = 1, ns = 2, cname = 5, soa = 6, ptr = 12, mx = 15, txt = 16
    case aaaa = 28, srv = 33, ds = 43, dnskey = 48, caa = 257

    public var name: String {
        switch self {
        case .a: return "A"
        case .ns: return "NS"
        case .cname: return "CNAME"
        case .soa: return "SOA"
        case .ptr: return "PTR"
        case .mx: return "MX"
        case .txt: return "TXT"
        case .aaaa: return "AAAA"
        case .srv: return "SRV"
        case .ds: return "DS"
        case .dnskey: return "DNSKEY"
        case .caa: return "CAA"
        }
    }
}

public struct DNSRecord: Hashable, Sendable {
    public let name: String
    public let type: UInt16
    public let ttl: UInt32
    /// Forma testuale del dato, come la mostrerebbe `dig`.
    public let value: String
    /// Solo TXT: le singole stringhe (vanno concatenate SENZA spazi per SPF/DKIM/DMARC).
    public let txtStrings: [String]
    /// MX/NS/CNAME/PTR/SRV: nome di destinazione.
    public let target: String?
    /// MX: preferenza.
    public let preference: UInt16?
    /// SOA: numero di serie.
    public let soaSerial: UInt32?
    /// CAA: tag e valore.
    public let caaTag: String?
    public let caaValue: String?

    public var rrType: RRType? { RRType(rawValue: type) }
    public var typeName: String { rrType?.name ?? "TYPE\(type)" }
    /// Contenuto TXT ricomposto (RFC 7208 §3.3: concatenazione senza separatori).
    public var txt: String { txtStrings.joined() }

    /// Riga stile `dig`: "nome. TTL IN TIPO valore".
    public var digLine: String { "\(name).\t\(ttl)\tIN\t\(typeName)\t\(value)" }
}

public struct DNSResponse: Sendable {
    public let rcode: UInt8
    public let authoritative: Bool
    public let truncated: Bool
    public let authenticatedData: Bool
    public let answers: [DNSRecord]
    public let authority: [DNSRecord]
    public let server: String
    public let elapsedMs: Double

    public var isNXDomain: Bool { rcode == 3 }
    public var isNoError: Bool { rcode == 0 }

    public func records(_ type: RRType) -> [DNSRecord] {
        answers.filter { $0.type == type.rawValue }
    }

    /// TXT ricomposti presenti nella risposta.
    public var txtValues: [String] { records(.txt).map(\.txt) }

    public var rcodeName: String { DNSResponse.rcodeName(rcode) }

    public static func rcodeName(_ code: UInt8) -> String {
        switch code {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        default: return "RCODE\(code)"
        }
    }
}

public enum DNSError: LocalizedError, Equatable {
    case invalidName(String)
    case invalidServer(String)
    case timeout(String)
    case network(String)
    case malformed

    public var errorDescription: String? {
        switch self {
        case .invalidName(let n):
            return "Nome non valido: \(n). Per i domini con accenti usa la forma xn-- (punycode)."
        case .invalidServer(let s): return "Server DNS non valido: \(s)"
        case .timeout(let s): return "Nessuna risposta da \(s) (timeout)"
        case .network(let m): return "Errore di rete: \(m)"
        case .malformed: return "Risposta DNS non valida"
        }
    }
}

/// Un resolver o un server autoritativo da interrogare.
public struct Resolver: Hashable, Identifiable, Sendable {
    public var id: String { address }
    public let name: String
    public let address: String        // IPv4
    /// I resolver pubblici vengono rifiutati da alcune blacklist (es. Spamhaus).
    public let isPublic: Bool

    public init(name: String, address: String, isPublic: Bool) {
        self.name = name
        self.address = address
        self.isPublic = isPublic
    }

    public static let cloudflare = Resolver(name: "Cloudflare", address: "1.1.1.1", isPublic: true)
    public static let google = Resolver(name: "Google", address: "8.8.8.8", isPublic: true)
    public static let quad9 = Resolver(name: "Quad9", address: "9.9.9.9", isPublic: true)
    public static let publicResolvers = [cloudflare, google, quad9]

    private static let knownPublic: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15"
    ]

    /// I DNS configurati nel Mac (letti da /etc/resolv.conf, che macOS tiene aggiornato).
    public static func system() -> [Resolver] {
        guard let text = try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8) else { return [] }
        var seen = Set<String>()
        var result: [Resolver] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 2, parts[0] == "nameserver" else { continue }
            let address = String(parts[1])
            guard isIPv4(address), seen.insert(address).inserted else { continue }
            result.append(Resolver(name: "Sistema (\(address))", address: address,
                                   isPublic: knownPublic.contains(address)))
        }
        return result
    }

    /// Resolver predefinito: il primo di sistema, altrimenti Cloudflare.
    public static func preferred() -> Resolver { system().first ?? cloudflare }

    public static func isIPv4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.count <= 3 && part.allSatisfy { $0.isASCII && $0.isNumber } && (Int(part) ?? 256) <= 255
        }
    }
}
