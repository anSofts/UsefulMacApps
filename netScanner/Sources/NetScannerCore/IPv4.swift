import Foundation

/// Indirizzo IPv4 memorizzato come intero a 32 bit (host byte order).
public struct IPv4: Hashable, Comparable, CustomStringConvertible, Sendable {
    public let raw: UInt32

    public init(raw: UInt32) { self.raw = raw }

    public init?<S: StringProtocol>(_ string: S) {
        let parts = string.trimmingCharacters(in: .whitespaces)
            .split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let byte = UInt32(part), byte <= 255 else { return nil }
            value = (value << 8) | byte
        }
        raw = value
    }

    public var octets: [UInt8] {
        [UInt8((raw >> 24) & 0xFF), UInt8((raw >> 16) & 0xFF), UInt8((raw >> 8) & 0xFF), UInt8(raw & 0xFF)]
    }

    public var description: String { octets.map { String($0) }.joined(separator: ".") }

    /// Es. 192.168.10.23 -> "23.10.168.192.in-addr.arpa"
    public var reverseDNSName: String {
        octets.reversed().map { String($0) }.joined(separator: ".") + ".in-addr.arpa"
    }

    public static func < (lhs: IPv4, rhs: IPv4) -> Bool { lhs.raw < rhs.raw }
}

/// Interpreta testo come "192.168.10.0/24", "192.168.10.1-254",
/// "10.0.0.1-10.0.1.20", "192.168.10.23", anche più voci separate da virgola/spazio.
public enum TargetParser {
    public static let maxHosts = 65_536

    public enum ParseError: LocalizedError, Equatable {
        case invalid(String)
        case tooMany(Int)
        case empty

        public var errorDescription: String? {
            switch self {
            case .invalid(let token): return "Intervallo non valido: \"\(token)\""
            case .tooMany(let n): return "Troppi indirizzi (\(n)). Il massimo è \(TargetParser.maxHosts)."
            case .empty: return "Inserisci un indirizzo, un intervallo o una subnet (es. 192.168.10.0/24)."
            }
        }
    }

    public static func parse(_ text: String) throws -> [IPv4] {
        let tokens = text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace })
        guard !tokens.isEmpty else { throw ParseError.empty }
        var seen = Set<UInt32>()
        var out: [IPv4] = []
        for token in tokens {
            let range = try parseToken(String(token))
            let size = Int(range.upperBound - range.lowerBound) + 1
            if out.count + size > maxHosts { throw ParseError.tooMany(out.count + size) }
            for value in range where seen.insert(value).inserted {
                out.append(IPv4(raw: value))
            }
        }
        return out.sorted()
    }

    static func parseToken(_ token: String) throws -> ClosedRange<UInt32> {
        if let slash = token.firstIndex(of: "/") {
            guard let ip = IPv4(token[..<slash]),
                  let prefix = Int(token[token.index(after: slash)...]),
                  (0...32).contains(prefix) else { throw ParseError.invalid(token) }
            let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix)
            let network = ip.raw & mask
            let broadcast = network | ~mask
            if prefix >= 31 { return network...broadcast }
            return (network + 1)...(broadcast - 1)   // esclude rete e broadcast
        }
        if let dash = token.firstIndex(of: "-") {
            guard let start = IPv4(token[..<dash]) else { throw ParseError.invalid(token) }
            let right = token[token.index(after: dash)...]
            let end: IPv4
            if let full = IPv4(right) {
                end = full
            } else if let last = UInt32(right), last <= 255 {
                end = IPv4(raw: (start.raw & 0xFFFF_FF00) | last)
            } else {
                throw ParseError.invalid(token)
            }
            guard end.raw >= start.raw else { throw ParseError.invalid(token) }
            return start.raw...end.raw
        }
        guard let ip = IPv4(token) else { throw ParseError.invalid(token) }
        return ip.raw...ip.raw
    }
}
