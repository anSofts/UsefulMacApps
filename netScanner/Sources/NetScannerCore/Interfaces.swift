import Foundation
import Darwin

/// Interfaccia di rete IPv4 attiva del Mac (en0, en1, …).
public struct NetworkInterface: Hashable, Identifiable, Sendable {
    public var id: String { "\(name)-\(address.raw)" }
    public let name: String
    public let address: IPv4
    public let netmask: IPv4
    public let mac: String?

    public init(name: String, address: IPv4, netmask: IPv4, mac: String?) {
        self.name = name
        self.address = address
        self.netmask = netmask
        self.mac = mac
    }

    public var prefixLength: Int { netmask.raw.nonzeroBitCount }
    public var network: IPv4 { IPv4(raw: address.raw & netmask.raw) }
    public var broadcast: IPv4 { IPv4(raw: network.raw | ~netmask.raw) }
    public var cidr: String { "\(network)/\(prefixLength)" }
    public var isLinkLocal: Bool { (address.raw >> 16) == 0xA9FE }   // 169.254.x.x

    /// Intervallo proposto per la scansione: la subnet intera se è /22 o più piccola,
    /// altrimenti solo il /24 in cui si trova il Mac (una /16 richiederebbe molti minuti).
    public var suggestedRange: String {
        if prefixLength >= 22 { return cidr }
        let o = address.octets
        return "\(o[0]).\(o[1]).\(o[2]).1-254"
    }

    public var label: String { "\(name) — \(address) (\(cidr))" }

    private static let ignoredPrefixes = ["lo", "utun", "awdl", "llw", "gif", "stf", "anpi", "ipsec", "ap"]

    public static func current() -> [NetworkInterface] {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }

        var ipv4: [(name: String, ip: IPv4, mask: IPv4)] = []
        var macs: [String: String] = [:]

        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = ptr.pointee
            guard let sa = entry.ifa_addr else { continue }
            let name = String(cString: entry.ifa_name)
            let flags = Int32(bitPattern: entry.ifa_flags)

            if sa.pointee.sa_family == sa_family_t(AF_INET) {
                guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0,
                      let maskPtr = entry.ifa_netmask else { continue }
                let ip = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    IPv4(raw: UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
                }
                let mask = maskPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    IPv4(raw: UInt32(bigEndian: $0.pointee.sin_addr.s_addr))
                }
                ipv4.append((name, ip, mask))
            } else if sa.pointee.sa_family == sa_family_t(AF_LINK) {
                let (nlen, alen) = sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) {
                    (Int($0.pointee.sdl_nlen), Int($0.pointee.sdl_alen))
                }
                guard alen == 6 else { continue }
                let dataOffset = MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) ?? 8
                let base = UnsafeRawPointer(sa).advanced(by: dataOffset + nlen)
                let bytes = (0..<6).map { base.load(fromByteOffset: $0, as: UInt8.self) }
                macs[name] = MACAddress.format(bytes)
            }
        }

        return ipv4
            .filter { item in !ignoredPrefixes.contains(where: { item.name.hasPrefix($0) }) }
            .map { NetworkInterface(name: $0.name, address: $0.ip, netmask: $0.mask, mac: macs[$0.name]) }
            .sorted { lhs, rhs in
                if lhs.isLinkLocal != rhs.isLinkLocal { return !lhs.isLinkLocal }
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            }
    }
}

public enum MACAddress {
    public static func format(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    /// Accetta "0:11:32:a:b:c", "00-11-32-0A-0B-0C", "001132.0a0b0c" ecc. Restituisce "00:11:32:0A:0B:0C".
    public static func normalize(_ text: String) -> String? {
        bytes(text).map(format)
    }

    public static func bytes(_ text: String) -> [UInt8]? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        let parts = trimmed.split(whereSeparator: { $0 == ":" || $0 == "-" })
        if parts.count == 6 {
            let values = parts.compactMap { $0.count <= 2 ? UInt8($0, radix: 16) : nil }
            return values.count == 6 ? values : nil
        }
        let hex = trimmed.filter { $0.isHexDigit }
        guard hex.count == 12, hex.count == trimmed.filter({ $0 != "." && $0 != ":" && $0 != "-" }).count else { return nil }
        var out: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let value = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(value)
            index = next
        }
        return out
    }

    /// Bit "locally administered": tipico degli indirizzi privati/casuali di iPhone, Mac, Android.
    public static func isRandomized(_ mac: String) -> Bool {
        guard let first = bytes(mac)?.first else { return false }
        return first & 0x02 != 0
    }

    public static func isUsable(_ mac: String) -> Bool {
        guard let b = bytes(mac) else { return false }
        if b.allSatisfy({ $0 == 0 }) || b.allSatisfy({ $0 == 0xFF }) { return false }
        return b[0] & 0x01 == 0   // scarta multicast
    }
}
