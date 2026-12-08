import Foundation
import Darwin

// MARK: - Utility socket

extension IPv4 {
    func makeSockaddr(port: UInt16) -> sockaddr_in {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: raw.bigEndian)
        return addr
    }
}

func withSockaddr<T>(_ addr: sockaddr_in, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    var copy = addr
    return withUnsafePointer(to: &copy) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
}

public enum ResourceLimits {
    /// macOS assegna alle app solo 256 descrittori di file: troppo pochi per sondare
    /// decine di host in parallelo. Li alziamo (entro il limite rigido).
    public static func raiseOpenFiles(to target: rlim_t = 4096) {
        var limit = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &limit) == 0, limit.rlim_cur < target else { return }
        limit.rlim_cur = min(target, limit.rlim_max)
        _ = setrlimit(RLIMIT_NOFILE, &limit)
    }
}

enum Shell {
    static func run(_ path: String, _ arguments: [String]) -> (status: Int32, output: String)? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}

// MARK: - ICMP (tramite /sbin/ping, non richiede privilegi di root)

public enum Ping {
    /// Restituisce la latenza in ms, oppure nil se l'host non risponde.
    public static func once(_ ip: IPv4, timeoutMs: Int) -> Double? {
        guard let result = Shell.run("/sbin/ping", ["-n", "-q", "-c", "1", "-W", String(timeoutMs), "-t", "2", ip.description]),
              result.status == 0 else { return nil }
        return parseLatency(result.output) ?? 0
    }

    /// Con -q l'output termina con "round-trip min/avg/max/stddev = 1.234/1.234/1.234/0.000 ms".
    static func parseLatency(_ output: String) -> Double? {
        if let range = output.range(of: #"= [0-9.]+/"#, options: .regularExpression) {
            return Double(output[range].dropFirst(2).dropLast())
        }
        if let range = output.range(of: #"time=[0-9.]+"#, options: .regularExpression) {
            return Double(output[range].dropFirst(5))
        }
        return nil
    }
}

// MARK: - TCP connect scan (tutte le porte in parallelo con un solo poll)

public struct TCPProbeResult: Sendable {
    public var openPorts: [UInt16] = []
    /// true se l'host ha risposto in qualunque modo (anche RST = porta chiusa ma host vivo).
    public var hostResponded = false
}

public enum TCPProbe {
    public static func probe(_ ip: IPv4, ports: [UInt16], timeout: TimeInterval) -> TCPProbeResult {
        var result = TCPProbeResult()
        var pending: [pollfd] = []
        var portForFD: [Int32: UInt16] = [:]

        for port in ports {
            let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard fd >= 0 else { continue }
            var one: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK)

            let rc = withSockaddr(ip.makeSockaddr(port: port)) { connect(fd, $0, $1) }
            if rc == 0 {
                result.openPorts.append(port)
                result.hostResponded = true
                close(fd)
                continue
            }
            let err = errno
            if err == EINPROGRESS {
                pending.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                portForFD[fd] = port
            } else {
                if err == ECONNREFUSED { result.hostResponded = true }
                close(fd)
            }
        }

        let deadline = Date().addingTimeInterval(timeout)
        while !pending.isEmpty {
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { break }
            let ready = poll(&pending, nfds_t(pending.count), Int32(max(1, remaining * 1000)))
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 { break }

            var stillWaiting: [pollfd] = []
            for entry in pending {
                if entry.revents == 0 {
                    stillWaiting.append(entry)
                    continue
                }
                var soError: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                _ = getsockopt(entry.fd, SOL_SOCKET, SO_ERROR, &soError, &length)
                if soError == 0, let port = portForFD[entry.fd] {
                    result.openPorts.append(port)
                    result.hostResponded = true
                } else if soError == ECONNREFUSED {
                    result.hostResponded = true
                }
                close(entry.fd)
            }
            pending = stillWaiting
        }
        pending.forEach { close($0.fd) }
        result.openPorts.sort()
        return result
    }
}

// MARK: - UDP richiesta/risposta singola

enum UDP {
    static func request(_ ip: IPv4, port: UInt16, payload: [UInt8], timeout: TimeInterval) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - floor(timeout)) * 1_000_000))
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let sent = withSockaddr(ip.makeSockaddr(port: port)) { address, length in
            payload.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, address, length) }
        }
        guard sent == payload.count else { return nil }

        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 2048)
        while deadline.timeIntervalSinceNow > 0 {
            var from = sockaddr_in()
            var fromLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let received = buffer.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &from) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, raw.baseAddress, raw.count, 0, $0, &fromLength)
                    }
                }
            }
            if received <= 0 { return nil }   // timeout o errore
            if UInt32(bigEndian: from.sin_addr.s_addr) == ip.raw {
                return Array(buffer[0..<received])
            }
        }
        return nil
    }
}

// MARK: - NetBIOS (nome dei PC Windows / Samba, come fa Advanced IP Scanner)

public struct NetBIOSInfo: Equatable, Sendable {
    public var name: String?
    public var workgroup: String?
    public var mac: String?
}

public enum NetBIOS {
    public static func query(_ ip: IPv4, timeout: TimeInterval) -> NetBIOSInfo? {
        guard let response = UDP.request(ip, port: 137, payload: statusRequest(), timeout: timeout) else { return nil }
        return parse(response)
    }

    static func statusRequest(transactionID: UInt16 = .random(in: 1...UInt16.max)) -> [UInt8] {
        var packet: [UInt8] = [UInt8(transactionID >> 8), UInt8(transactionID & 0xFF),
                               0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20]
        var name = [UInt8](repeating: 0, count: 16)
        name[0] = 0x2A   // "*"
        for byte in name {
            packet.append(0x41 + (byte >> 4))
            packet.append(0x41 + (byte & 0x0F))
        }
        packet += [0x00, 0x00, 0x21, 0x00, 0x01]   // terminatore, tipo NBSTAT, classe IN
        return packet
    }

    static func parse(_ d: [UInt8]) -> NetBIOSInfo? {
        guard d.count > 12 else { return nil }
        var offset = 12
        if d[offset] == 0x20 {
            offset += 34
        } else if d[offset] & 0xC0 == 0xC0 {
            offset += 2
        } else {
            return nil
        }
        offset += 10   // tipo(2) classe(2) ttl(4) rdlength(2)
        guard offset < d.count else { return nil }
        let count = Int(d[offset])
        offset += 1

        var info = NetBIOSInfo()
        let trimSet = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\0"))
        for _ in 0..<count {
            guard offset + 18 <= d.count else { break }
            let rawName = String(bytes: d[offset..<(offset + 15)], encoding: .isoLatin1) ?? ""
            let name = rawName.trimmingCharacters(in: trimSet)
            let suffix = d[offset + 15]
            let flags = UInt16(d[offset + 16]) << 8 | UInt16(d[offset + 17])
            let isGroup = flags & 0x8000 != 0
            if suffix == 0x00, !name.isEmpty {
                if isGroup {
                    if info.workgroup == nil { info.workgroup = name }
                } else if info.name == nil {
                    info.name = name
                }
            }
            offset += 18
        }
        if offset + 6 <= d.count {
            let mac = Array(d[offset..<(offset + 6)])
            let formatted = MACAddress.format(mac)
            if MACAddress.isUsable(formatted) { info.mac = formatted }
        }
        return (info.name == nil && info.workgroup == nil) ? nil : info
    }
}

// MARK: - mDNS / Bonjour (nomi .local di Mac, iPhone, stampanti, Linux con Avahi)

public enum MDNS {
    /// Interroga direttamente l'host sulla porta 5353 con una query PTR "legacy unicast".
    public static func reverseLookup(_ ip: IPv4, timeout: TimeInterval) -> String? {
        guard let response = UDP.request(ip, port: 5353, payload: DNSMessage.ptrQuery(for: ip), timeout: timeout) else { return nil }
        return DNSMessage.firstPTR(in: response).map(cleanName)
    }

    static func cleanName(_ name: String) -> String {
        var n = name
        if n.hasSuffix(".") { n.removeLast() }
        return n
    }
}

enum DNSMessage {
    static func ptrQuery(for ip: IPv4, id: UInt16 = .random(in: 1...UInt16.max)) -> [UInt8] {
        var q: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        for label in ip.reverseDNSName.split(separator: ".") {
            q.append(UInt8(label.utf8.count))
            q += Array(label.utf8)
        }
        q += [0x00, 0x00, 0x0C, 0x00, 0x01]   // fine nome, tipo PTR, classe IN
        return q
    }

    /// Legge un nome DNS (con supporto ai puntatori di compressione). Restituisce il nome e l'offset successivo.
    static func readName(_ d: [UInt8], at start: Int) -> (name: String, next: Int)? {
        var labels: [String] = []
        var offset = start
        var next = start
        var jumped = false
        var hops = 0
        while true {
            guard offset < d.count else { return nil }
            let length = Int(d[offset])
            if length == 0 {
                if !jumped { next = offset + 1 }
                break
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < d.count else { return nil }
                let pointer = ((length & 0x3F) << 8) | Int(d[offset + 1])
                if !jumped { next = offset + 2 }
                jumped = true
                hops += 1
                guard hops < 32 else { return nil }
                offset = pointer
                continue
            }
            guard offset + 1 + length <= d.count else { return nil }
            labels.append(String(decoding: d[(offset + 1)..<(offset + 1 + length)], as: UTF8.self))
            offset += 1 + length
        }
        return (labels.joined(separator: "."), next)
    }

    static func firstPTR(in d: [UInt8]) -> String? {
        guard d.count >= 12 else { return nil }
        func u16(_ i: Int) -> Int { Int(d[i]) << 8 | Int(d[i + 1]) }
        let questions = u16(4)
        let records = u16(6) + u16(8) + u16(10)
        var offset = 12
        for _ in 0..<questions {
            guard let question = readName(d, at: offset) else { return nil }
            offset = question.next + 4
        }
        for _ in 0..<records {
            guard let record = readName(d, at: offset), record.next + 10 <= d.count else { return nil }
            let next = record.next
            let type = u16(next)
            let rdLength = u16(next + 8)
            let rdata = next + 10
            guard rdata + rdLength <= d.count else { return nil }
            if type == 12, let target = readName(d, at: rdata), !target.name.isEmpty {
                return target.name
            }
            offset = rdata + rdLength
        }
        return nil
    }
}

// MARK: - DNS inverso classico

public enum ReverseDNS {
    public static func lookup(_ ip: IPv4) -> String? {
        let size = Int(NI_MAXHOST)
        var host = [CChar](repeating: 0, count: size)
        let rc = withSockaddr(ip.makeSockaddr(port: 0)) { address, length in
            getnameinfo(address, length, &host, socklen_t(size), nil, 0, NI_NAMEREQD)
        }
        guard rc == 0 else { return nil }
        var name = String(cString: host)
        if name.hasSuffix(".") { name.removeLast() }
        return (name.isEmpty || name == ip.description) ? nil : name
    }
}

// MARK: - Tabella ARP

public struct ARPEntry: Equatable, Sendable {
    public let ip: IPv4
    public let mac: String
    public let interface: String
}

public enum ARPTable {
    public static func read() -> [ARPEntry] {
        guard let result = Shell.run("/usr/sbin/arp", ["-an"]) else { return [] }
        return parse(result.output)
    }

    /// Righe tipo: "? (192.168.10.23) at 0:11:32:a:b:c on en0 ifscope [ethernet]"
    public static func parse(_ output: String) -> [ARPEntry] {
        let pattern = #"\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\) at ([0-9a-fA-F:]+) on ([A-Za-z0-9]+)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let ns = output as NSString
        return regex.matches(in: output, range: NSRange(location: 0, length: ns.length)).compactMap { match in
            guard let ip = IPv4(ns.substring(with: match.range(at: 1))),
                  let mac = MACAddress.normalize(ns.substring(with: match.range(at: 2))),
                  MACAddress.isUsable(mac) else { return nil }
            return ARPEntry(ip: ip, mac: mac, interface: ns.substring(with: match.range(at: 3)))
        }
    }
}

// MARK: - Wake-on-LAN

public enum WakeOnLAN {
    public enum WOLError: LocalizedError {
        case invalidMAC(String)
        case socketFailed

        public var errorDescription: String? {
            switch self {
            case .invalidMAC(let mac): return "Indirizzo MAC non valido: \(mac)"
            case .socketFailed: return "Impossibile inviare il pacchetto Wake-on-LAN."
            }
        }
    }

    public static func magicPacket(for mac: String) throws -> [UInt8] {
        guard let bytes = MACAddress.bytes(mac) else { throw WOLError.invalidMAC(mac) }
        var packet = [UInt8](repeating: 0xFF, count: 6)
        for _ in 0..<16 { packet += bytes }
        return packet
    }

    public static func send(mac: String, broadcasts: [IPv4]) throws {
        let packet = try magicPacket(for: mac)
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw WOLError.socketFailed }
        defer { close(fd) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))

        var delivered = false
        for target in Set(broadcasts + [IPv4(raw: .max)]) {
            for port: UInt16 in [9, 7] {
                let sent = withSockaddr(target.makeSockaddr(port: port)) { address, length in
                    packet.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, address, length) }
                }
                if sent == packet.count { delivered = true }
            }
        }
        if !delivered { throw WOLError.socketFailed }
    }
}
