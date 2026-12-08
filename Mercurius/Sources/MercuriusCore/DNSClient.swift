import Darwin
import Foundation

/// Client DNS minimale ma completo: interroga un server preciso (resolver o autoritativo),
/// UDP con EDNS0 e ripiego automatico su TCP se la risposta è troncata.
///
/// Scriverlo "a mano" invece di usare il resolver di sistema serve a due cose che un sysadmin vuole:
/// scegliere QUALE server interrogare (confronto tra resolver, propagazione, server autoritativi)
/// e vedere i flag grezzi (AA, AD, TC, rcode).
public final class DNSClient: @unchecked Sendable {
    public var timeout: TimeInterval = 2.5
    public var attempts = 2

    private var cache: [String: DNSResponse] = [:]
    private let lock = NSLock()

    public init() {}

    public func clearCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }

    public func query(_ name: String, _ type: RRType, server: Resolver, recursion: Bool = true) throws -> DNSResponse {
        try query(name, typeCode: type.rawValue, server: server.address, recursion: recursion)
    }

    public func query(_ name: String, typeCode: UInt16, server: String, recursion: Bool = true) throws -> DNSResponse {
        let key = "\(name.lowercased())|\(typeCode)|\(server)|\(recursion)"
        lock.lock()
        if let cached = cache[key] { lock.unlock(); return cached }
        lock.unlock()

        var lastError: Error = DNSError.timeout(server)
        for _ in 0..<max(1, attempts) {
            do {
                let id = UInt16.random(in: 0...UInt16.max)
                let packet = try DNSWire.buildQuery(name: name, type: typeCode, id: id, recursionDesired: recursion)
                let start = Date()
                var raw = try udpExchange(packet, id: id, server: server)
                var response = try DNSWire.parse(raw, server: server, elapsedMs: Date().timeIntervalSince(start) * 1000)
                if response.truncated {
                    raw = try tcpExchange(packet, id: id, server: server)
                    response = try DNSWire.parse(raw, server: server, elapsedMs: Date().timeIntervalSince(start) * 1000)
                }
                lock.lock(); cache[key] = response; lock.unlock()
                return response
            } catch let error as DNSError {
                lastError = error
                if case .timeout = error { continue }   // solo i timeout meritano un nuovo tentativo
                throw error
            }
        }
        throw lastError
    }

    // MARK: Scorciatoie usate dagli analizzatori (errori = risultato vuoto)

    public func txt(_ name: String, via server: Resolver) -> (values: [String], response: DNSResponse?) {
        guard let response = try? query(name, .txt, server: server) else { return ([], nil) }
        return (response.txtValues, response)
    }

    public func addresses(_ name: String, via server: Resolver) -> [String] {
        guard let response = try? query(name, .a, server: server) else { return [] }
        return response.records(.a).map(\.value)
    }

    public func ipv6Addresses(_ name: String, via server: Resolver) -> [String] {
        guard let response = try? query(name, .aaaa, server: server) else { return [] }
        return response.records(.aaaa).map(\.value)
    }

    public func ptr(_ ipv4: String, via server: Resolver) -> [String] {
        guard let response = try? query(DNSWire.reverseName(ipv4: ipv4), .ptr, server: server) else { return [] }
        return response.records(.ptr).compactMap(\.target)
    }

    // MARK: Trasporto

    private func makeAddress(_ server: String, port: UInt16 = 53) throws -> sockaddr_in {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, server, &address.sin_addr) == 1 else { throw DNSError.invalidServer(server) }
        return address
    }

    private func withSockaddr<T>(_ address: sockaddr_in, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var copy = address
        return withUnsafePointer(to: &copy) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    private func setTimeout(_ fd: Int32, _ option: Int32, _ seconds: TimeInterval) {
        var tv = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - floor(seconds)) * 1_000_000))
        _ = setsockopt(fd, SOL_SOCKET, option, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    private func udpExchange(_ packet: [UInt8], id: UInt16, server: String) throws -> [UInt8] {
        let address = try makeAddress(server)
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw DNSError.network("socket UDP") }
        defer { close(fd) }
        setTimeout(fd, SO_RCVTIMEO, timeout)

        let sent = withSockaddr(address) { sa, length in
            packet.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, sa, length) }
        }
        guard sent == packet.count else { throw DNSError.network("invio a \(server) non riuscito") }

        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 4096)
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
            if received <= 0 { throw DNSError.timeout(server) }
            let data = Array(buffer[0..<received])
            // Accetta solo la risposta giusta: stesso server e stesso ID (difesa da risposte spurie).
            if from.sin_addr.s_addr == address.sin_addr.s_addr, DNSWire.messageID(data) == id {
                return data
            }
        }
        throw DNSError.timeout(server)
    }

    /// DNS su TCP (RFC 7766): messaggio preceduto da 2 byte di lunghezza.
    private func tcpExchange(_ packet: [UInt8], id: UInt16, server: String) throws -> [UInt8] {
        let address = try makeAddress(server)
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw DNSError.network("socket TCP") }
        defer { close(fd) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        // connect non bloccante con timeout
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = withSockaddr(address) { connect(fd, $0, $1) }
        if rc != 0 {
            guard errno == EINPROGRESS else { throw DNSError.network("connessione TCP a \(server) rifiutata") }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pfd, 1, Int32(timeout * 1000))
            guard ready > 0 else { throw DNSError.timeout(server) }
            var soError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length)
            guard soError == 0 else { throw DNSError.network("connessione TCP a \(server) fallita") }
        }
        _ = fcntl(fd, F_SETFL, flags)   // torna bloccante, con timeout sulle letture
        setTimeout(fd, SO_RCVTIMEO, timeout)
        setTimeout(fd, SO_SNDTIMEO, timeout)

        let message = DNSWire.be16(UInt16(packet.count)) + packet
        let written = message.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        guard written == message.count else { throw DNSError.network("invio TCP non riuscito") }

        let header = try readExactly(fd, 2, server: server)
        let length = Int(header[0]) << 8 | Int(header[1])
        let data = try readExactly(fd, length, server: server)
        guard DNSWire.messageID(data) == id else { throw DNSError.malformed }
        return data
    }

    private func readExactly(_ fd: Int32, _ count: Int, server: String) throws -> [UInt8] {
        var result: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 4096)
        while result.count < count {
            let wanted = min(chunk.count, count - result.count)
            let n = chunk.withUnsafeMutableBytes { recv(fd, $0.baseAddress, wanted, 0) }
            if n <= 0 { throw DNSError.timeout(server) }
            result += chunk[0..<n]
        }
        return result
    }
}

// MARK: - Ricerca della zona e dei server autoritativi

public struct ZoneInfo: Sendable {
    public let apex: String
    public let nameservers: [(name: String, addresses: [String])]
    public let soa: DNSRecord?

    public var authoritativeResolvers: [Resolver] {
        nameservers.flatMap { ns in
            ns.addresses.map { Resolver(name: "\(ns.name) (autoritativo)", address: $0, isPublic: false) }
        }
    }
}

extension DNSClient {
    /// Trova l'apice della zona che contiene `name` (dove sta il SOA) e i suoi nameserver.
    public func locateZone(for name: String, via resolver: Resolver) -> ZoneInfo? {
        var candidate = name.lowercased()
        var apex: String?
        var soa: DNSRecord?
        for _ in 0..<10 {
            guard let response = try? query(candidate, .soa, server: resolver) else { return nil }
            if let record = response.records(.soa).first {
                apex = record.name
                soa = record
                break
            }
            // Nella sezione authority, il SOA indica l'apice della zona che contiene il nome.
            if let record = response.authority.first(where: { $0.type == RRType.soa.rawValue }) {
                apex = record.name
                soa = record
                break
            }
            guard let dot = candidate.firstIndex(of: ".") else { break }
            candidate = String(candidate[candidate.index(after: dot)...])
            if !candidate.contains(".") { break }
        }
        guard let zone = apex, !zone.isEmpty else { return nil }

        let nsNames = ((try? query(zone, .ns, server: resolver))?.records(.ns).compactMap(\.target) ?? []).sorted()
        let servers = nsNames.map { (name: $0, addresses: addresses($0, via: resolver)) }
        return ZoneInfo(apex: zone, nameservers: servers, soa: soa)
    }
}
