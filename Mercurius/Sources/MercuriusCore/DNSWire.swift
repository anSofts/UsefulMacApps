import Darwin
import Foundation

/// Codifica e decodifica del formato binario DNS (RFC 1035, EDNS0 RFC 6891).
enum DNSWire {
    static func be16(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }

    /// Costruisce una query con EDNS0 (payload 1232 byte, il valore raccomandato dal "DNS Flag Day 2020")
    /// e il bit AD, che chiede al resolver di dire se ha validato la risposta con DNSSEC (RFC 6840 §5.7).
    static func buildQuery(name: String, type: UInt16, id: UInt16, recursionDesired: Bool) throws -> [UInt8] {
        var packet: [UInt8] = []
        packet += be16(id)
        var flags: UInt16 = 0x0020                      // AD
        if recursionDesired { flags |= 0x0100 }         // RD
        packet += be16(flags)
        packet += be16(1)   // QDCOUNT
        packet += be16(0)   // ANCOUNT
        packet += be16(0)   // NSCOUNT
        packet += be16(1)   // ARCOUNT (OPT)
        packet += try encodeName(name)
        packet += be16(type)
        packet += be16(1)   // classe IN
        // Record OPT (EDNS0)
        packet += [0x00]                // nome radice
        packet += be16(41)              // tipo OPT
        packet += be16(1232)            // dimensione payload UDP
        packet += [0x00, 0x00]          // rcode esteso, versione
        packet += be16(0)               // flag (DO=0)
        packet += be16(0)               // lunghezza dati
        return packet
    }

    static func encodeName(_ name: String) throws -> [UInt8] {
        var trimmed = name.trimmingCharacters(in: .whitespaces)
        if trimmed.hasSuffix(".") { trimmed.removeLast() }
        if trimmed.isEmpty { return [0] }
        guard trimmed.allSatisfy({ $0.isASCII }) else { throw DNSError.invalidName(name) }
        var out: [UInt8] = []
        for label in trimmed.split(separator: ".", omittingEmptySubsequences: false) {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63 else { throw DNSError.invalidName(name) }
            out.append(UInt8(bytes.count))
            out += bytes
        }
        out.append(0)
        guard out.count <= 255 else { throw DNSError.invalidName(name) }
        return out
    }

    static func messageID(_ data: [UInt8]) -> UInt16? {
        guard data.count >= 2 else { return nil }
        return UInt16(data[0]) << 8 | UInt16(data[1])
    }

    // MARK: Decodifica

    static func parse(_ d: [UInt8], server: String, elapsedMs: Double) throws -> DNSResponse {
        guard d.count >= 12 else { throw DNSError.malformed }
        func u16(_ i: Int) -> UInt16 { UInt16(d[i]) << 8 | UInt16(d[i + 1]) }

        let flags = u16(2)
        let questions = Int(u16(4))
        let answerCount = Int(u16(6))
        let authorityCount = Int(u16(8))

        var offset = 12
        for _ in 0..<questions {
            let question = try readName(d, at: offset)
            offset = question.next + 4
            guard offset <= d.count else { throw DNSError.malformed }
        }

        func readSection(_ count: Int) throws -> [DNSRecord] {
            var records: [DNSRecord] = []
            for _ in 0..<count {
                let parsed = try parseRecord(d, at: offset)
                offset = parsed.next
                if let record = parsed.record { records.append(record) }
            }
            return records
        }

        let answers = try readSection(answerCount)
        // Se la sezione authority è corrotta teniamo comunque le risposte.
        let authority = (try? readSection(authorityCount)) ?? []

        return DNSResponse(
            rcode: UInt8(flags & 0x000F),
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            authenticatedData: flags & 0x0020 != 0,
            answers: answers,
            authority: authority,
            server: server,
            elapsedMs: elapsedMs
        )
    }

    /// Legge un nome (con i puntatori di compressione). Restituisce il nome senza punto finale.
    static func readName(_ d: [UInt8], at start: Int) throws -> (name: String, next: Int) {
        var labels: [String] = []
        var offset = start
        var next = start
        var jumped = false
        var hops = 0
        while true {
            guard offset < d.count else { throw DNSError.malformed }
            let length = Int(d[offset])
            if length == 0 {
                if !jumped { next = offset + 1 }
                break
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < d.count else { throw DNSError.malformed }
                let pointer = ((length & 0x3F) << 8) | Int(d[offset + 1])
                if !jumped { next = offset + 2 }
                jumped = true
                hops += 1
                guard hops < 64, pointer < d.count else { throw DNSError.malformed }
                offset = pointer
                continue
            }
            guard length <= 63, offset + 1 + length <= d.count else { throw DNSError.malformed }
            labels.append(String(decoding: d[(offset + 1)..<(offset + 1 + length)], as: UTF8.self))
            offset += 1 + length
        }
        return (labels.joined(separator: "."), next)
    }

    static func parseRecord(_ d: [UInt8], at start: Int) throws -> (record: DNSRecord?, next: Int) {
        let owner = try readName(d, at: start)
        var o = owner.next
        guard o + 10 <= d.count else { throw DNSError.malformed }
        func u16(_ i: Int) -> UInt16 { UInt16(d[i]) << 8 | UInt16(d[i + 1]) }
        func u32(_ i: Int) -> UInt32 {
            UInt32(d[i]) << 24 | UInt32(d[i + 1]) << 16 | UInt32(d[i + 2]) << 8 | UInt32(d[i + 3])
        }
        let type = u16(o)
        let ttl = u32(o + 4)
        let rdLength = Int(u16(o + 8))
        o += 10
        let rdEnd = o + rdLength
        guard rdEnd <= d.count else { throw DNSError.malformed }

        if type == 41 { return (nil, rdEnd) }   // OPT: non è un record da mostrare

        let rdata = Array(d[o..<rdEnd])
        var value = ""
        var txtStrings: [String] = []
        var target: String?
        var preference: UInt16?
        var soaSerial: UInt32?
        var caaTag: String?
        var caaValue: String?

        switch type {
        case RRType.a.rawValue where rdLength == 4:
            value = rdata.map { String($0) }.joined(separator: ".")

        case RRType.aaaa.rawValue where rdLength == 16:
            value = ipv6String(rdata)

        case RRType.ns.rawValue, RRType.cname.rawValue, RRType.ptr.rawValue:
            let name = try readName(d, at: o).name
            target = name
            value = name + "."

        case RRType.mx.rawValue where rdLength >= 3:
            let pref = u16(o)
            let host = try readName(d, at: o + 2).name
            preference = pref
            target = host
            value = "\(pref) \(host)."

        case RRType.txt.rawValue:
            var i = 0
            while i < rdata.count {
                let length = Int(rdata[i])
                guard i + 1 + length <= rdata.count else { break }
                txtStrings.append(String(decoding: rdata[(i + 1)..<(i + 1 + length)], as: UTF8.self))
                i += 1 + length
            }
            value = txtStrings.map { "\"\($0)\"" }.joined(separator: " ")

        case RRType.soa.rawValue:
            let mname = try readName(d, at: o)
            let rname = try readName(d, at: mname.next)
            let n = rname.next
            guard n + 20 <= rdEnd else { throw DNSError.malformed }
            let serial = u32(n)
            soaSerial = serial
            value = "\(mname.name). \(rname.name). \(serial) \(u32(n + 4)) \(u32(n + 8)) \(u32(n + 12)) \(u32(n + 16))"

        case RRType.srv.rawValue where rdLength >= 7:
            let host = try readName(d, at: o + 6).name
            target = host
            value = "\(u16(o)) \(u16(o + 2)) \(u16(o + 4)) \(host)."

        case RRType.ds.rawValue where rdLength >= 4:
            let digest = rdata[4...].map { String(format: "%02X", $0) }.joined()
            value = "\(u16(o)) \(rdata[2]) \(rdata[3]) \(digest)"

        case RRType.dnskey.rawValue where rdLength >= 4:
            let key = Data(rdata[4...]).base64EncodedString()
            value = "\(u16(o)) \(rdata[2]) \(rdata[3]) \(key)"

        case RRType.caa.rawValue where rdLength >= 2:
            let tagLength = Int(rdata[1])
            if 2 + tagLength <= rdata.count {
                let tag = String(decoding: rdata[2..<(2 + tagLength)], as: UTF8.self)
                let content = String(decoding: rdata[(2 + tagLength)...], as: UTF8.self)
                caaTag = tag.lowercased()
                caaValue = content
                value = "\(rdata[0]) \(tag) \"\(content)\""
            }

        default:
            value = "\\# \(rdLength) " + rdata.map { String(format: "%02X", $0) }.joined()
        }

        let record = DNSRecord(name: owner.name, type: type, ttl: ttl, value: value,
                               txtStrings: txtStrings, target: target, preference: preference,
                               soaSerial: soaSerial, caaTag: caaTag, caaValue: caaValue)
        return (record, rdEnd)
    }

    static func ipv6String(_ bytes: [UInt8]) -> String {
        var address = in6_addr()
        withUnsafeMutableBytes(of: &address) { raw in
            for i in 0..<16 { raw[i] = bytes[i] }
        }
        let size = Int(INET6_ADDRSTRLEN)
        var buffer = [CChar](repeating: 0, count: size)
        let ok = withUnsafePointer(to: &address) { pointer in
            inet_ntop(AF_INET6, UnsafeRawPointer(pointer), &buffer, socklen_t(size)) != nil
        }
        return ok ? String(cString: buffer) : bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Nome per la query PTR di un IPv4: 1.2.3.4 -> 4.3.2.1.in-addr.arpa
    static func reverseName(ipv4: String) -> String {
        ipv4.split(separator: ".").reversed().joined(separator: ".") + ".in-addr.arpa"
    }
}
