import XCTest
@testable import NetScannerCore

final class TargetParserTests: XCTestCase {
    func testCIDRExcludesNetworkAndBroadcast() throws {
        let hosts = try TargetParser.parse("192.168.10.0/24")
        XCTAssertEqual(hosts.count, 254)
        XCTAssertEqual(hosts.first?.description, "192.168.10.1")
        XCTAssertEqual(hosts.last?.description, "192.168.10.254")
    }

    func testShortAndFullRanges() throws {
        XCTAssertEqual(try TargetParser.parse("192.168.10.20-25").count, 6)
        XCTAssertEqual(try TargetParser.parse("10.0.0.250-10.0.1.5").count, 12)
    }

    func testMultipleTokensAreDeduplicated() throws {
        let hosts = try TargetParser.parse("192.168.10.23, 192.168.10.20-25; 192.168.10.23")
        XCTAssertEqual(hosts.count, 6)
    }

    func testInvalidInput() {
        XCTAssertThrowsError(try TargetParser.parse("192.168.10.300"))
        XCTAssertThrowsError(try TargetParser.parse("192.168.10.50-10"))
        XCTAssertThrowsError(try TargetParser.parse("10.0.0.0/8"))
        XCTAssertThrowsError(try TargetParser.parse("   "))
    }
}

final class ParsingTests: XCTestCase {
    func testARPOutput() {
        let output = """
        ? (192.168.10.1) at 4:d9:f5:1:2:3 on en0 ifscope [ethernet]
        ? (192.168.10.23) at 0:11:32:ab:cd:ef on en0 ifscope [ethernet]
        ? (192.168.10.99) at (incomplete) on en0 ifscope [ethernet]
        ? (192.168.10.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
        """
        let entries = ARPTable.parse(output)
        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[1].ip.description, "192.168.10.23")
        XCTAssertEqual(entries[1].mac, "00:11:32:AB:CD:EF")
    }

    func testMACHelpers() {
        XCTAssertEqual(MACAddress.normalize("0-11-32-a-b-c"), "00:11:32:0A:0B:0C")
        XCTAssertEqual(MACAddress.normalize("001132.0a0b0c"), "00:11:32:0A:0B:0C")
        XCTAssertNil(MACAddress.normalize("zz:11:32:0a:0b:0c"))
        XCTAssertTrue(MACAddress.isRandomized("DA:A1:19:00:00:01"))
        XCTAssertFalse(MACAddress.isRandomized("00:11:32:00:00:01"))
    }

    func testOUIParsingBothFormats() {
        let ieee = "00-11-32   (hex)\t\tSynology Incorporated\n001132     (base 16)\t\tSynology Incorporated\n"
        let wireshark = "# commento\n00:11:32\tSynology\tSynology Incorporated\n00:55:DA:00/28\tX\tY\n"
        XCTAssertEqual(OUIDatabase.parse(ieee)["001132"], "Synology Incorporated")
        XCTAssertEqual(OUIDatabase.parse(wireshark)["001132"], "Synology Incorporated")
        XCTAssertEqual(OUIDatabase.parse(wireshark).count, 1)
    }

    func testNetBIOSResponse() {
        var packet: [UInt8] = [0x13, 0x37, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]
        packet += [0x20] + [UInt8](repeating: 0x41, count: 32) + [0x00]
        packet += [0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x41]
        packet += [2]
        packet += Array("NAS-UFFICIO     ".utf8.prefix(15)) + [0x00, 0x04, 0x00]   // nome univoco
        packet += Array("WORKGROUP      ".utf8.prefix(15)) + [0x00, 0x84, 0x00]   // gruppo
        packet += [0x00, 0x11, 0x32, 0xAB, 0xCD, 0xEF]
        let info = NetBIOS.parse(packet)
        XCTAssertEqual(info?.name, "NAS-UFFICIO")
        XCTAssertEqual(info?.workgroup, "WORKGROUP")
        XCTAssertEqual(info?.mac, "00:11:32:AB:CD:EF")
    }

    func testDNSPTRWithCompression() {
        let ip = IPv4("192.168.10.23")!
        var response = DNSMessage.ptrQuery(for: ip, id: 0x1234)
        response[2] = 0x84
        response[7] = 1   // 1 risposta
        response += [0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 120]
        let rdata: [UInt8] = [6] + Array("ds-923".utf8) + [5] + Array("local".utf8) + [0]
        response += [0x00, UInt8(rdata.count)] + rdata
        XCTAssertEqual(DNSMessage.firstPTR(in: response), "ds-923.local")
    }

    func testPingLatency() {
        let output = "round-trip min/avg/max/stddev = 1.234/1.234/1.234/0.000 ms"
        XCTAssertEqual(Ping.parseLatency(output), 1.234)
    }

    func testMagicPacket() throws {
        let packet = try WakeOnLAN.magicPacket(for: "00:11:32:AB:CD:EF")
        XCTAssertEqual(packet.count, 102)
        XCTAssertEqual(Array(packet[0..<6]), [UInt8](repeating: 0xFF, count: 6))
        XCTAssertEqual(Array(packet[96..<102]), [0x00, 0x11, 0x32, 0xAB, 0xCD, 0xEF])
    }

    func testCSVEscaping() {
        var host = HostResult(ip: IPv4("192.168.10.23")!)
        host.netbiosName = "NAS; \"ufficio\""
        let csv = CSVExporter.csv([host])
        XCTAssertTrue(csv.contains("\"NAS; \"\"ufficio\"\"\";192.168.10.23"))
    }
}
