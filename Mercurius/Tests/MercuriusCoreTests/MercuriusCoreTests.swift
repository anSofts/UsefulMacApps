import XCTest
@testable import MercuriusCore

// I vettori DNS sono pacchetti reali generati con dnslib; le chiavi RSA con openssl.

private func hex(_ string: String) -> [UInt8] {
    var bytes: [UInt8] = []
    var index = string.startIndex
    while index < string.endIndex {
        let next = string.index(index, offsetBy: 2)
        bytes.append(UInt8(string[index..<next], radix: 16)!)
        index = next
    }
    return bytes
}

final class DNSWireTests: XCTestCase {
    func testQueryEncoding() throws {
        let packet = try DNSWire.buildQuery(name: "example.com", type: RRType.mx.rawValue, id: 0xABCD, recursionDesired: true)
        XCTAssertEqual(Array(packet[0..<4]), [0xAB, 0xCD, 0x01, 0x20])           // ID, RD + AD
        XCTAssertEqual(Array(packet[10..<12]), [0x00, 0x01])                        // ARCOUNT = 1 (OPT)
        XCTAssertEqual(Array(packet[12..<25]), [7] + Array("example".utf8) + [3] + Array("com".utf8) + [0])
        XCTAssertEqual(packet.count, 12 + 13 + 4 + 11)
    }

    func testInvalidNames() {
        XCTAssertThrowsError(try DNSWire.encodeName("città.it"))
        XCTAssertThrowsError(try DNSWire.encodeName("a..b"))
        XCTAssertThrowsError(try DNSWire.encodeName(String(repeating: "x", count: 64) + ".com"))
    }

    func testMXWithCompression() throws {
        let data = hex("123485a00001000200000000076578616d706c6503636f6d00000f0001c00c000f00010000012c0009000a046d61696cc00cc00c000f00010000012c000b0014066261636b7570c00c")
        let response = try DNSWire.parse(data, server: "test", elapsedMs: 1)
        XCTAssertTrue(response.authenticatedData)
        XCTAssertTrue(response.authoritative)
        let mx = response.records(.mx)
        XCTAssertEqual(mx.count, 2)
        XCTAssertEqual(mx[0].target, "mail.example.com")
        XCTAssertEqual(mx[0].preference, 10)
        XCTAssertEqual(mx[1].target, "backup.example.com")
        XCTAssertEqual(mx[1].value, "20 backup.example.com.")
        XCTAssertEqual(mx[0].name, "example.com")
    }

    func testTXTSplitStringsAreJoinedWithoutSpaces() throws {
        let data = hex("432185800001000100000000076578616d706c6503636f6d0000100001c00c001000010000003c00361f763d7370663120696e636c7564653a5f7370662e676f6f676c652e636f6d20156970343a3139322e302e322e302f3234202d616c6c")
        let response = try DNSWire.parse(data, server: "test", elapsedMs: 1)
        let record = try XCTUnwrap(response.records(.txt).first)
        XCTAssertEqual(record.txtStrings.count, 2)
        XCTAssertEqual(record.txt, "v=spf1 include:_spf.google.com ip4:192.0.2.0/24 -all")
    }

    func testNXDomainWithSOAInAuthority() throws {
        let data = hex("00018583000100000001000003737562076578616d706c6503636f6d0000010001c0100006000100000e100027036e7331c0100a686f73746d6173746572c01078c3ff5100001c2000000e10001275000000012c")
        let response = try DNSWire.parse(data, server: "test", elapsedMs: 1)
        XCTAssertTrue(response.isNXDomain)
        let soa = try XCTUnwrap(response.authority.first)
        XCTAssertEqual(soa.name, "example.com")               // puntatore a metà del nome della domanda
        XCTAssertEqual(soa.soaSerial, 2026110801)
        XCTAssertTrue(soa.value.hasPrefix("ns1.example.com. hostmaster.example.com. 2026110801"))
    }

    func testCAA() throws {
        let data = hex("000285800001000100000000076578616d706c6503636f6d0001010001c00c010100010000012c0016000569737375656c657473656e63727970742e6f7267")
        let record = try XCTUnwrap(try DNSWire.parse(data, server: "test", elapsedMs: 1).records(.caa).first)
        XCTAssertEqual(record.caaTag, "issue")
        XCTAssertEqual(record.caaValue, "letsencrypt.org")
    }

    func testMalformedPacketThrows() {
        XCTAssertThrowsError(try DNSWire.parse([0x00, 0x01, 0x02], server: "test", elapsedMs: 0))
        // Puntatore che punta a se stesso: deve fermarsi, non andare in loop.
        var looping = hex("000180000001000000000000")
        looping += [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]
        XCTAssertThrowsError(try DNSWire.parse(looping, server: "test", elapsedMs: 0))
    }
}

final class SPFTests: XCTestCase {
    func testParsing() {
        let result = SPFParser.parse("v=spf1 ip4:192.0.2.0/24 include:_spf.google.com a/24 mx ~all redirect=_spf.example.com")
        XCTAssertTrue(result.errors.isEmpty)
        XCTAssertEqual(result.terms.count, 6)
        XCTAssertEqual(result.terms[1].kind, .mechanism("include"))
        XCTAssertEqual(result.terms[1].value, "_spf.google.com")
        XCTAssertEqual(result.terms[2].kind, .mechanism("a"))
        XCTAssertEqual(result.terms[2].value, "/24")
        XCTAssertEqual(result.terms[4].qualifier, "~")
        XCTAssertEqual(result.terms[5].kind, .modifier("redirect"))
    }

    func testErrors() {
        XCTAssertFalse(SPFParser.parse("v=spf1 inclde:foo.com -all").errors.isEmpty)
        XCTAssertFalse(SPFParser.parse("v=spf1 include: -all").errors.isEmpty)
        XCTAssertFalse(SPFParser.parse("spf1 -all").errors.isEmpty)
    }

    func testRecordSelection() {
        let records = SPFParser.spfRecords(in: ["google-site-verification=abc", "v=spf1 -all", "v=spf10 nope"])
        XCTAssertEqual(records, ["v=spf1 -all"])
    }
}

final class DMARCTests: XCTestCase {
    func testParsing() throws {
        let tags = try XCTUnwrap(DMARCParser.parse("v=DMARC1; p=reject; np=reject; t=y; rua=mailto:d@ex.com,mailto:x@rep.net!10m"))
        XCTAssertEqual(tags["p"], "reject")
        XCTAssertEqual(tags["np"], "reject")
        XCTAssertEqual(tags["t"], "y")
        XCTAssertEqual(Set(DMARCParser.reportDomains(tags["rua"]!)), ["ex.com", "rep.net"])
    }

    func testRejectsNonDMARC() {
        XCTAssertNil(DMARCParser.parse("p=reject; v=DMARC1"))   // v deve essere il primo tag
        XCTAssertNil(DMARCParser.parse("v=spf1 -all"))
    }

    func testEnforcement() {
        var policy = DMARCPolicy()
        policy.policy = "reject"
        XCTAssertTrue(policy.isEnforced)
        policy.testing = true
        XCTAssertFalse(policy.isEnforced)
        policy.testing = false
        policy.pct = 50
        XCTAssertFalse(policy.isEnforced)
    }
}

final class DKIMTests: XCTestCase {
    let spki1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCdfz1GVVCyt+6Ya+XvEZAjKpErySDVw/vo6uSeOKaLmGDq8kWHK5UyBb/P02An2CqkwJvV3Gqe6oDL5t5Fh1dKwS7PMsEXyCTLp7Ktif1Fv+ZRiv0T8TlnBEC/XK3bksX/yopKrhhhMBW8MZu+zeYUqzllw4wu0uIQw6QHzEm1WQIDAQAB"
    let spki2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuJ2UH3WNoGZbPBCLrZHYUeG5ukGUKkArzIJsWbBzvcgqcVQLQX0tdcqHRzyCbOp2NXsyt0wQjDnLnvNGoeyj8lNL+2myROYftNG8nP2Py/9N17L/xIum65LZJKsnPuT/EFNJ/OQ7HI5BaslyH6hkmOXw8R5kCK6oMPUBBnTFmewiHPTm0cRYnOCniDQ2zgZI8makb3B42whU11dyLVRdv1mWikZcoTQFJBjYle9Q49Rz9yURlkeaxXmjPaVxwHgYMv5vJCSPXz5p0XoUsrqBdtZIt3c8ObinOXOEvkT5gZNjRr3/Jr+yRxgBdd7OUpOL9VLDEAwThidXOASdW+78GwIDAQAB"
    let pkcs1_2048 = "MIIBCgKCAQEAuJ2UH3WNoGZbPBCLrZHYUeG5ukGUKkArzIJsWbBzvcgqcVQLQX0tdcqHRzyCbOp2NXsyt0wQjDnLnvNGoeyj8lNL+2myROYftNG8nP2Py/9N17L/xIum65LZJKsnPuT/EFNJ/OQ7HI5BaslyH6hkmOXw8R5kCK6oMPUBBnTFmewiHPTm0cRYnOCniDQ2zgZI8makb3B42whU11dyLVRdv1mWikZcoTQFJBjYle9Q49Rz9yURlkeaxXmjPaVxwHgYMv5vJCSPXz5p0XoUsrqBdtZIt3c8ObinOXOEvkT5gZNjRr3/Jr+yRxgBdd7OUpOL9VLDEAwThidXOASdW+78GwIDAQAB"

    func testKeyLengths() {
        XCTAssertEqual(DKIMParser.keyBits(base64: spki1024, keyType: "rsa"), 1024)
        XCTAssertEqual(DKIMParser.keyBits(base64: spki2048, keyType: "rsa"), 2048)
        XCTAssertEqual(DKIMParser.keyBits(base64: pkcs1_2048, keyType: "rsa"), 2048)
        XCTAssertEqual(DKIMParser.keyBits(base64: "qwerty", keyType: "ed25519"), 256)
        XCTAssertNil(DKIMParser.keyBits(base64: "bm9uIMOoIHVuYSBjaGlhdmU", keyType: "rsa"))
    }

    func testRecordParsingStripsWhitespaceInKey() {
        let tags = DKIMParser.parse("v=DKIM1; k=rsa; p=MIGf MA0G\tCSqG")
        XCTAssertEqual(tags["p"], "MIGfMA0GCSqG")
        XCTAssertTrue(DKIMParser.isDKIM("v=DKIM1; k=rsa; p=abc"))
        XCTAssertTrue(DKIMParser.isDKIM("v=DKIM1; p="))           // chiave revocata
        XCTAssertFalse(DKIMParser.isDKIM("v=spf1 -all"))
    }
}

final class TransportTests: XCTestCase {
    func testPolicyParsing() {
        let policy = MTASTS.parsePolicy("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n")
        XCTAssertEqual(policy.version, "STSv1")
        XCTAssertEqual(policy.mode, "enforce")
        XCTAssertEqual(policy.maxAge, 604800)
        XCTAssertEqual(policy.mx, ["mail.example.com", "*.example.net"])
    }

    func testWildcardMatchesExactlyOneLabel() {
        XCTAssertTrue(MTASTS.matches(host: "mx1.example.net", pattern: "*.example.net"))
        XCTAssertFalse(MTASTS.matches(host: "a.b.example.net", pattern: "*.example.net"))
        XCTAssertFalse(MTASTS.matches(host: "example.net", pattern: "*.example.net"))
        XCTAssertTrue(MTASTS.matches(host: "Mail.Example.com.", pattern: "mail.example.com"))
    }

    func testTagParsing() {
        XCTAssertEqual(MTASTS.tag("id", in: "v=STSv1; id=2026110801"), "2026110801")
        XCTAssertNil(MTASTS.tag("rua", in: "v=STSv1; id=1"))
    }
}

final class MiscTests: XCTestCase {
    func testDomainNormalization() {
        XCTAssertEqual(DomainAnalyzer.normalize("  https://www.Esempio.it/pagina?x=1 "), "www.esempio.it")
        XCTAssertEqual(DomainAnalyzer.normalize("mario.rossi@esempio.it"), "esempio.it")
        XCTAssertEqual(DomainAnalyzer.normalize("esempio.it."), "esempio.it")
        XCTAssertNil(DomainAnalyzer.normalize("localhost"))
        XCTAssertNil(DomainAnalyzer.normalize("città.it"))
    }

    func testBlacklistInterpretation() {
        func describe(_ outcome: BlacklistAnalyzer.Outcome) -> String {
            switch outcome {
            case .clean: return "clean"
            case .listed: return "listed"
            case .refused: return "refused"
            case .unexpected: return "unexpected"
            case .unknown: return "unknown"
            }
        }
        XCTAssertEqual(describe(BlacklistAnalyzer.interpret(zone: "zen.spamhaus.org", addresses: [], nxdomain: true)), "clean")
        XCTAssertEqual(describe(BlacklistAnalyzer.interpret(zone: "zen.spamhaus.org", addresses: ["127.0.0.2"], nxdomain: false)), "listed")
        XCTAssertEqual(describe(BlacklistAnalyzer.interpret(zone: "zen.spamhaus.org", addresses: ["127.255.255.254"], nxdomain: false)), "refused")
        XCTAssertEqual(describe(BlacklistAnalyzer.interpret(zone: "multi.surbl.org", addresses: ["127.0.0.1"], nxdomain: false)), "refused")
        XCTAssertEqual(describe(BlacklistAnalyzer.interpret(zone: "bl.spamcop.net", addresses: ["93.184.216.34"], nxdomain: false)), "unexpected")
    }

    func testReportScore() {
        let report = DomainReport(domain: "esempio.it", date: Date(), resolver: .cloudflare, results: [
            CheckResult(id: .spf, summary: "", findings: [Finding(.error, "x")]),
            CheckResult(id: .bimi, summary: "", findings: [Finding(.warning, "y")])
        ])
        XCTAssertEqual(report.score, 100 - 18 - 2)
        XCTAssertEqual(report.topIssues.first?.0, .spf)
        XCTAssertTrue(ReportExporter.markdown(report).contains("| SPF |"))
    }
}

// MARK: - Nuove funzioni: intestazioni, report DMARC, registrazione, suggerimenti

final class HeaderTests: XCTestCase {
    let sample = """
    Received: from mail.esempio.it (mail.esempio.it [203.0.113.5])
    \tby mx.google.com with ESMTPS id abc
    \tfor <dest@gmail.com>; Sat, 08 Nov 2026 10:00:30 +0000 (UTC)
    Received: from pc.local (unknown [192.168.1.10])
    \tby mail.esempio.it with ESMTPSA id xyz; Sat, 08 Nov 2026 10:00:00 +0000
    Authentication-Results: mx.google.com;
           dkim=pass header.i=@esempio.it header.s=sel1 header.b=abc;
           spf=pass (google.com: domain of a@esempio.it designates 203.0.113.5 as permitted sender) smtp.mailfrom=a@esempio.it;
           dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=esempio.it
    DKIM-Signature: v=1; a=rsa-sha256; d=esempio.it; s=sel1; h=from:to; bh=x; b=y
    From: Mario Rossi <mario@esempio.it>
    Reply-To: truffa@altro.com
    Subject: Prova
    Date: Sat, 08 Nov 2026 09:59:58 +0000
    Message-ID: <1@esempio.it>

    Corpo del messaggio: non va letto.
    From: questa riga è nel corpo
    """

    func testUnfoldingAndBodyCut() {
        let fields = HeaderAnalyzer.parseFields(sample)
        XCTAssertEqual(fields.filter { $0.name == "From" }.count, 1)
        XCTAssertTrue(fields.first!.value.contains("by mx.google.com with ESMTPS"))
    }

    func testHopsInChronologicalOrder() throws {
        let analysis = HeaderAnalyzer.analyze(sample)
        XCTAssertEqual(analysis.hops.count, 2)
        XCTAssertEqual(analysis.hops[0].from, "pc.local")
        XCTAssertEqual(analysis.hops[0].ip, "192.168.1.10")
        XCTAssertEqual(analysis.hops[1].by, "mx.google.com")
        XCTAssertEqual(analysis.hops[1].ip, "203.0.113.5")
        XCTAssertEqual(try XCTUnwrap(analysis.hops[1].delay), 30, accuracy: 0.5)
        XCTAssertTrue(analysis.hops[1].isEncrypted)
        XCTAssertEqual(try XCTUnwrap(analysis.totalTransit), 32, accuracy: 0.5)
    }

    func testAuthenticationAndSignals() {
        let analysis = HeaderAnalyzer.analyze(sample)
        XCTAssertEqual(analysis.authServer, "mx.google.com")
        XCTAssertEqual(analysis.verdict("dmarc")?.result, "pass")
        XCTAssertEqual(analysis.verdict("spf")?.properties["smtp.mailfrom"], "a@esempio.it")
        XCTAssertEqual(analysis.verdict("dkim")?.properties["header.s"], "sel1")
        XCTAssertEqual(analysis.dkimSignatures.first?.selector, "sel1")
        XCTAssertEqual(analysis.fromDomain, "esempio.it")
        XCTAssertEqual(analysis.replyToDomain, "altro.com")
        XCTAssertTrue(analysis.findings.contains { $0.title.contains("Reply-To") && $0.severity == .warning })
    }

    func testAlignment() {
        XCTAssertTrue(HeaderAnalyzer.aligned("news.esempio.it", "esempio.it"))
        XCTAssertFalse(HeaderAnalyzer.aligned("esempio.it.evil.com", "esempio.it"))
    }
}

final class DMARCReportTests: XCTestCase {
    let xml = """
    <?xml version="1.0" encoding="UTF-8"?>
    <feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
      <report_metadata>
        <org_name>google.com</org_name><report_id>123</report_id>
        <date_range><begin>1762560000</begin><end>1762646399</end></date_range>
      </report_metadata>
      <policy_published><domain>esempio.it</domain><p>none</p></policy_published>
      <record>
        <row><source_ip>203.0.113.5</source_ip><count>10</count>
          <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
        <identifiers><header_from>esempio.it</header_from></identifiers>
        <auth_results>
          <dkim><domain>esempio.it</domain><selector>sel1</selector><result>pass</result></dkim>
          <spf><domain>esempio.it</domain><result>pass</result></spf>
        </auth_results>
      </record>
      <record>
        <row><source_ip>198.51.100.7</source_ip><count>3</count>
          <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
        <identifiers><header_from>esempio.it</header_from></identifiers>
        <auth_results><spf><domain>spoof.example</domain><result>fail</result></spf></auth_results>
      </record>
    </feedback>
    """

    func testParsingWithNamespace() throws {
        let report = try XCTUnwrap(DMARCReportXMLParser.parse(Data(xml.utf8)))
        XCTAssertEqual(report.organization, "google.com")
        XCTAssertEqual(report.policyDomain, "esempio.it")
        XCTAssertEqual(report.policy, "none")
        XCTAssertEqual(report.rows.count, 2)
        XCTAssertEqual(report.rows[0].dkimDomains, ["esempio.it=pass"])
        XCTAssertEqual(report.rows[1].spfDomains, ["spoof.example=fail"])
        XCTAssertFalse(report.rows[1].dmarcPass)
    }

    func testAggregation() throws {
        let report = try XCTUnwrap(DMARCReportXMLParser.parse(Data(xml.utf8)))
        let aggregate = DMARCAggregator.aggregate([report, report])
        XCTAssertEqual(aggregate.totalMessages, 26)
        XCTAssertEqual(aggregate.passingMessages, 20)
        XCTAssertEqual(aggregate.sources.first?.ip, "203.0.113.5")
        XCTAssertTrue(aggregate.findings.contains { $0.title.contains("Resta su p=none") })
    }

    func testRejectsOtherXML() {
        XCTAssertNil(DMARCReportXMLParser.parse(Data("<html><body/></html>".utf8)))
    }
}

final class RegistrationTests: XCTestCase {
    func testWhoisItFormat() throws {
        let text = """
        Domain:             esempio.it
        Status:             ok
        Created:            2010-03-15 10:00:00
        Last Update:        2026-03-30 00:52:13
        Expire Date:        2027-03-15

        Registrant
          Organization:     Esempio Srl

        Registrar
          Organization:     Aruba s.p.a.
          Name:             ARUBA-REG
        """
        let info = try XCTUnwrap(WhoisParser.parse(text, domain: "esempio.it"))
        XCTAssertEqual(info.registrar, "Aruba s.p.a.")
        XCTAssertEqual(info.statuses, ["ok"])
        let expires = try XCTUnwrap(info.expires)
        XCTAssertEqual(Calendar(identifier: .gregorian).component(.year, from: expires), 2027)
        XCTAssertNotNil(info.created)
        XCTAssertNil(WhoisParser.parse("No match for domain \"libero-davvero.com\".", domain: "libero-davvero.com"))
    }

    func testRDAP() throws {
        let json = #"{"objectClassName":"domain","ldhName":"example.com","status":["client transfer prohibited"],"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},{"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}],"nameservers":[{"objectClassName":"nameserver","ldhName":"A.IANA-SERVERS.NET"}],"secureDNS":{"delegationSigned":true},"entities":[{"objectClassName":"entity","roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Registrar di Prova"]]]}]}"#
        let info = try XCTUnwrap(RDAPParser.parse(Data(json.utf8), domain: "example.com"))
        XCTAssertEqual(info.registrar, "Registrar di Prova")
        XCTAssertEqual(info.nameservers, ["a.iana-servers.net"])
        XCTAssertEqual(info.dnssecSigned, true)
        XCTAssertEqual(Calendar(identifier: .gregorian).component(.year, from: try XCTUnwrap(info.expires)), 2027)
    }

    func testCandidates() {
        XCTAssertEqual(RegistrationAnalyzer.candidates(for: "mail.esempio.co.uk"), ["co.uk", "esempio.co.uk"])
        XCTAssertEqual(RegistrationAnalyzer.candidates(for: "esempio.it"), ["esempio.it"])
    }
}

final class AdvisorTests: XCTestCase {
    func testPriorities() {
        let report = DomainReport(domain: "esempio.it", date: Date(), resolver: .cloudflare, results: [
            CheckResult(id: .spf, summary: "", findings: [Finding(.error, "Record SPF assente", fix: "v=spf1 mx -all")]),
            CheckResult(id: .dmarc, summary: "", findings: [Finding(.error, "Record DMARC assente")]),
            CheckResult(id: .bimi, summary: "", findings: [Finding(.info, "BIMI non configurato")])
        ])
        let advice = Advisor.advise(report)
        XCTAssertEqual(advice.recommendations.first?.priority, 1)
        XCTAssertTrue(advice.recommendations.contains { $0.title == "Pubblica un record SPF" })
        XCTAssertFalse(advice.recommendations.contains { $0.check == .bimi })   // BIMI solo con DMARC in enforcement
        XCTAssertGreaterThan(advice.potentialScore(from: report.score), report.score)
        XCTAssertFalse(advice.quickWins.isEmpty)
    }

    func testHealthyDomain() {
        let report = DomainReport(domain: "esempio.it", date: Date(), resolver: .cloudflare, results: [
            CheckResult(id: .spf, summary: "", findings: [Finding(.ok, "ok")])
        ])
        let advice = Advisor.advise(report)
        XCTAssertTrue(advice.recommendations.isEmpty)
        XCTAssertTrue(advice.headline.contains("Ottimo"))
    }
}

// MARK: - Dati di registrazione completi

final class RegistrationDataTests: XCTestCase {
    func testThinRegistryWithRegistrarReferral() throws {
        let registry = """
           Domain Name: EXAMPLE-SHOP.COM
           Registry Domain ID: 123_DOMAIN_COM-VRSN
           Registrar WHOIS Server: whois.registrar.example
           Registrar URL: http://www.registrar.example
           Updated Date: 2026-01-10T08:00:00Z
           Creation Date: 2015-04-01T10:00:00Z
           Registry Expiry Date: 2027-04-01T10:00:00Z
           Registrar: Example Registrar, Inc.
           Registrar IANA ID: 9999
           Registrar Abuse Contact Email: abuse@registrar.example
           Registrar Abuse Contact Phone: +1.5555550100
           Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
           Name Server: NS1.EXAMPLE-DNS.NET
           Name Server: NS2.EXAMPLE-DNS.NET
           DNSSEC: unsigned
        """
        let info = try XCTUnwrap(WhoisParser.parse(registry, domain: "example-shop.com"))
        XCTAssertEqual(info.registrarWhoisServer, "whois.registrar.example")
        XCTAssertEqual(info.registrarIANAID, "9999")
        XCTAssertEqual(info.abuseEmail, "abuse@registrar.example")
        XCTAssertEqual(info.statuses, ["clientTransferProhibited"])
        XCTAssertEqual(info.nameservers, ["ns1.example-dns.net", "ns2.example-dns.net"])
        XCTAssertEqual(info.dnssecSigned, false)
    }

    func testRegistrarContactsShownAsPublished() throws {
        let registrar = """
        Domain Name: example-shop.com
        Registrar: Example Registrar, Inc.
        Registry Expiry Date: 2027-04-01T10:00:00Z
        Registrant Name: Mario Rossi
        Registrant Organization: Negozio Esempio Srl
        Registrant Street: Via Roma 1
        Registrant City: Milano
        Registrant Country: IT
        Registrant Email: mario@example-shop.com
        Admin Name: REDACTED FOR PRIVACY
        Admin Email: REDACTED FOR PRIVACY
        Tech Name: Ufficio Tecnico
        Tech Email: tech@example-shop.com
        """
        let info = try XCTUnwrap(WhoisParser.parse(registrar, domain: "example-shop.com"))
        let registrant = try XCTUnwrap(info.contacts.first { $0.role == "Intestatario" })
        XCTAssertFalse(registrant.redactedBySource)                       // pubblico → mostrato per intero
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Nome", value: "Mario Rossi")))
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Città", value: "Milano")))
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Email", value: "mario@example-shop.com")))
        let admin = try XCTUnwrap(info.contacts.first { $0.role == "Amministrativo" })
        XCTAssertTrue(admin.redactedBySource)                             // oscurato dal registro, non dall'app
        XCTAssertEqual(admin.fields.first?.value, "REDACTED FOR PRIVACY")
        XCTAssertNotNil(info.contacts.first { $0.role == "Tecnico" })
    }

    func testItBlocksWithMultilineAddress() throws {
        let text = """
        Domain:             esempio.it
        Status:             ok
        Signed:             no
        Created:            2010-03-15 10:00:00
        Expire Date:        2027-03-15

        Registrant
          Organization:     Esempio Srl
          Address:          Via Roma 1
                            Milano
                            20100
                            MI
                            IT
          Created:          2010-03-15 10:00:00

        Admin Contact
          Name:             Mario Rossi
          Organization:     Esempio Srl

        Registrar
          Organization:     Aruba s.p.a.
          Name:             ARUBA-REG
          Web:              http://www.aruba.it

        Nameservers
          dns.technorail.com
          dns2.technorail.com
        """
        let info = try XCTUnwrap(WhoisParser.parse(text, domain: "esempio.it"))
        XCTAssertEqual(info.registrar, "Aruba s.p.a.")
        XCTAssertEqual(info.registrarURL, "http://www.aruba.it")
        XCTAssertEqual(info.nameservers, ["dns.technorail.com", "dns2.technorail.com"])
        XCTAssertEqual(info.dnssecSigned, false)
        let registrant = try XCTUnwrap(info.contacts.first { $0.role == "Intestatario" })
        XCTAssertEqual(registrant.fields.first { $0.label == "Indirizzo" }?.value, "Via Roma 1, Milano, 20100, MI, IT")
        XCTAssertEqual(info.contacts.first { $0.role == "Amministrativo" }?.fields.first?.value, "Mario Rossi")
    }

    func testRDAPContactsAndAbuse() throws {
        let json = #"""
        {"objectClassName":"domain","ldhName":"example.org","status":["active"],
         "events":[{"eventAction":"expiration","eventDate":"2027-05-01T00:00:00Z"}],
         "secureDNS":{"delegationSigned":true,"dsData":[{"keyTag":12345,"algorithm":13,"digestType":2,"digest":"ABCDEF"}]},
         "entities":[
           {"objectClassName":"entity","roles":["registrar"],"publicIds":[{"type":"IANA Registrar ID","identifier":"1234"}],
            "vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Registrar Prova"]]],
            "entities":[{"objectClassName":"entity","roles":["abuse"],"vcardArray":["vcard",[["version",{},"text","4.0"],["email",{},"text","abuse@prova.example"],["tel",{"type":"voice"},"uri","tel:+39.0212345"]]]}]},
           {"objectClassName":"entity","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Anna Bianchi"],["org",{},"text","Bianchi SNC"],["adr",{"cc":"IT"},"text",["","","Corso Italia 5","Torino","","10100",""]]]]}
         ]}
        """#
        let info = try XCTUnwrap(RDAPParser.parse(Data(json.utf8), domain: "example.org"))
        XCTAssertEqual(info.registrar, "Registrar Prova")
        XCTAssertEqual(info.registrarIANAID, "1234")
        XCTAssertEqual(info.abuseEmail, "abuse@prova.example")
        XCTAssertEqual(info.abusePhone, "+39.0212345")
        XCTAssertEqual(info.dsRecords, ["12345 13 2 ABCDEF"])
        let registrant = try XCTUnwrap(info.contacts.first { $0.role == "Intestatario" })
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Nome", value: "Anna Bianchi")))
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Indirizzo", value: "Corso Italia 5, Torino, 10100")))
        XCTAssertTrue(registrant.fields.contains(ContactField(label: "Paese", value: "IT")))
        XCTAssertNotNil(info.rawRDAP)
    }

    func testEPPExplanations() {
        XCTAssertTrue(EPPStatus.explain("clientTransferProhibited https://icann.org/epp#clientTransferProhibited").contains("Trasferimento"))
        XCTAssertTrue(EPPStatus.explain("client hold").contains("SOSPESO"))
        XCTAssertEqual(EPPStatus.key("pending delete"), "pendingdelete")
    }
}
