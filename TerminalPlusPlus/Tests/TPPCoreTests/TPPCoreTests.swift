import XCTest
@testable import TPPCore

final class ShellLexerTests: XCTestCase {
    /// Riduce gli span a (testo, ruolo) per confronti leggibili.
    private func roles(_ text: String) -> [String] {
        let u = Array(text.utf16)
        return ShellLexer.tokenize(text).map { span in
            "\(String(decoding: u[span.start..<(span.start + span.length)], as: UTF16.self)):\(span.role.rawValue)"
        }
    }

    func testCommandOptionsAndArguments() {
        XCTAssertEqual(roles("nmap -sV -p 22 192.168.10.23"),
                       ["nmap:command", "-sV:option", "-p:option", "22:number", "192.168.10.23:number"])
    }

    func testSudoKeepsNextWordAsCommand() {
        XCTAssertEqual(roles("sudo tcpdump -i en0"), ["sudo:command", "tcpdump:command", "-i:option", "en0:argument"])
        XCTAssertEqual(roles("sudo -u root nmap host"), ["sudo:command", "-u:option", "root:argument", "nmap:command", "host:argument"])
    }

    func testPipesAndSeparatorsStartNewCommand() {
        XCTAssertEqual(roles("cat f | grep x && ls ; pwd"),
                       ["cat:command", "f:argument", "|:op", "grep:command", "x:argument", "&&:op", "ls:command", ";:op", "pwd:command"])
    }

    func testRedirects() {
        XCTAssertEqual(roles("ls > out.txt 2>&1"), ["ls:command", ">:redirect", "out.txt:path", "2>&:redirect", "1:number"])
    }

    func testQuotesAndLongOptionValues() {
        XCTAssertEqual(roles("echo \"a b\" 'c'"), ["echo:command", "\"a b\":string", "'c':string"])
        XCTAssertEqual(roles("curl --header=\"X: 1\""), ["curl:command", "--header=:option", "\"X: 1\":string"])
        XCTAssertEqual(roles("ssh --user=root"), ["ssh:command", "--user=:option", "root:argument"])
    }

    func testPathsVariablesAssignmentsAndComments() {
        XCTAssertEqual(roles("FOO=1 make /usr/bin $HOME ~/x ./y # note"),
                       ["FOO=1:variable", "make:command", "/usr/bin:path", "$HOME:variable", "~/x:path", "./y:path", "# note:comment"])
    }

    func testCommandSubstitution() {
        XCTAssertEqual(roles("echo $(date)"), ["echo:command", "$(:op", "date:command", ")"+":op"])
    }

    func testUnterminatedQuoteRunsToEnd() {
        XCTAssertEqual(roles("echo \"abc"), ["echo:command", "\"abc:string"])
    }
}

final class TelnetSessionTests: XCTestCase {
    func testStripsIACAndEscapedFF() {
        let t = TelnetSession()
        let r = t.receive([72, 105, 255, 255, 33])
        XCTAssertEqual(r.data, [72, 105, 255, 33])
        XCTAssertTrue(r.reply.isEmpty)
    }

    func testServerWillEchoAndSGAAreAccepted() {
        let t = TelnetSession()
        let r = t.receive([255, 251, 1, 255, 251, 3])       // WILL ECHO, WILL SGA
        XCTAssertEqual(r.reply, [255, 253, 1, 255, 253, 3])  // DO ECHO, DO SGA
        XCTAssertTrue(t.remoteEchoes)
    }

    func testRepeatedWillDoesNotPingPong() {
        let t = TelnetSession()
        _ = t.receive([255, 251, 1])
        XCTAssertTrue(t.receive([255, 251, 1]).reply.isEmpty)
    }

    func testUnknownOptionsAreRefused() {
        let t = TelnetSession()
        XCTAssertEqual(t.receive([255, 253, 39]).reply, [255, 252, 39])   // DO NEW-ENVIRON → WONT
        XCTAssertEqual(t.receive([255, 251, 35]).reply, [255, 254, 35])   // WILL XDISPLOC → DONT
    }

    func testNAWSIsAnsweredWithWindowSize() {
        let t = TelnetSession(cols: 132, rows: 43)
        let r = t.receive([255, 253, 31])                                  // DO NAWS
        XCTAssertEqual(r.reply, [255, 251, 31, 255, 250, 31, 0, 132, 0, 43, 255, 240])
        XCTAssertTrue(t.nawsActive)
        t.cols = 255; t.rows = 24
        XCTAssertEqual(t.windowSizeMessage(), [255, 250, 31, 0, 255, 255, 0, 24, 255, 240])   // 255 raddoppiato
    }

    func testTerminalTypeSubnegotiation() {
        let t = TelnetSession(terminalType: "xterm")
        _ = t.receive([255, 253, 24])                                      // DO TERMINAL-TYPE
        let r = t.receive([255, 250, 24, 1, 255, 240])                     // SB TTYPE SEND
        XCTAssertEqual(r.reply, [255, 250, 24, 0] + Array("xterm".utf8) + [255, 240])
    }

    func testCommandSplitAcrossChunks() {
        let t = TelnetSession()
        XCTAssertTrue(t.receive([255]).reply.isEmpty)
        XCTAssertEqual(t.receive([251, 1]).reply, [255, 253, 1])
    }

    func testCRNulIsCollapsed() {
        XCTAssertEqual(TelnetSession().receive([65, 13, 0, 66]).data, [65, 13, 66])
    }

    func testEscapeDoublesFF() {
        XCTAssertEqual(TelnetSession.escape([1, 255, 2]), [1, 255, 255, 2])
    }
}

final class SSHConfigTests: XCTestCase {
    func testParsesHostsAndSkipsWildcards() {
        let text = """
        Include ~/.ssh/config.d/*
        Host *
          ServerAliveInterval 60
        Host nas
          HostName 192.168.10.23
          User admin
          Port 2222
        Host web1 web2
          User deploy
          IdentityFile ~/.ssh/id_ed25519
          ProxyJump bastion
        Host *.corp
          User nobody
        """
        let result = SSHConfigParser.parse(text)
        XCTAssertEqual(result.includes, ["~/.ssh/config.d/*"])
        XCTAssertEqual(result.hosts.map(\.alias), ["nas", "web1", "web2"])
        XCTAssertEqual(result.hosts[0], SSHHostEntry(alias: "nas", hostName: "192.168.10.23", user: "admin", port: 2222))
        XCTAssertEqual(result.hosts[1].proxyJump, "bastion")
        XCTAssertEqual(result.hosts[2].user, "deploy")
    }

    func testFirstValueWinsAndEqualsSyntax() {
        let r = SSHConfigParser.parse("Host a\n User=first\n User second\n Port = 22")
        XCTAssertEqual(r.hosts[0].user, "first")
        XCTAssertEqual(r.hosts[0].port, 22)
    }
}

final class ProfileTests: XCTestCase {
    func testSSHArguments() {
        var p = ConnectionProfile(name: "x", kind: .ssh)
        p.host = "nas"; p.user = "admin"; p.port = 2222; p.identityFile = "/k"; p.jumpHost = "j"
        p.forwards = [PortForward(kind: .local, listenPort: 8080, destHost: "localhost", destPort: 80)]
        XCTAssertEqual(p.sshArguments(),
                       ["-o", "ServerAliveInterval=30", "-p", "2222", "-i", "/k", "-J", "j", "-L", "8080:localhost:80", "admin@nas"])
    }

    func testAliasLeavesEverythingToSSH() {
        var p = ConnectionProfile(name: "x", kind: .ssh)
        p.host = "nas"; p.user = "ignored"; p.port = 99; p.useSSHConfigAlias = true
        XCTAssertEqual(p.sshArguments(), ["-o", "ServerAliveInterval=30", "nas"])
    }

    func testMoshScriptQuoting() {
        var p = ConnectionProfile(name: "x", kind: .mosh)
        p.host = "h"; p.user = "u"; p.port = 2200
        XCTAssertTrue(p.moshScript().hasSuffix("exec mosh '--ssh=ssh -p 2200' u@h"))
    }

    func testValidation() {
        XCTAssertNotNil(ConnectionProfile(name: "", kind: .telnet).validate())
        var p = ConnectionProfile(name: "", kind: .tcp); p.host = "h"
        XCTAssertNotNil(p.validate())            // manca la porta
        p.port = 25
        XCTAssertNil(p.validate())
        var s = ConnectionProfile(name: "", kind: .serial)
        XCTAssertNotNil(s.validate())
        s.serial.device = "/dev/cu.usbserial-1"
        XCTAssertNil(s.validate())
    }

    func testForwardParsing() {
        XCTAssertEqual(PortForward.parse("L:8080:localhost:80"), PortForward(kind: .local, listenPort: 8080, destHost: "localhost", destPort: 80))
        XCTAssertEqual(PortForward.parse("D:1080")?.sshArguments, ["-D", "1080"])
        XCTAssertNil(PortForward.parse("L:8080:localhost"))
        XCTAssertNil(PortForward.parse("X:1"))
    }

    func testLineEndings() {
        XCTAssertEqual(LineEnding.crlf.translate([104, 13][...]), [104, 13, 10])
        XCTAssertEqual(LineEnding.lf.translate([13][...]), [10])
        XCTAssertEqual(LineEnding.cr.translate([13][...]), [13])
    }

    func testSerialDescriptionAndStandardBaud() {
        var s = SerialSettings(); s.baud = 9600; s.parity = .even; s.stopBits = 2
        XCTAssertEqual(s.shortDescription, "9600 8E2")
        XCTAssertTrue(s.isStandardBaud)
        s.baud = 250000
        XCTAssertFalse(s.isStandardBaud)
    }

    func testCodableRoundTripAndTolerantDecode() throws {
        var p = ConnectionProfile(name: "n", kind: .telnet); p.host = "h"; p.localEcho = true
        let data = try JSONEncoder().encode(p)
        XCTAssertEqual(try JSONDecoder().decode(ConnectionProfile.self, from: data), p)
        let old = try JSONDecoder().decode(ConnectionProfile.self, from: Data(#"{"name":"vecchio","kind":"ssh"}"#.utf8))
        XCTAssertEqual(old.name, "vecchio")
        XCTAssertTrue(old.tlsVerify)
    }
}

final class LoggerTests: XCTestCase {
    func testStripsEscapesAndSplitsLines() {
        let logger = LineLogger()
        let now = Date(timeIntervalSince1970: 0)
        let lines = logger.append(Array("\u{1B}[32mok\u{1B}[0m ciao\r\nsecondo\n".utf8)[...], at: now)
        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines[0].hasSuffix("] ok ciao"))
        XCTAssertTrue(lines[1].hasSuffix("] secondo"))
    }

    func testEscapeSequenceSplitAcrossChunksAndBackspace() {
        let logger = LineLogger()
        let now = Date()
        XCTAssertTrue(logger.append(Array("ab\u{1B}[3".utf8)[...], at: now).isEmpty)
        let lines = logger.append(Array("1mc\u{08}d\n".utf8)[...], at: now)
        XCTAssertTrue(lines[0].hasSuffix("] abd"))
    }

    func testFlushReturnsPartialLine() {
        let logger = LineLogger()
        _ = logger.append(Array("parziale".utf8)[...], at: Date())
        XCTAssertTrue(logger.flush(at: Date())?.hasSuffix("] parziale") ?? false)
        XCTAssertNil(logger.flush(at: Date()))
    }

    func testLocalEcho() {
        XCTAssertEqual(LocalEcho.render([104, 105][...]), [104, 105])
        XCTAssertEqual(LocalEcho.render([13][...]), [13, 10])
        XCTAssertEqual(LocalEcho.render([127][...]), [8, 32, 8])
        XCTAssertEqual(LocalEcho.render([27, 91, 65][...]), [])
    }
}

final class PaneTreeAndFuzzyTests: XCTestCase {
    func testSplitRemoveAndNeighbors() {
        var t = PaneTree<Int>.leaf(1)
        t = t.splitting(1, axis: .horizontal, inserting: 2)
        t = t.splitting(2, axis: .vertical, inserting: 3)
        XCTAssertEqual(t.ids, [1, 2, 3])
        XCTAssertEqual(t.neighbor(of: 3, forward: true), 1)
        XCTAssertEqual(t.neighbor(of: 1, forward: false), 3)
        XCTAssertEqual(t.removing(2)?.ids, [1, 3])
        XCTAssertEqual(t.removing(1)?.ids, [2, 3])
        XCTAssertNil(PaneTree<Int>.leaf(1).removing(1))
    }

    func testFuzzyScoring() {
        XCTAssertNotNil(FuzzyMatcher.score(query: "ssh nas", in: "SSH · admin@nas"))
        XCTAssertNil(FuzzyMatcher.score(query: "zzz", in: "SSH nas"))
        let tight = FuzzyMatcher.score(query: "nas", in: "nas") ?? 0
        let loose = FuzzyMatcher.score(query: "nas", in: "n-a-s") ?? 0
        XCTAssertGreaterThan(tight, loose)
        XCTAssertEqual(FuzzyMatcher.score(query: "", in: "x"), 0)
    }
}

final class ZshIntegrationTests: XCTestCase {
    func testGeneratedFiles() {
        let files = ZshIntegration.files()
        XCTAssertEqual(Set(files.keys), [".zshenv", ".zprofile", ".zshrc", ".zlogin"])
        let rc = files[".zshrc"] ?? ""
        XCTAssertTrue(rc.contains("_tpp_src .zshrc"))
        XCTAssertTrue(rc.contains("ZSH_HIGHLIGHT_STYLES[single-hyphen-option]='fg=yellow'"))
        XCTAssertTrue(rc.contains("zsh-syntax-highlighting.zsh"))
        // il file dell'utente viene caricato PRIMA dell'evidenziazione
        XCTAssertLessThan(rc.range(of: "_tpp_src .zshrc")!.lowerBound, rc.range(of: "ZSH_HIGHLIGHT_STYLES")!.lowerBound)
    }
}

final class DropTextTests: XCTestCase {
    func testPathsAreQuotedAndSpaceSeparated() {
        XCTAssertEqual(DropText.forPaths(["/Users/me/notes.txt"]), "/Users/me/notes.txt ")
        XCTAssertEqual(DropText.forPaths(["/Users/me/My File.txt", "/tmp/a"]), "'/Users/me/My File.txt' /tmp/a ")
        XCTAssertEqual(DropText.forPaths(["/Users/me/l'altro.txt"]), "'/Users/me/l'\\''altro.txt' ")
        XCTAssertEqual(DropText.forPaths(["/Users/me/città"]), "'/Users/me/città' ")
        XCTAssertEqual(DropText.forPaths([]), "")
        XCTAssertEqual(DropText.forPaths([""]), "")
    }

    func testLinksAreQuoted() {
        XCTAssertEqual(DropText.forLinks(["https://example.com/a?b=1&c=2"]), "'https://example.com/a?b=1&c=2' ")
    }

    func testLeadingSpace() {
        XCTAssertFalse(DropText.needsLeadingSpace(before: nil))
        XCTAssertFalse(DropText.needsLeadingSpace(before: " "))
        XCTAssertTrue(DropText.needsLeadingSpace(before: "s"))
    }

    func testTerminalBytesTurnNewlinesIntoReturn() {
        XCTAssertEqual(DropText.terminalBytes("a\nb\r\nc"), Array("a\rb\rc".utf8))
    }
}
