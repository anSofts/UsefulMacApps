import Foundation

public enum ConnectionKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case local, ssh, mosh, telnet, serial, tcp, tls

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .local:  return "Shell locale"
        case .ssh:    return "SSH"
        case .mosh:   return "Mosh"
        case .telnet: return "Telnet"
        case .serial: return "Seriale"
        case .tcp:    return "TCP grezzo"
        case .tls:    return "TLS grezzo"
        }
    }

    public var symbol: String {
        switch self {
        case .local:  return "terminal"
        case .ssh:    return "lock.shield"
        case .mosh:   return "bolt.horizontal"
        case .telnet: return "network"
        case .serial: return "cable.connector"
        case .tcp:    return "point.3.connected.trianglepath.dotted"
        case .tls:    return "lock.rectangle"
        }
    }

    public var defaultPort: Int? {
        switch self {
        case .ssh, .mosh: return 22
        case .telnet:     return 23
        case .tls:        return 443
        default:          return nil
        }
    }

    /// Richiede un host da raggiungere.
    public var needsHost: Bool { self != .local && self != .serial }
}

/// Come tradurre il tasto Invio (0x0D) prima di spedirlo. Le console seriali vogliono CR,
/// Telnet e i protocolli testuali (SMTP, HTTP…) vogliono CR+LF, un `nc` classico LF.
public enum LineEnding: String, Codable, CaseIterable, Identifiable, Sendable {
    case cr, lf, crlf

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .cr:   return "CR (invio)"
        case .lf:   return "LF"
        case .crlf: return "CR+LF"
        }
    }

    public func translate(_ bytes: ArraySlice<UInt8>) -> [UInt8] {
        guard self != .cr, bytes.contains(13) else { return Array(bytes) }
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count + 2)
        for b in bytes {
            if b == 13 {
                out += (self == .lf) ? [10] : [13, 10]
            } else {
                out.append(b)
            }
        }
        return out
    }
}

public enum InputMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case inline   // si scrive direttamente nel terminale (evidenziazione affidata alla shell)
    case bar      // barra di input nativa con evidenziazione propria
    public var id: String { rawValue }
    public var label: String { self == .inline ? "Diretto nel terminale" : "Barra di input" }
}

public struct PortForward: Codable, Equatable, Hashable, Sendable {
    public enum Kind: String, Codable, Sendable { case local, remote, dynamic }
    public var kind: Kind
    public var listenPort: Int
    public var destHost: String
    public var destPort: Int

    public init(kind: Kind, listenPort: Int, destHost: String = "", destPort: Int = 0) {
        self.kind = kind
        self.listenPort = listenPort
        self.destHost = destHost
        self.destPort = destPort
    }

    /// Argomenti per ssh: -L porta:host:porta, -R porta:host:porta, -D porta.
    public var sshArguments: [String] {
        switch kind {
        case .local:   return ["-L", "\(listenPort):\(destHost):\(destPort)"]
        case .remote:  return ["-R", "\(listenPort):\(destHost):\(destPort)"]
        case .dynamic: return ["-D", "\(listenPort)"]
        }
    }

    /// Forma testuale: L:8080:localhost:80  R:9000:localhost:22  D:1080
    public var text: String {
        switch kind {
        case .local:   return "L:\(listenPort):\(destHost):\(destPort)"
        case .remote:  return "R:\(listenPort):\(destHost):\(destPort)"
        case .dynamic: return "D:\(listenPort)"
        }
    }

    public static func parse(_ line: String) -> PortForward? {
        let parts = line.trimmingCharacters(in: .whitespaces).split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard let first = parts.first?.uppercased() else { return nil }
        func port(_ s: String) -> Int? { Int(s).flatMap { (1...65535).contains($0) ? $0 : nil } }
        switch first {
        case "D":
            guard parts.count == 2, let l = port(parts[1]) else { return nil }
            return PortForward(kind: .dynamic, listenPort: l)
        case "L", "R":
            guard parts.count == 4, let l = port(parts[1]), !parts[2].isEmpty, let d = port(parts[3]) else { return nil }
            return PortForward(kind: first == "L" ? .local : .remote, listenPort: l, destHost: parts[2], destPort: d)
        default:
            return nil
        }
    }
}

public struct SerialSettings: Codable, Equatable, Hashable, Sendable {
    public enum Parity: String, Codable, CaseIterable, Sendable { case none, even, odd }
    public enum Flow: String, Codable, CaseIterable, Sendable { case none, hardware, software }

    public var device: String = ""
    public var baud: Int = 115200
    public var dataBits: Int = 8
    public var parity: Parity = .none
    public var stopBits: Int = 1
    public var flow: Flow = .none

    public init() {}

    public static let commonBauds = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600]

    /// Velocità che termios conosce direttamente. Le altre richiedono l'ioctl IOSSIOSPEED di macOS.
    public static let standardBauds: Set<Int> = [
        50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 7200, 9600, 14400,
        19200, 28800, 38400, 57600, 76800, 115200, 230400
    ]
    public var isStandardBaud: Bool { Self.standardBauds.contains(baud) }

    /// Notazione classica: 115200 8N1.
    public var shortDescription: String {
        let p: String
        switch parity {
        case .none: p = "N"
        case .even: p = "E"
        case .odd:  p = "O"
        }
        return "\(baud) \(dataBits)\(p)\(stopBits)"
    }
}

/// Un modo di collegarsi: tutto ciò che serve per aprire una sessione.
public struct ConnectionProfile: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id = UUID()
    public var name = ""
    public var kind: ConnectionKind = .ssh
    public var host = ""
    public var port: Int?
    public var user = ""
    public var identityFile = ""
    public var jumpHost = ""
    /// L'host è un alias di ~/.ssh/config: ssh risolve da solo utente, porta, chiave e salti.
    public var useSSHConfigAlias = false
    public var forwards: [PortForward] = []
    public var serial = SerialSettings()
    public var tlsVerify = true
    public var lineEnding: LineEnding?
    public var localEcho: Bool?
    public var inputMode: InputMode?
    public var group = ""
    public var startupCommand = ""

    public init(name: String = "", kind: ConnectionKind = .ssh) {
        self.name = name
        self.kind = kind
    }

    // Decodifica tollerante: un profilo salvato da una versione precedente non deve diventare illeggibile.
    private enum CodingKeys: String, CodingKey {
        case id, name, kind, host, port, user, identityFile, jumpHost, useSSHConfigAlias, forwards
        case serial, tlsVerify, lineEnding, localEcho, inputMode, group, startupCommand
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        kind = try c.decodeIfPresent(ConnectionKind.self, forKey: .kind) ?? .ssh
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(Int.self, forKey: .port)
        user = try c.decodeIfPresent(String.self, forKey: .user) ?? ""
        identityFile = try c.decodeIfPresent(String.self, forKey: .identityFile) ?? ""
        jumpHost = try c.decodeIfPresent(String.self, forKey: .jumpHost) ?? ""
        useSSHConfigAlias = try c.decodeIfPresent(Bool.self, forKey: .useSSHConfigAlias) ?? false
        forwards = try c.decodeIfPresent([PortForward].self, forKey: .forwards) ?? []
        serial = try c.decodeIfPresent(SerialSettings.self, forKey: .serial) ?? SerialSettings()
        tlsVerify = try c.decodeIfPresent(Bool.self, forKey: .tlsVerify) ?? true
        lineEnding = try c.decodeIfPresent(LineEnding.self, forKey: .lineEnding)
        localEcho = try c.decodeIfPresent(Bool.self, forKey: .localEcho)
        inputMode = try c.decodeIfPresent(InputMode.self, forKey: .inputMode)
        group = try c.decodeIfPresent(String.self, forKey: .group) ?? ""
        startupCommand = try c.decodeIfPresent(String.self, forKey: .startupCommand) ?? ""
    }

    // MARK: Valori effettivi

    public var effectivePort: Int? { port ?? kind.defaultPort }

    public var effectiveLineEnding: LineEnding {
        if let lineEnding { return lineEnding }
        switch kind {
        case .telnet, .tcp, .tls: return .crlf
        default:                  return .cr
        }
    }

    public var displayName: String {
        if !name.isEmpty { return name }
        switch kind {
        case .local:  return "Shell locale"
        case .serial: return serial.device.isEmpty ? "Seriale" : (serial.device as NSString).lastPathComponent
        default:      return host.isEmpty ? kind.label : host
        }
    }

    /// Riga secondaria per elenchi e palette.
    public var summary: String {
        switch kind {
        case .local:
            return "Shell di login"
        case .serial:
            return "\(serial.device.isEmpty ? "?" : serial.device) · \(serial.shortDescription)"
        case .ssh, .mosh:
            let who = user.isEmpty ? "" : "\(user)@"
            let at = port.map { ":\($0)" } ?? ""
            return useSSHConfigAlias ? "\(kind.label) · alias ~/.ssh/config" : "\(kind.label) · \(who)\(host)\(at)"
        case .telnet, .tcp, .tls:
            let p = effectivePort.map { ":\($0)" } ?? ""
            return "\(kind.label) · \(host)\(p)"
        }
    }

    /// Messaggio di errore se manca qualcosa, altrimenti nil.
    public func validate() -> String? {
        if kind.needsHost, host.trimmingCharacters(in: .whitespaces).isEmpty { return "Indica l'host da raggiungere." }
        if let p = port, !(1...65535).contains(p) { return "La porta deve essere tra 1 e 65535." }
        if kind == .serial {
            if serial.device.trimmingCharacters(in: .whitespaces).isEmpty { return "Scegli la porta seriale." }
            if serial.baud <= 0 { return "La velocità (baud) non è valida." }
            if !(5...8).contains(serial.dataBits) { return "I bit di dati devono essere da 5 a 8." }
        }
        if (kind == .tcp || kind == .tls), port == nil { return "Indica la porta." }
        if host.contains(where: { $0.isWhitespace }) { return "L'host non può contenere spazi." }
        return nil
    }

    // MARK: Argomenti dei comandi esterni

    /// Argomenti per /usr/bin/ssh. Le opzioni vengono prima della destinazione.
    public func sshArguments() -> [String] {
        var args = ["-o", "ServerAliveInterval=30"]
        if !useSSHConfigAlias {
            if let p = port { args += ["-p", "\(p)"] }
            if !identityFile.isEmpty { args += ["-i", identityFile] }
            if !jumpHost.isEmpty { args += ["-J", jumpHost] }
        }
        for f in forwards { args += f.sshArguments }
        if useSSHConfigAlias || user.isEmpty {
            args.append(host)
        } else {
            args.append("\(user)@\(host)")
        }
        return args
    }

    /// Argomenti per mosh. Le opzioni di ssh viaggiano dentro --ssh="…".
    public func moshArguments() -> [String] {
        var sshParts: [String] = []
        if !useSSHConfigAlias {
            if let p = port { sshParts += ["ssh", "-p", "\(p)"] }
            if !identityFile.isEmpty { sshParts = (sshParts.isEmpty ? ["ssh"] : sshParts) + ["-i", identityFile] }
            if !jumpHost.isEmpty { sshParts = (sshParts.isEmpty ? ["ssh"] : sshParts) + ["-J", jumpHost] }
        }
        var args: [String] = []
        if !sshParts.isEmpty { args.append("--ssh=" + sshParts.map(ShellQuote.quote).joined(separator: " ")) }
        args.append(useSSHConfigAlias || user.isEmpty ? host : "\(user)@\(host)")
        return args
    }

    /// Script per /bin/zsh -lc: controlla che mosh esista e lo avvia.
    public func moshScript() -> String {
        let command = (["mosh"] + moshArguments().map(ShellQuote.quote)).joined(separator: " ")
        return "command -v mosh >/dev/null 2>&1 || { echo 'mosh non trovato: installalo con  brew install mosh'; exit 127; }; exec \(command)"
    }
}

/// Quoting per la shell POSIX: 'testo' con gli apici interni chiusi e riaperti.
public enum ShellQuote {
    public static func quote(_ value: String) -> String {
        if !value.isEmpty, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "@%+=:,./-_".contains($0)) }) {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
