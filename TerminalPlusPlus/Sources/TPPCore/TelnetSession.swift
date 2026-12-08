import Foundation

/// Cosa è uscito da un pezzo di flusso Telnet: i dati "veri" da mostrare e le risposte di
/// negoziazione da rimandare al server.
public struct TelnetResult: Equatable, Sendable {
    public var data: [UInt8] = []
    public var reply: [UInt8] = []
    public init(data: [UInt8] = [], reply: [UInt8] = []) {
        self.data = data
        self.reply = reply
    }
}

/// Parte "protocollo" di un client Telnet (RFC 854): toglie i comandi IAC dal flusso e negozia
/// le opzioni. Nessuna rete qui dentro: riceve byte, restituisce byte. Per questo è testabile.
///
/// Opzioni gestite: ECHO (1), SGA (3), BINARY (0), TERMINAL-TYPE (24), NAWS (31, RFC 1073).
/// Tutto il resto viene rifiutato con DONT/WONT. Ogni opzione si risponde solo se lo stato cambia,
/// così non nascono i "ping-pong" di negoziazione tra client e server.
public final class TelnetSession {
    public enum Command {
        public static let iac: UInt8 = 255, dont: UInt8 = 254, doo: UInt8 = 253
        public static let wont: UInt8 = 252, will: UInt8 = 251, sb: UInt8 = 250, se: UInt8 = 240
    }
    public enum Option {
        public static let binary: UInt8 = 0, echo: UInt8 = 1, suppressGoAhead: UInt8 = 3
        public static let terminalType: UInt8 = 24, naws: UInt8 = 31
    }

    private enum State: Equatable {
        case data, iac, negotiate(UInt8), sb, sbIAC
    }

    public var cols: Int
    public var rows: Int
    public var terminalType: String

    private var state: State = .data
    private var sbBuffer: [UInt8] = []
    private var lastWasCR = false
    private var us = Set<UInt8>()     // opzioni attive dal nostro lato (le offriamo noi)
    private var him = Set<UInt8>()    // opzioni attive dal lato del server

    private let weAccept: Set<UInt8> = [Option.binary, Option.suppressGoAhead, Option.terminalType, Option.naws]
    private let heAccepts: Set<UInt8> = [Option.binary, Option.echo, Option.suppressGoAhead]

    public init(cols: Int = 80, rows: Int = 24, terminalType: String = "xterm-256color") {
        self.cols = cols
        self.rows = rows
        self.terminalType = terminalType
    }

    /// Il server si occupa dell'eco: il client non deve rimostrare ciò che scrive.
    public var remoteEchoes: Bool { him.contains(Option.echo) }
    public var nawsActive: Bool { us.contains(Option.naws) }

    public func receive(_ bytes: [UInt8]) -> TelnetResult {
        var result = TelnetResult()
        for b in bytes {
            switch state {
            case .data:
                if b == Command.iac {
                    state = .iac
                } else if b == 0, lastWasCR {
                    lastWasCR = false            // CR NUL = "a capo senza riga nuova": si scarta il NUL
                } else {
                    result.data.append(b)
                    lastWasCR = (b == 13)
                }
            case .iac:
                switch b {
                case Command.iac:
                    result.data.append(255)
                    lastWasCR = false
                    state = .data
                case Command.will, Command.wont, Command.doo, Command.dont:
                    state = .negotiate(b)
                case Command.sb:
                    sbBuffer = []
                    state = .sb
                default:
                    state = .data                // NOP, GA, ecc.: ignorati
                }
            case .negotiate(let command):
                negotiate(command, option: b, reply: &result.reply)
                state = .data
            case .sb:
                if b == Command.iac { state = .sbIAC } else { sbBuffer.append(b) }
            case .sbIAC:
                if b == Command.se {
                    subnegotiation(reply: &result.reply)
                    state = .data
                } else if b == Command.iac {
                    sbBuffer.append(255)
                    state = .sb
                } else {
                    state = .data                // sequenza malformata: si riparte
                }
            }
        }
        return result
    }

    private func negotiate(_ command: UInt8, option: UInt8, reply: inout [UInt8]) {
        switch command {
        case Command.will:
            if heAccepts.contains(option) {
                if !him.contains(option) {
                    him.insert(option)
                    reply += [Command.iac, Command.doo, option]
                }
            } else {
                reply += [Command.iac, Command.dont, option]
            }
        case Command.wont:
            if him.contains(option) {
                him.remove(option)
                reply += [Command.iac, Command.dont, option]
            }
        case Command.doo:
            if weAccept.contains(option) {
                if !us.contains(option) {
                    us.insert(option)
                    reply += [Command.iac, Command.will, option]
                    if option == Option.naws { reply += windowSizeBytes() }
                }
            } else {
                reply += [Command.iac, Command.wont, option]
            }
        case Command.dont:
            if us.contains(option) {
                us.remove(option)
                reply += [Command.iac, Command.wont, option]
            }
        default:
            break
        }
    }

    private func subnegotiation(reply: inout [UInt8]) {
        // IAC SB TERMINAL-TYPE SEND IAC SE  →  IAC SB TERMINAL-TYPE IS <nome> IAC SE
        guard sbBuffer.count >= 2, sbBuffer[0] == Option.terminalType, sbBuffer[1] == 1 else { return }
        reply += [Command.iac, Command.sb, Option.terminalType, 0]
        reply += Array(terminalType.utf8)
        reply += [Command.iac, Command.se]
    }

    /// IAC SB NAWS <larghezza 16 bit> <altezza 16 bit> IAC SE, con i 255 raddoppiati (RFC 1073).
    private func windowSizeBytes() -> [UInt8] {
        let c = UInt16(clamping: cols), r = UInt16(clamping: rows)
        var payload: [UInt8] = [UInt8(c >> 8), UInt8(c & 0xFF), UInt8(r >> 8), UInt8(r & 0xFF)]
        payload = Self.escape(payload)
        return [Command.iac, Command.sb, Option.naws] + payload + [Command.iac, Command.se]
    }

    /// Da inviare quando la finestra cambia dimensione. Vuoto se il server non ha chiesto NAWS.
    public func windowSizeMessage() -> [UInt8] {
        nawsActive ? windowSizeBytes() : []
    }

    /// Nei dati in uscita ogni 255 va raddoppiato, altrimenti il server lo legge come IAC.
    public static func escape(_ bytes: [UInt8]) -> [UInt8] {
        guard bytes.contains(255) else { return bytes }
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count + 4)
        for b in bytes {
            out.append(b)
            if b == 255 { out.append(255) }
        }
        return out
    }
}
