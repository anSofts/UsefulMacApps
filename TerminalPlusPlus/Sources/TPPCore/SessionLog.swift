import Foundation

/// Trasforma il flusso grezzo di un terminale in righe di testo con data e ora, adatte a un registro:
/// toglie i colori e le sequenze di controllo, gestisce il backspace e spezza sulle righe nuove.
/// Mantiene lo stato tra un pezzo e l'altro, perché una sequenza può arrivare divisa a metà.
public final class LineLogger {
    private enum State { case normal, esc, csi, osc, oscEsc, skipOne }

    private var state: State = .normal
    private var line: [UInt8] = []
    private var lineStart: Date?

    public init() {}

    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f
    }()

    public static func stamp(_ date: Date) -> String { formatter.string(from: date) }

    /// Elabora un pezzo di flusso e restituisce le righe completate.
    public func append(_ bytes: ArraySlice<UInt8>, at date: Date) -> [String] {
        var out: [String] = []
        for b in bytes {
            switch state {
            case .normal:
                switch b {
                case 0x1B:
                    state = .esc
                case 0x0A:
                    out.append(finishLine(fallback: date))
                case 0x08:
                    removeLastCharacter()
                case 0x09:
                    push(b, date)
                case 0x00..<0x20, 0x7F:
                    break                       // CR, BEL e altri controlli: ignorati
                default:
                    push(b, date)
                }
            case .esc:
                switch b {
                case UInt8(ascii: "["): state = .csi
                case UInt8(ascii: "]"), UInt8(ascii: "P"), UInt8(ascii: "X"), UInt8(ascii: "^"), UInt8(ascii: "_"):
                    state = .osc
                case UInt8(ascii: "("), UInt8(ascii: ")"), UInt8(ascii: "*"), UInt8(ascii: "+"):
                    state = .skipOne
                default: state = .normal
                }
            case .csi:
                if (0x40...0x7E).contains(b) { state = .normal }
            case .osc:
                if b == 0x07 { state = .normal } else if b == 0x1B { state = .oscEsc }
            case .oscEsc:
                state = .normal
            case .skipOne:
                state = .normal
            }
        }
        return out
    }

    /// Chiude la riga in corso (alla chiusura della sessione). Nil se è vuota.
    public func flush(at date: Date) -> String? {
        line.isEmpty ? nil : finishLine(fallback: date)
    }

    private func push(_ b: UInt8, _ date: Date) {
        if lineStart == nil { lineStart = date }
        line.append(b)
    }

    private func removeLastCharacter() {
        while let last = line.last, (0x80...0xBF).contains(last) { line.removeLast() }   // byte di continuazione UTF-8
        if !line.isEmpty { line.removeLast() }
    }

    private func finishLine(fallback: Date) -> String {
        let text = String(decoding: line, as: UTF8.self)
        let stamp = Self.stamp(lineStart ?? fallback)
        line = []
        lineStart = nil
        return "[\(stamp)] \(text)"
    }
}

/// Eco locale: cosa mostrare a schermo mentre si scrive, quando è il client a doverlo fare
/// (connessioni TCP grezze o Telnet verso server che non fanno eco).
public enum LocalEcho {
    public static func render(_ input: ArraySlice<UInt8>) -> [UInt8] {
        guard let first = input.first else { return [] }
        if first == 0x1B { return [] }                      // frecce e tasti funzione: nessun eco
        var out: [UInt8] = []
        for b in input {
            switch b {
            case 0x0D: out += [0x0D, 0x0A]
            case 0x7F, 0x08: out += [0x08, 0x20, 0x08]      // cancella il carattere a schermo
            case 0x03: out += Array("^C\r\n".utf8)
            case 0x09: out.append(b)
            case 0x00..<0x20: break
            default: out.append(b)
            }
        }
        return out
    }
}
