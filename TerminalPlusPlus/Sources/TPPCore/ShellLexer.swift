import Foundation

/// Ruolo di un pezzo di riga di comando, usato per colorarlo.
public enum TokenRole: String, Sendable, CaseIterable {
    case command    // il programma da eseguire (anche dopo | && ; e dopo sudo/env/time…)
    case option     // -v, -sV, --help, --name=
    case argument   // tutto il resto
    case path       // /etc/hosts, ./script, ~/file, https://…
    case string     // 'testo' e "testo"
    case variable   // $HOME, FOO=bar prima del comando
    case number     // 22, 192.168.10.0/24
    case op         // | && ; & ( ) $(
    case redirect   // > >> < 2>&1
    case comment    // # commento
}

public struct TokenSpan: Equatable, Sendable {
    /// Posizione e lunghezza in unità UTF-16, direttamente utilizzabili come NSRange.
    public var start: Int
    public var length: Int
    public var role: TokenRole

    public init(_ start: Int, _ length: Int, _ role: TokenRole) {
        self.start = start
        self.length = length
        self.role = role
    }
}

/// Un lexer "da shell" abbastanza fedele per colorare ciò che l'operatore sta scrivendo:
/// distingue comandi, opzioni e argomenti, e capisce pipe, redirezioni, virgolette e `sudo`.
/// Non esegue né espande nulla: serve solo a decidere i colori.
public enum ShellLexer {
    /// Comandi che ne introducono un altro: dopo "sudo" la parola successiva è ancora un comando.
    static let wrappers: Set<String> = [
        "sudo", "doas", "env", "time", "nohup", "nice", "xargs", "exec", "command", "watch",
        "timeout", "strace", "ltrace", "caffeinate", "stdbuf", "ionice", "unbuffer", "builtin"
    ]
    /// Opzioni dei wrapper che consumano un valore ("sudo -u root nmap": "root" non è il comando).
    static let wrapperValueOptions: Set<String> = [
        "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "-D", "-R", "-T", "-U"
    ]

    private enum C {
        static let space: UInt16 = 0x20, tab: UInt16 = 0x09, lf: UInt16 = 0x0A, cr: UInt16 = 0x0D
        static let hash: UInt16 = 0x23, dollar: UInt16 = 0x24, amp: UInt16 = 0x26
        static let squote: UInt16 = 0x27, dquote: UInt16 = 0x22, lparen: UInt16 = 0x28, rparen: UInt16 = 0x29
        static let semi: UInt16 = 0x3B, lt: UInt16 = 0x3C, gt: UInt16 = 0x3E, pipe: UInt16 = 0x7C
        static let backslash: UInt16 = 0x5C, backtick: UInt16 = 0x60, equals: UInt16 = 0x3D, minus: UInt16 = 0x2D
    }

    public static func tokenize(_ text: String) -> [TokenSpan] {
        let u = Array(text.utf16)
        let n = u.count
        var spans: [TokenSpan] = []
        var i = 0
        var expectCommand = true
        var afterWrapper = false
        var redirectNext = false
        var skipValue = false

        func isDigit(_ c: UInt16) -> Bool { c >= 0x30 && c <= 0x39 }
        func isBlank(_ c: UInt16) -> Bool { c == C.space || c == C.tab }
        func isNewline(_ c: UInt16) -> Bool { c == C.lf || c == C.cr }
        func startsOperator(_ c: UInt16) -> Bool {
            c == C.pipe || c == C.amp || c == C.semi || c == C.lt || c == C.gt || c == C.lparen || c == C.rparen
        }
        func string(_ a: Int, _ b: Int) -> String { String(decoding: u[a..<b], as: UTF16.self) }

        /// Lunghezza dell'operatore che inizia in `at`, e se è una redirezione.
        func operatorAt(_ at: Int) -> (len: Int, redirect: Bool)? {
            var j = at
            while j < n, isDigit(u[j]) { j += 1 }
            let digits = j - at
            if digits > 0 {
                // "2>" e "2>&1": le cifre fanno parte dell'operatore solo se seguono < o >
                guard j < n, u[j] == C.lt || u[j] == C.gt else { return nil }
            }
            let rest = Array(u[j..<min(n, j + 3)])
            func has(_ s: String) -> Bool {
                let w = Array(s.utf16)
                return rest.count >= w.count && Array(rest[0..<w.count]) == w
            }
            let redirects = ["&>>", "<<<", ">>", ">&", ">|", "&>", "<<", "<&", ">", "<"]
            for r in redirects where has(r) { return (digits + r.utf16.count, true) }
            if digits > 0 { return nil }
            for o in ["||", "&&", "|&", ";;", "|", ";", "&", "(", ")"] where has(o) { return (o.utf16.count, false) }
            return nil
        }

        while i < n {
            let c = u[i]
            if isBlank(c) { i += 1; continue }
            if isNewline(c) { expectCommand = true; afterWrapper = false; redirectNext = false; skipValue = false; i += 1; continue }
            if c == C.hash {
                spans.append(TokenSpan(i, n - i, .comment))
                break
            }
            if c == C.dollar, i + 1 < n, u[i + 1] == C.lparen {
                spans.append(TokenSpan(i, 2, .op))
                expectCommand = true; afterWrapper = false
                i += 2
                continue
            }
            if c == C.backtick {
                spans.append(TokenSpan(i, 1, .op))
                expectCommand = true; afterWrapper = false
                i += 1
                continue
            }
            if let op = operatorAt(i) {
                spans.append(TokenSpan(i, op.len, op.redirect ? .redirect : .op))
                if op.redirect {
                    redirectNext = true
                } else {
                    let text = string(i, i + op.len)
                    if text != ")" { expectCommand = true; afterWrapper = false; skipValue = false }
                }
                i += op.len
                continue
            }

            // ---- una parola, con eventuali pezzi tra virgolette ----
            var segments: [(Int, Int, Bool)] = []   // (inizio, fine, tra virgolette)
            var j = i
            var cur = i
            while j < n {
                let ch = u[j]
                if isBlank(ch) || isNewline(ch) || startsOperator(ch) { break }
                if ch == C.backslash { j = min(n, j + 2); continue }
                if ch == C.squote || ch == C.dquote {
                    if cur < j { segments.append((cur, j, false)) }
                    var k = j + 1
                    while k < n, u[k] != ch {
                        if ch == C.dquote, u[k] == C.backslash { k += 2 } else { k += 1 }
                    }
                    let end = k < n ? k + 1 : n
                    segments.append((j, end, true))
                    j = end
                    cur = j
                    continue
                }
                j += 1
            }
            if cur < j { segments.append((cur, j, false)) }
            let end = j

            // testo senza virgolette, usato per classificare la parola
            var plain = ""
            for s in segments where !s.2 { plain += string(s.0, s.1) }
            let startsQuoted = segments.first?.2 ?? false

            var role: TokenRole
            var optionEnd = -1       // per --nome=valore: fine della parte "opzione"
            if redirectNext {
                redirectNext = false
                role = !plain.isEmpty && plain.allSatisfy({ $0.isASCII && $0.isNumber }) ? .number : .path
            } else if skipValue {
                skipValue = false
                role = .argument
            } else if expectCommand {
                if isAssignment(plain) {
                    role = .variable
                } else if afterWrapper, plain.hasPrefix("-"), plain.count > 1 {
                    role = .option
                    if wrapperValueOptions.contains(plain) { skipValue = true }
                } else if afterWrapper, isNumeric(plain) {
                    role = .number
                } else {
                    role = .command
                    let base = plain.split(separator: "/").last.map(String.init) ?? plain
                    afterWrapper = wrappers.contains(base)
                    expectCommand = afterWrapper
                }
            } else {
                (role, optionEnd) = classifyArgument(plain, firstSegmentStart: segments.first?.0 ?? i, startsQuoted: startsQuoted)
            }

            for (idx, seg) in segments.enumerated() {
                if seg.2 {
                    spans.append(TokenSpan(seg.0, seg.1 - seg.0, .string))
                } else if role == .option, optionEnd > 0, idx == 0, optionEnd < seg.1 {
                    spans.append(TokenSpan(seg.0, optionEnd - seg.0, .option))
                    spans.append(TokenSpan(optionEnd, seg.1 - optionEnd, .argument))
                } else if role == .option, optionEnd > 0, idx > 0 {
                    spans.append(TokenSpan(seg.0, seg.1 - seg.0, .argument))
                } else {
                    spans.append(TokenSpan(seg.0, seg.1 - seg.0, role))
                }
            }
            i = end
        }
        return spans
    }

    // MARK: Classificazione

    private static func classifyArgument(_ word: String, firstSegmentStart: Int, startsQuoted: Bool) -> (TokenRole, Int) {
        if startsQuoted || word.isEmpty { return (.argument, -1) }
        if word.hasPrefix("-"), word.count > 1, !isNumeric(word) {
            if word.hasPrefix("--"), let eq = word.firstIndex(of: "=") {
                let offset = word.utf16.distance(from: word.startIndex, to: eq) + 1
                return (.option, firstSegmentStart + offset)
            }
            return (.option, -1)
        }
        if word.hasPrefix("$") { return (.variable, -1) }
        if word.hasPrefix("/") || word.hasPrefix("./") || word.hasPrefix("../") || word.hasPrefix("~") { return (.path, -1) }
        if isNumeric(word) { return (.number, -1) }
        if word.contains("://") || word.contains("/") { return (.path, -1) }
        return (.argument, -1)
    }

    /// Solo cifre e punteggiatura da indirizzo: 22, 10.0.0.1, 192.168.10.0/24, 80-443, ::1.
    static func isNumeric(_ word: String) -> Bool {
        guard !word.isEmpty, word.contains(where: { $0.isASCII && $0.isNumber }) else { return false }
        return word.allSatisfy { ($0.isASCII && $0.isNumber) || ".:/-,".contains($0) }
    }

    /// NOME=valore prima del comando.
    static func isAssignment(_ word: String) -> Bool {
        guard let eq = word.firstIndex(of: "="), eq != word.startIndex else { return false }
        let name = word[word.startIndex..<eq]
        guard let first = name.first, first.isASCII, first.isLetter || first == "_" else { return false }
        return name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }
    }
}
