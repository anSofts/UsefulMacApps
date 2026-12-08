import Foundation

/// Un host definito in ~/.ssh/config (solo i nomi "veri": niente caratteri jolly).
public struct SSHHostEntry: Equatable, Identifiable, Sendable {
    public var alias: String
    public var hostName: String?
    public var user: String?
    public var port: Int?
    public var identityFile: String?
    public var proxyJump: String?

    public var id: String { alias }

    public init(alias: String, hostName: String? = nil, user: String? = nil, port: Int? = nil,
                identityFile: String? = nil, proxyJump: String? = nil) {
        self.alias = alias
        self.hostName = hostName
        self.user = user
        self.port = port
        self.identityFile = identityFile
        self.proxyJump = proxyJump
    }
}

/// Lettura di ~/.ssh/config. Segue la regola di ssh: per ogni parametro vince la PRIMA occorrenza.
/// Le direttive `Include` vengono restituite a parte: le risolve chi legge i file.
public enum SSHConfigParser {
    public static func parse(_ text: String) -> (hosts: [SSHHostEntry], includes: [String]) {
        var finished: [SSHHostEntry] = []
        var current: [SSHHostEntry] = []
        var includes: [String] = []

        func flush() { finished += current; current = [] }

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let (keyword, value) = split(line)
            switch keyword {
            case "host":
                flush()
                for name in tokens(value) where !name.contains(where: { "*?!".contains($0) }) {
                    current.append(SSHHostEntry(alias: name))
                }
            case "match":
                flush()                      // i blocchi Match non si attribuiscono a nessun host
            case "include":
                includes += tokens(value)
            case "hostname":
                for i in current.indices where current[i].hostName == nil { current[i].hostName = value }
            case "user":
                for i in current.indices where current[i].user == nil { current[i].user = value }
            case "port":
                if let p = Int(value) { for i in current.indices where current[i].port == nil { current[i].port = p } }
            case "identityfile":
                for i in current.indices where current[i].identityFile == nil { current[i].identityFile = value }
            case "proxyjump":
                for i in current.indices where current[i].proxyJump == nil { current[i].proxyJump = value }
            default:
                break
            }
        }
        flush()
        return (finished, includes)
    }

    /// "Keyword valore" oppure "Keyword=valore" → (keyword minuscola, valore senza virgolette).
    static func split(_ line: String) -> (String, String) {
        guard let end = line.firstIndex(where: { $0 == " " || $0 == "\t" || $0 == "=" }) else {
            return (line.lowercased(), "")
        }
        let keyword = String(line[line.startIndex..<end]).lowercased()
        var rest = line[end...].trimmingCharacters(in: .whitespaces)
        if rest.hasPrefix("=") { rest = String(rest.dropFirst()).trimmingCharacters(in: .whitespaces) }
        if rest.count >= 2, rest.hasPrefix("\""), rest.hasSuffix("\"") { rest = String(rest.dropFirst().dropLast()) }
        return (keyword, rest)
    }

    /// Valori separati da spazi, con le virgolette rispettate.
    static func tokens(_ value: String) -> [String] {
        var result: [String] = []
        var current = ""
        var quoted = false
        for ch in value {
            if ch == "\"" { quoted.toggle(); continue }
            if (ch == " " || ch == "\t") && !quoted {
                if !current.isEmpty { result.append(current); current = "" }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { result.append(current) }
        return result
    }
}
