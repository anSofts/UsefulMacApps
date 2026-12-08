import Foundation

/// Il "contenitore" in cui gira una sessione di modulo.
///
/// Niente Docker né macchine virtuali: si usa il sandbox del kernel di macOS (Seatbelt) tramite
/// `/usr/bin/sandbox-exec`, lo stesso meccanismo usato da Bazel e da vari strumenti di sviluppo.
/// Apple lo indica come deprecato da anni ma è presente e funzionante anche su macOS 26.
/// Il profilo parte da "(allow default)" e TOGLIE solo ciò che serve: così shell, Homebrew e pipx
/// continuano a funzionare e non si incappa nei sysctl richiesti da zsh su Tahoe.
enum Containment: String, CaseIterable, Identifiable, Codable, Sendable {
    case open        // nessuna restrizione (scansioni di rete, OSINT…)
    case offline     // niente rete
    case confined    // scrittura consentita solo nella cartella del caso (e nei temporanei)
    case quarantine  // entrambe: per analizzare campioni sospetti

    var id: String { rawValue }

    var label: String {
        switch self {
        case .open:       return "Libero"
        case .offline:    return "Senza rete"
        case .confined:   return "Scrittura nel caso"
        case .quarantine: return "Quarantena"
        }
    }

    var symbol: String {
        switch self {
        case .open:       return "shippingbox"
        case .offline:    return "wifi.slash"
        case .confined:   return "folder.badge.gearshape"
        case .quarantine: return "lock.shield"
        }
    }

    var explanation: String {
        switch self {
        case .open:
            return "Nessuna restrizione: il modulo vede la rete e può scrivere ovunque tu possa scrivere."
        case .offline:
            return "Il modulo non può aprire connessioni di rete. Utile per esaminare file senza che \"telefonino a casa\"."
        case .confined:
            return "Il modulo può leggere tutto ma scrivere solo nella cartella della sessione/caso e nei temporanei: l'evidenza originale non si tocca."
        case .quarantine:
            return "Senza rete e con scrittura limitata al caso. Per campioni sospetti, documenti malevoli e immagini disco."
        }
    }

    var blocksNetwork: Bool { self == .offline || self == .quarantine }
    var confinesWrites: Bool { self == .confined || self == .quarantine }
    var isRestricted: Bool { self != .open }

    /// Profilo Seatbelt (SBPL). `writable` sono le cartelle in cui la scrittura resta permessa.
    func sandboxProfile(writable: [URL]) -> String? {
        guard isRestricted else { return nil }
        var lines = ["(version 1)", "(allow default)"]
        if blocksNetwork {
            lines.append("(deny network*)")
        }
        if confinesWrites {
            lines.append("(deny file-write*)")
            // Percorsi reali: il sandbox ragiona sui percorsi risolti (/tmp → /private/tmp).
            var paths = writable.map { $0.resolvingSymlinksInPath().path }
            paths += ["/private/tmp", "/private/var/folders", "/dev"]
            let rules = paths.map { "(subpath \"\(Self.escape($0))\")" }.joined(separator: " ")
            lines.append("(allow file-write* \(rules))")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private static func escape(_ path: String) -> String {
        path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    }
}

/// Quoting per la shell POSIX: 'testo' con gli apici singoli interni chiusi e riaperti.
enum ShellQuote {
    static func quote(_ value: String) -> String {
        if !value.isEmpty, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "@%+=:,./-_".contains($0)) }) {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
