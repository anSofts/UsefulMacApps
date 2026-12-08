import Foundation

/// Cosa scrivere quando si trascina qualcosa su un terminale o sulla barra di input.
///
/// - File e cartelle: percorsi completi, ognuno protetto per la shell e separati da uno spazio,
///   più uno spazio finale, così si può continuare a scrivere (come fa Terminal.app).
/// - Link: l'indirizzo, protetto anche lui (`?`, `&`, `*` per la shell hanno un significato).
/// - Testo: così com'è, con gli a capo trasformati in Invio per il terminale.
public enum DropText {
    /// Percorsi di file e cartelle. Vuoto se non c'è niente.
    public static func forPaths(_ paths: [String]) -> String {
        let usable = paths.filter { !$0.isEmpty }
        guard !usable.isEmpty else { return "" }
        return usable.map(ShellQuote.quote).joined(separator: " ") + " "
    }

    /// Indirizzi web (o di altro tipo) trascinati da un browser.
    public static func forLinks(_ links: [String]) -> String {
        forPaths(links)
    }

    /// Spazio da mettere davanti se il cursore è attaccato a una parola: `ls` + file → `ls 'file'`.
    public static func needsLeadingSpace(before previous: Character?) -> Bool {
        guard let previous else { return false }
        return !previous.isWhitespace
    }

    /// Testo per il terminale: CRLF e LF diventano CR, cioè il tasto Invio.
    public static func terminalBytes(_ text: String) -> [UInt8] {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\r")
                             .replacingOccurrences(of: "\n", with: "\r")
        return Array(normalized.utf8)
    }
}
