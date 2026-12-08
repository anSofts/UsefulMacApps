import Foundation

/// Un tema colori del terminale. I colori sono 0xRRGGBB; `ansi` contiene i 16 colori ANSI
/// (0–7 normali, 8–15 brillanti), gli stessi che usano ls, git e l'evidenziazione di zsh.
public struct TerminalTheme: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let background: UInt32
    public let foreground: UInt32
    public let ansi: [UInt32]
    public let isDark: Bool

    public static let notte = TerminalTheme(
        id: "notte", name: "Notte", background: 0x0E1320, foreground: 0xD7DEEE,
        ansi: [0x2B3347, 0xFF6B7A, 0x7EE0A3, 0xF6D77A, 0x6EA8FF, 0xC79BFF, 0x67D8E6, 0xC8D0E4,
               0x4A5470, 0xFF8F9B, 0xA0F0BD, 0xFFE59E, 0x94C0FF, 0xDDBBFF, 0x8FE8F2, 0xF2F5FB],
        isDark: true)

    public static let mocha = TerminalTheme(
        id: "mocha", name: "Catppuccin Mocha", background: 0x1E1E2E, foreground: 0xCDD6F4,
        ansi: [0x45475A, 0xF38BA8, 0xA6E3A1, 0xF9E2AF, 0x89B4FA, 0xF5C2E7, 0x94E2D5, 0xBAC2DE,
               0x585B70, 0xF38BA8, 0xA6E3A1, 0xF9E2AF, 0x89B4FA, 0xF5C2E7, 0x94E2D5, 0xA6ADC8],
        isDark: true)

    public static let solarizedDark = TerminalTheme(
        id: "solarized-dark", name: "Solarized Dark", background: 0x002B36, foreground: 0x839496,
        ansi: [0x073642, 0xDC322F, 0x859900, 0xB58900, 0x268BD2, 0xD33682, 0x2AA198, 0xEEE8D5,
               0x586E75, 0xCB4B16, 0x93A1A1, 0x657B83, 0x839496, 0x6C71C4, 0x93A1A1, 0xFDF6E3],
        isDark: true)

    public static let chiaro = TerminalTheme(
        id: "chiaro", name: "Chiaro", background: 0xFAFAFA, foreground: 0x2B2F36,
        ansi: [0x2B2F36, 0xC62828, 0x2E7D32, 0xB26A00, 0x1565C0, 0x8E24AA, 0x00838F, 0xB0B6C0,
               0x555B66, 0xE53935, 0x43A047, 0xE69500, 0x1E88E5, 0xAB47BC, 0x00ACC1, 0xD0D5DD],
        isDark: false)

    public static let all: [TerminalTheme] = [.notte, .mocha, .solarizedDark, .chiaro]

    public static func named(_ id: String) -> TerminalTheme {
        all.first { $0.id == id } ?? .notte
    }

    public static func components(_ hex: UInt32) -> (r: UInt8, g: UInt8, b: UInt8) {
        (UInt8((hex >> 16) & 0xFF), UInt8((hex >> 8) & 0xFF), UInt8(hex & 0xFF))
    }
}
