import AppKit
import Combine
import TPPCore

/// Cartelle dell'app. Tutto sta in ~/Library/Application Support/Terminal++ : niente Documenti,
/// così macOS non chiede alcun permesso aggiuntivo.
enum AppPaths {
    static var supportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        let dir = base.appendingPathComponent("Terminal++", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static var logsDir: URL {
        let dir = supportDir.appendingPathComponent("Logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        return dir
    }

    static var zshDir: URL { supportDir.appendingPathComponent("zsh", isDirectory: true) }
    static var profilesURL: URL { supportDir.appendingPathComponent("profiles.json") }
}

/// Prepara la ZDOTDIR con cui parte la zsh locale (vedi ZshIntegration).
enum ZshSupport {
    static func install() -> URL? {
        let dir = AppPaths.zshDir
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            for (name, content) in ZshIntegration.files() {
                let url = dir.appendingPathComponent(name)
                if (try? String(contentsOf: url, encoding: .utf8)) != content {
                    try content.write(to: url, atomically: true, encoding: .utf8)
                }
            }
            return dir
        } catch {
            return nil
        }
    }
}

/// Ambiente dei processi figli: quello vero dell'app (serve SSH_AUTH_SOCK per l'agent delle chiavi)
/// più le variabili che dicono ai programmi che terminale hanno davanti.
enum SessionEnvironment {
    static func make(extra: [String: String] = [:]) -> [String] {
        var env = ProcessInfo.processInfo.environment
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"
        env["TERM_PROGRAM"] = "TerminalPlusPlus"
        if env["LANG"] == nil { env["LANG"] = "en_US.UTF-8" }
        for (key, value) in extra { env[key] = value }
        return env.map { "\($0.key)=\($0.value)" }
    }
}

extension NSColor {
    convenience init(hex: UInt32) {
        let c = TerminalTheme.components(hex)
        self.init(srgbRed: CGFloat(c.r) / 255, green: CGFloat(c.g) / 255, blue: CGFloat(c.b) / 255, alpha: 1)
    }
}

enum Clipboard {
    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// Preferenze dell'app, salvate in UserDefaults.
final class AppSettings: ObservableObject {
    private let defaults = UserDefaults.standard

    @Published var themeID: String { didSet { defaults.set(themeID, forKey: "themeID") } }
    @Published var fontSize: Double { didSet { defaults.set(fontSize, forKey: "fontSize") } }
    @Published var remoteInputMode: InputMode { didSet { defaults.set(remoteInputMode.rawValue, forKey: "remoteInputMode") } }
    @Published var localInlineHighlight: Bool { didSet { defaults.set(localInlineHighlight, forKey: "localInlineHighlight") } }
    @Published var loggingEnabled: Bool { didSet { defaults.set(loggingEnabled, forKey: "loggingEnabled") } }
    /// Option come tasto Meta (Alt-b, Alt-f…). Spento di default: su tastiera italiana Option serve per @ # [ ] { }.
    @Published var optionAsMeta: Bool { didSet { defaults.set(optionAsMeta, forKey: "optionAsMeta") } }
    @Published private(set) var history: [String]

    var theme: TerminalTheme { TerminalTheme.named(themeID) }

    init() {
        let d = UserDefaults.standard
        themeID = d.string(forKey: "themeID") ?? TerminalTheme.notte.id
        let size = d.double(forKey: "fontSize")
        fontSize = size >= 9 ? min(size, 32) : 13
        remoteInputMode = InputMode(rawValue: d.string(forKey: "remoteInputMode") ?? "") ?? .bar
        localInlineHighlight = d.object(forKey: "localInlineHighlight") as? Bool ?? true
        loggingEnabled = d.bool(forKey: "loggingEnabled")
        optionAsMeta = d.bool(forKey: "optionAsMeta")
        history = d.stringArray(forKey: "barHistory") ?? []
    }

    func addHistory(_ line: String) {
        let text = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, history.last != text else { return }
        history.append(text)
        if history.count > 500 { history.removeFirst(history.count - 500) }
        defaults.set(history, forKey: "barHistory")
    }

    func clearHistory() {
        history = []
        defaults.removeObject(forKey: "barHistory")
    }
}
