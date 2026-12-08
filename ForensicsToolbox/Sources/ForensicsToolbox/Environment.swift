import Foundation

/// Rileva lo stato dell'ambiente in modo silenzioso (fuori dal terminale a vista):
/// presenza di Homebrew e pipx, elenco di formule/cask/pacchetti già installati.
///
/// Gira un'unica shell di login che stampa tutto, così la verifica è veloce e PATH è quello vero.
struct ToolingEnvironment: Sendable, Codable, Equatable {
    var brewPrefix: String?
    var hasPipx: Bool
    var installedFormulae: Set<String>
    var installedCasks: Set<String>
    var installedPipx: Set<String>
    var appsPresent: Set<String>   // nomi di app in /Applications (minuscolo, senza .app)

    static let empty = ToolingEnvironment(brewPrefix: nil, hasPipx: false,
                                          installedFormulae: [], installedCasks: [],
                                          installedPipx: [], appsPresent: [])

    var hasBrew: Bool { brewPrefix != nil }

    // MARK: Cache su disco
    // All'avvio mostriamo subito l'ultimo stato noto (lettura di pochi KB, istantanea);
    // il rilevamento vero gira poi in background e aggiorna solo ciò che è cambiato.

    private static let cacheKey = "ForensicsToolbox.environment.v1"

    static func loadCached() -> ToolingEnvironment? {
        guard let data = UserDefaults.standard.data(forKey: cacheKey) else { return nil }
        return try? JSONDecoder().decode(ToolingEnvironment.self, from: data)
    }

    func saveToCache() {
        guard let data = try? JSONEncoder().encode(self) else { return }
        UserDefaults.standard.set(data, forKey: Self.cacheKey)
    }

    /// Uno strumento è installato? La logica dipende dal gestore.
    func isInstalled(_ tool: Module) -> Bool {
        switch tool.install {
        case .brewFormula(let name):
            return installedFormulae.contains(name.lowercased())
        case .brewCask(let name):
            if installedCasks.contains(name.lowercased()) { return true }
            // Fallback: alcune app (es. Objective-See) possono essere installate fuori da brew.
            if case .openApp(let app) = tool.launch { return appsPresent.contains(app.lowercased()) }
            return false
        case .pipx(let name):
            return installedPipx.contains(name.lowercased())
        case .builtIn:
            return true
        case .manual:
            if case .openApp(let app) = tool.launch { return appsPresent.contains(app.lowercased()) }
            return false
        }
    }

    static func detect() async -> ToolingEnvironment {
        let script = """
        echo "@@PREFIX"; command -v brew >/dev/null 2>&1 && brew --prefix 2>/dev/null
        echo "@@PIPX"; command -v pipx >/dev/null 2>&1 && echo yes
        echo "@@FORMULAE"; command -v brew >/dev/null 2>&1 && brew list --formula -1 2>/dev/null
        echo "@@CASKS"; command -v brew >/dev/null 2>&1 && brew list --cask -1 2>/dev/null
        echo "@@PIPXLIST"; command -v pipx >/dev/null 2>&1 && pipx list --short 2>/dev/null
        echo "@@APPS"; ls -1 /Applications 2>/dev/null; ls -1 "$HOME/Applications" 2>/dev/null
        echo "@@END"
        """
        guard let output = await runLoginShell(script) else { return .empty }
        return parse(output)
    }

    static func parse(_ output: String) -> ToolingEnvironment {
        var env = ToolingEnvironment.empty
        var section = ""
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("@@") { section = line; continue }
            if line.isEmpty { continue }
            switch section {
            case "@@PREFIX":  env.brewPrefix = line
            case "@@PIPX":    env.hasPipx = (line == "yes")
            case "@@FORMULAE": env.installedFormulae.insert(line.lowercased())
            case "@@CASKS":    env.installedCasks.insert(line.lowercased())
            case "@@PIPXLIST":
                // "pipx list --short" stampa "pacchetto versione".
                if let name = line.split(separator: " ").first { env.installedPipx.insert(name.lowercased()) }
            case "@@APPS":
                if line.hasSuffix(".app") {
                    env.appsPresent.insert(String(line.dropLast(4)).lowercased())
                }
            default: break
            }
        }
        return env
    }

    private static func runLoginShell(_ script: String) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let shell = ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh"
                let process = Process()
                process.executableURL = URL(fileURLWithPath: shell)
                process.arguments = ["-l", "-c", script]
                let pipe = Pipe()
                process.standardOutput = pipe
                process.standardError = FileHandle.nullDevice
                do {
                    try process.run()
                } catch {
                    continuation.resume(returning: nil)
                    return
                }
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                continuation.resume(returning: String(decoding: data, as: UTF8.self))
            }
        }
    }
}

enum Homebrew {
    /// Comando ufficiale di installazione di Homebrew (da rivedere ed eseguire a mano).
    static let installCommand =
        #"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)""#
}
