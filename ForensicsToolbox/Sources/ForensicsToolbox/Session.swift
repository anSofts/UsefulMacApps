import AppKit
import Combine
import Foundation
import SwiftTerm
import SwiftUI

/// Un "caso": una cartella di lavoro che raccoglie le sessioni e fa da confine di scrittura
/// per i contenitori `.confined` / `.quarantine`. Senza caso si lavora nella home.
struct WorkCase: Identifiable, Equatable, Sendable {
    let id = UUID()
    var name: String
    var directory: URL

    static func scratch() -> WorkCase {
        let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
        let dir = base.appendingPathComponent("ForensicsToolbox", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return WorkCase(name: "Scrivania ForensicsToolbox", directory: dir)
    }
}

/// Lo stato di una sessione di modulo.
enum SessionState: Equatable, Sendable {
    case idle        // pronta, comando non ancora lanciato
    case running
    case finished(Int32)
    case failed(String)

    var isRunning: Bool { if case .running = self { return true }; return false }
}

/// Una sessione = un modulo che gira nel suo contenitore, con il suo terminale a vista.
///
/// È un "mini-contenitore eseguibile": possiede una LocalProcessTerminalView di SwiftTerm,
/// avvia una shell nella cartella del caso e, se il contenitore è ristretto, avvolge il comando
/// in `sandbox-exec` con un profilo Seatbelt generato al volo.
///
/// @MainActor perché possiede una NSView.
@MainActor
final class ModuleSession: ObservableObject, Identifiable {
    let id = UUID()
    let module: Module
    let recipe: Recipe?
    let title: String

    @Published private(set) var state: SessionState = .idle
    @Published var containment: Containment
    @Published private(set) var commandLine: String

    let terminal: LocalProcessTerminalView
    private let coordinator: Coordinator
    private let workDirectory: URL
    private var shellStarted = false

    init(module: Module, recipe: Recipe?, command: String, containment: Containment, workCase: WorkCase) {
        self.module = module
        self.recipe = recipe
        self.title = recipe?.title ?? module.name
        self.commandLine = command
        self.containment = containment
        self.workDirectory = workCase.directory
        terminal = LocalProcessTerminalView(frame: .zero)
        coordinator = Coordinator()
        coordinator.owner = self
        terminal.processDelegate = coordinator
        applyTheme()
    }

    /// Avvia la shell della sessione (una volta sola), posizionata nella cartella del caso.
    func startShellIfNeeded() {
        guard !shellStarted else { return }
        shellStarted = true
        let shell = Self.userShell()
        let name = (shell as NSString).lastPathComponent
        var env = Terminal.getEnvironmentVariables(termName: "xterm-256color")
        env.append("LANG=en_US.UTF-8")
        env.append("FORENSICSTOOLBOX_CONTAINMENT=\(containment.rawValue)")
        terminal.startProcess(executable: shell, args: ["-l"], environment: env,
                              execName: "-\(name)", currentDirectory: workDirectory.path)
    }

    /// Prepara il comando nel terminale (contenitore applicato) SENZA eseguirlo:
    /// l'operatore lo rilegge e preme Invio. È la modalità predefinita, "firma e lancia".
    func stageCommand() {
        startShellIfNeeded()
        terminal.send(txt: wrapped(commandLine))
        focus()
    }

    /// Esegue subito il comando (contenitore applicato).
    func runCommand() {
        startShellIfNeeded()
        state = .running
        terminal.send(txt: wrapped(commandLine) + "\n")
    }

    /// Avvolge il comando nel contenitore scelto. Per `.open` resta il comando così com'è.
    private func wrapped(_ command: String) -> String {
        guard let profile = containment.sandboxProfile(writable: [workDirectory]) else { return command }
        // Si scrive il profilo in un file temporaneo e si lancia il comando sotto sandbox-exec.
        // Si usa `zsh -lc` così include/alias dell'utente restano disponibili dentro il sandbox.
        let profilePath = FileManager.default.temporaryDirectory
            .appendingPathComponent("forensicstoolbox-\(id.uuidString).sb").path
        try? profile.write(toFile: profilePath, atomically: true, encoding: .utf8)
        let shell = Self.userShell()
        return "sandbox-exec -f \(ShellQuote.quote(profilePath)) \(ShellQuote.quote(shell)) -lc \(ShellQuote.quote(command))"
    }

    func interrupt() { terminal.send(txt: "\u{03}") }
    func focus() { terminal.window?.makeFirstResponder(terminal) }

    private static func userShell() -> String {
        if let s = ProcessInfo.processInfo.environment["SHELL"], !s.isEmpty { return s }
        return "/bin/zsh"
    }

    private func applyTheme() {
        terminal.nativeForegroundColor = NSColor(calibratedWhite: 0.92, alpha: 1)
        terminal.nativeBackgroundColor = NSColor(calibratedRed: 0.07, green: 0.08, blue: 0.11, alpha: 1)
        if let mono = NSFont(name: "Menlo", size: 12.5) { terminal.font = mono }
    }

    fileprivate func processEnded(_ code: Int32?) {
        if case .running = state { state = .finished(code ?? 0) }
    }

    /// Il delegate di SwiftTerm non è isolato sul main actor: il Coordinator resta nonisolated
    /// e rientra sul main actor per toccare lo stato.
    final class Coordinator: NSObject, LocalProcessTerminalViewDelegate {
        weak var owner: ModuleSession?
        func processTerminated(source: TerminalView, exitCode: Int32?) {
            let owner = self.owner
            Task { @MainActor in owner?.processEnded(exitCode) }
        }
        func sizeChanged(source: LocalProcessTerminalView, newCols: Int, newRows: Int) {}
        func setTerminalTitle(source: LocalProcessTerminalView, title: String) {}
        func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
    }
}

/// Ponte SwiftUI ⇄ AppKit per il terminale di una sessione.
struct SessionTerminalView: NSViewRepresentable {
    let session: ModuleSession
    func makeNSView(context: Context) -> LocalProcessTerminalView {
        let session = session
        Task { @MainActor in session.startShellIfNeeded() }
        return session.terminal
    }
    func updateNSView(_ nsView: LocalProcessTerminalView, context: Context) {}
}
