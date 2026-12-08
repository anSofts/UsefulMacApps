import AppKit
import Combine
import Foundation
import SwiftUI

/// Stato dell'app. Niente più terminale unico condiviso: ogni modulo si lancia in una
/// propria sessione isolata (un mini-contenitore), raccolte in schede. Le azioni di sistema
/// (installa, disinstalla, aggiorna) aprono una sessione "manutenzione" senza restrizioni.
@MainActor
final class ForensicsToolboxModel: ObservableObject {
    @Published var environment = ToolingEnvironment.loadCached() ?? .empty
    @Published var isDetecting = false
    @Published var selectedCategory: ModuleCategory? = .forensics
    @Published var selectedModuleID: Module.ID?
    @Published var search = ""

    @Published var workCase = WorkCase.scratch()
    @Published private(set) var sessions: [ModuleSession] = []
    @Published var activeSessionID: ModuleSession.ID?
    @Published var pendingAuth: PendingLaunch?

    /// Una richiesta di avvio in attesa della conferma d'autorizzazione (strumenti a doppio uso).
    struct PendingLaunch: Identifiable {
        let id = UUID()
        let module: Module
        let recipe: Recipe?
        let command: String
        let containment: Containment
    }

    init() {
        Task {
            await Task.yield()
            await refresh()
        }
    }

    // MARK: Catalogo visibile

    var visibleModules: [Module] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        let base: [Module]
        if query.isEmpty {
            base = selectedCategory.map(ModuleCatalog.modules(in:)) ?? ModuleCatalog.all
        } else {
            base = ModuleCatalog.all.filter {
                $0.name.lowercased().contains(query) || $0.summary.lowercased().contains(query)
                    || $0.id.lowercased().contains(query)
            }
        }
        return base.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }

    var selectedModule: Module? {
        selectedModuleID.flatMap { id in ModuleCatalog.all.first { $0.id == id } }
    }

    func isInstalled(_ module: Module) -> Bool { environment.isInstalled(module) }
    func installedCount(in category: ModuleCategory) -> Int {
        ModuleCatalog.modules(in: category).filter(environment.isInstalled).count
    }
    var totalInstalled: Int { ModuleCatalog.all.filter(environment.isInstalled).count }

    // MARK: Rilevamento ambiente

    func refresh() async {
        isDetecting = true
        let detected = await ToolingEnvironment.detect()
        isDetecting = false
        guard detected != .empty else { return }
        if detected != environment {
            environment = detected
            detected.saveToCache()
        }
    }

    // MARK: Sessioni (mini-contenitori)

    var activeSession: ModuleSession? {
        sessions.first { $0.id == activeSessionID }
    }

    /// Apre una nuova sessione per una ricetta già compilata e ne mette in scena il comando.
    @discardableResult
    func openSession(module: Module, recipe: Recipe?, command: String,
                     containment: Containment, autorun: Bool = false) -> ModuleSession {
        let session = ModuleSession(module: module, recipe: recipe, command: command,
                                    containment: containment, workCase: workCase)
        sessions.append(session)
        activeSessionID = session.id
        // Lo staging avviene quando la vista è in finestra; qui scegliamo solo se eseguire subito.
        Task { @MainActor in
            if autorun { session.runCommand() } else { session.stageCommand() }
        }
        return session
    }

    /// Richiesta di avvio: per gli strumenti a doppio uso passa prima dalla conferma.
    func launch(module: Module, recipe: Recipe?, command: String, containment: Containment) {
        if module.requiresAuthorization {
            pendingAuth = PendingLaunch(module: module, recipe: recipe, command: command, containment: containment)
            return
        }
        openSession(module: module, recipe: recipe, command: command, containment: containment)
    }

    func confirmPending() {
        guard let p = pendingAuth else { return }
        pendingAuth = nil
        openSession(module: p.module, recipe: p.recipe, command: p.command, containment: p.containment)
    }
    func cancelPending() { pendingAuth = nil }

    func closeSession(_ session: ModuleSession) {
        session.interrupt()
        sessions.removeAll { $0.id == session.id }
        if activeSessionID == session.id { activeSessionID = sessions.last?.id }
    }

    /// Apre una sessione grezza di manutenzione (brew/pipx) senza restrizioni.
    private func openMaintenance(_ command: String, title: String) {
        let synthetic = Module("_maintenance", title, command, .utilities, .builtIn, launch: .cli(command))
        openSession(module: synthetic, recipe: nil, command: command, containment: .open, autorun: true)
        scheduleRefresh()
    }

    // MARK: Installazione / avvio dei moduli

    func install(_ module: Module) {
        guard let command = module.install.installCommand() else {
            if case .manual(let url) = module.install { NSWorkspace.shared.open(url) }
            return
        }
        var full = command
        if case .pipx = module.install, !environment.hasPipx {
            full = "brew install pipx && pipx ensurepath && " + command
        }
        openMaintenance(full, title: "Installa \(module.name)")
    }

    func uninstall(_ module: Module) {
        guard let command = module.install.uninstallCommand() else { return }
        openMaintenance(command, title: "Disinstalla \(module.name)")
    }

    func updateAll() { openMaintenance("brew update && brew upgrade", title: "Aggiorna tutto") }

    func stageHomebrewInstall() { openMaintenance(Homebrew.installCommand, title: "Installa Homebrew") }

    func installCategory(_ category: ModuleCategory) {
        let commands = ModuleCatalog.modules(in: category)
            .filter { !isInstalled($0) }
            .compactMap { $0.install.installCommand() }
        guard !commands.isEmpty else { return }
        openMaintenance(commands.joined(separator: " && "), title: "Installa categoria")
    }

    /// Avvio "rapido" di un modulo senza ricetta scelta: app grafiche, URL, o CLI con guida.
    func quickLaunch(_ module: Module) {
        switch module.launch {
        case .openApp(let app):
            openMaintenance("open -a \(ShellQuote.quote(app))", title: module.name)
        case .openURL(let url):
            NSWorkspace.shared.open(url)
        case .cli:
            if let recipe = module.recipes.first {
                prepareRecipe(module: module, recipe: recipe)
            }
        case .none:
            break
        }
    }

    /// Prepara una ricetta senza campi (o con soli campi facoltativi) e la lancia direttamente.
    func prepareRecipe(module: Module, recipe: Recipe) {
        if recipe.fields.contains(where: { $0.required }) {
            // La compilazione avviene nella scheda del modulo; qui non facciamo nulla.
            return
        }
        if let command = recipe.command(values: [:], sudo: recipe.needsSudo) {
            launch(module: module, recipe: recipe, command: command,
                   containment: recipe.defaultContainment ?? module.defaultContainment)
        }
    }

    func showInstallCommand(_ module: Module) {
        guard let command = module.install.installCommand() else { return }
        Clipboard.copy(command)
    }

    func chooseCaseDirectory() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.prompt = "Usa come caso"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        workCase = WorkCase(name: url.lastPathComponent, directory: url)
    }

    private func scheduleRefresh() {
        Task {
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            await refresh()
        }
    }
}

enum Clipboard {
    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
