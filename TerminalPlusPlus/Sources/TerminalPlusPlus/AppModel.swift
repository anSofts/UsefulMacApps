import AppKit
import Combine
import SwiftTerm
import TPPCore

/// Richiesta di aprire l'editor di una connessione.
struct EditorRequest: Identifiable {
    let id = UUID()
    var profile: ConnectionProfile
    var isNew: Bool
}

/// Una voce della tavolozza dei comandi.
struct PaletteItem: Identifiable {
    let id: String
    let title: String
    let subtitle: String
    let symbol: String
    let action: () -> Void
}

/// Stato dell'app: schede, connessioni, impostazioni. Tutte le azioni dei menu passano da qui.
final class AppModel: ObservableObject {
    @Published private(set) var tabs: [TerminalTab] = []
    @Published var selectedTabID: UUID?
    @Published var showPalette = false
    @Published var editor: EditorRequest?
    @Published var message: String?

    let settings = AppSettings()
    let store = ProfileStore()

    private var cancellables = Set<AnyCancellable>()
    private var mouseMonitor: Any?

    init() {
        // @Published avvisa PRIMA della modifica: si usa il valore ricevuto, non quello ancora vecchio nelle impostazioni.
        settings.$themeID
            .dropFirst()
            .sink { [weak self] id in
                let theme = TerminalTheme.named(id)
                self?.allSessions.forEach { $0.applyTheme(theme) }
            }
            .store(in: &cancellables)
        settings.$fontSize
            .dropFirst()
            .sink { [weak self] size in
                self?.allSessions.forEach { $0.applyFont(CGFloat(size)) }
            }
            .store(in: &cancellables)
        settings.$optionAsMeta
            .dropFirst()
            .sink { [weak self] enabled in
                self?.allSessions.forEach { $0.applyOptionAsMeta(enabled) }
            }
            .store(in: &cancellables)
        installMouseMonitor()
    }

    deinit {
        if let mouseMonitor { NSEvent.removeMonitor(mouseMonitor) }
    }

    var selectedTab: TerminalTab? { tabs.first { $0.id == selectedTabID } }
    var focusedSession: Session? { selectedTab?.focused }
    var allSessions: [Session] { tabs.flatMap { $0.orderedSessions } }

    // MARK: Aprire e chiudere

    func newLocalTab() { open(ConnectionProfile(name: "", kind: .local)) }

    func open(_ profile: ConnectionProfile) {
        let session = Session(profile: profile, settings: settings)
        let tab = TerminalTab(session: session)
        tabs.append(tab)
        selectedTabID = tab.id
        focusSoon(session)
    }

    func splitFocused(_ axis: SplitAxis) {
        guard let tab = selectedTab, let current = tab.focused, tab.canSplit else {
            NSSound.beep()
            return
        }
        let session = Session(profile: current.profile, settings: settings)
        tab.split(axis: axis, with: session)
        focusSoon(session)
    }

    func closeFocusedPane() {
        guard let tab = selectedTab else { return }
        closePane(tab, id: tab.focusedID)
    }

    func closePane(_ tab: TerminalTab, id: UUID) {
        if tab.close(id) {
            removeTab(tab)
        } else {
            focusSoon(tab.focused)
        }
    }

    /// Torna a un solo pannello (quello in primo piano) senza chiudere la shell.
    func keepOnlyFocused() {
        guard let tab = selectedTab, tab.sessions.count > 1 else { return }
        tab.closeOthers()
        focusSoon(tab.focused)
    }

    func closeSelectedTab() {
        if let tab = selectedTab { closeTab(tab) }
    }

    func closeTab(_ tab: TerminalTab) {
        tab.closeAll()
        removeTab(tab)
    }

    private func removeTab(_ tab: TerminalTab) {
        guard let index = tabs.firstIndex(where: { $0.id == tab.id }) else { return }
        tabs.remove(at: index)
        if selectedTabID == tab.id {
            selectedTabID = tabs.isEmpty ? nil : tabs[min(index, tabs.count - 1)].id
            focusSoon(selectedTab?.focused)
        }
    }

    func select(_ tab: TerminalTab) {
        selectedTabID = tab.id
        focusSoon(tab.focused)
    }

    func selectTab(offset: Int) {
        guard tabs.count > 1, let current = tabs.firstIndex(where: { $0.id == selectedTabID }) else { return }
        select(tabs[(current + offset + tabs.count) % tabs.count])
    }

    func focusPane(forward: Bool) {
        guard let tab = selectedTab else { return }
        tab.focusNeighbor(forward: forward)
        focusSoon(tab.focused)
    }

    func focus(_ session: Session) {
        guard let tab = selectedTab, tab.sessions[session.id] != nil, tab.focusedID != session.id else { return }
        tab.focusedID = session.id
    }

    /// Dà il fuoco alla sessione appena la vista è nella finestra.
    func focusSoon(_ session: Session?) {
        guard let session else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) { session.focusPreferred() }
    }

    // MARK: Azioni sul pannello in primo piano

    func toggleBroadcast() { selectedTab?.broadcast.toggle() }
    func toggleInputMode() { focusedSession?.toggleInputMode() }
    func toggleLogging() { focusedSession?.toggleLogging() }
    func showFind() { focusedSession?.showFindBar() }
    func sendBreak() { focusedSession?.sendBreak() }
    func reconnectFocused() { focusedSession?.reconnect() }
    func openLogsFolder() { NSWorkspace.shared.open(AppPaths.logsDir) }

    func zoom(_ delta: Double) {
        settings.fontSize = min(32, max(9, settings.fontSize + delta))
    }

    func resetZoom() { settings.fontSize = 13 }

    // MARK: Connessioni

    func newConnection(kind: ConnectionKind) {
        var profile = ConnectionProfile(name: "", kind: kind)
        if kind == .telnet || kind == .tcp { profile.port = kind.defaultPort }
        if kind == .serial { profile.serial.device = store.serialPorts.first ?? "" }
        editor = EditorRequest(profile: profile, isNew: true)
    }

    func edit(_ profile: ConnectionProfile) {
        editor = EditorRequest(profile: profile, isNew: false)
    }

    /// Per un host importato da ~/.ssh/config: si parte da una copia modificabile.
    func saveCopyAndEdit(_ profile: ConnectionProfile) {
        var copy = profile
        copy.id = UUID()
        editor = EditorRequest(profile: copy, isNew: true)
    }

    /// Installa i plugin di evidenziazione aprendo una scheda locale con il comando già in esecuzione.
    func installHighlightPlugins() {
        var profile = ConnectionProfile(name: "Installa evidenziazione", kind: .local)
        profile.inputMode = .bar
        profile.startupCommand = "brew install zsh-syntax-highlighting zsh-autosuggestions"
        open(profile)
    }

    // MARK: Clic del mouse → pannello in primo piano

    /// SwiftTerm gestisce da solo il fuoco della tastiera; qui si aggiorna il pannello "attivo" della scheda
    /// (cornice evidenziata, bersaglio del broadcast) quando si clicca su un terminale o sulla sua barra.
    private func installMouseMonitor() {
        mouseMonitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] event in
            guard let self, let window = event.window, let content = window.contentView,
                  var view = content.hitTest(event.locationInWindow) else { return event }
            while true {
                if let terminal = view as? TerminalView,
                   let session = self.allSessions.first(where: { $0.view === terminal }) {
                    self.focus(session)
                    break
                }
                if let bar = view as? BarTextView, let id = bar.sessionID,
                   let session = self.allSessions.first(where: { $0.id == id }) {
                    self.focus(session)
                    break
                }
                guard let parent = view.superview else { break }
                view = parent
            }
            return event
        }
    }

    // MARK: Tavolozza dei comandi

    func paletteItems() -> [PaletteItem] {
        var items: [PaletteItem] = []
        func add(_ id: String, _ title: String, _ subtitle: String, _ symbol: String, _ action: @escaping () -> Void) {
            items.append(PaletteItem(id: id, title: title, subtitle: subtitle, symbol: symbol, action: action))
        }

        add("act.local", "Nuova scheda locale", "Shell di login", "plus.rectangle") { [weak self] in self?.newLocalTab() }
        for kind in ConnectionKind.allCases where kind != .local {
            add("act.new.\(kind.rawValue)", "Nuova connessione \(kind.label)…", "Apre l'editor", kind.symbol) { [weak self] in
                self?.newConnection(kind: kind)
            }
        }
        if selectedTab != nil {
            if selectedTab?.canSplit == true {
            add("act.splitH", "Dividi a destra", "Nuovo pannello affiancato", "rectangle.split.2x1") { [weak self] in self?.splitFocused(.horizontal) }
            add("act.splitV", "Dividi in basso", "Nuovo pannello sotto", "rectangle.split.1x2") { [weak self] in self?.splitFocused(.vertical) }
            }
            if (selectedTab?.sessions.count ?? 0) > 1 {
                add("act.keepOne", "Tieni solo questo pannello", "Chiude gli altri senza toccare questo", "rectangle.compress.vertical") { [weak self] in self?.keepOnlyFocused() }
            }
            add("act.closePane", "Chiudi pannello", "", "xmark.rectangle") { [weak self] in self?.closeFocusedPane() }
            add("act.closeTab", "Chiudi scheda", "", "xmark.square") { [weak self] in self?.closeSelectedTab() }
            add("act.broadcast", "Broadcast: scrivi in tutti i pannelli", "Attiva o disattiva", "dot.radiowaves.left.and.right") { [weak self] in self?.toggleBroadcast() }
            add("act.inputmode", "Alterna barra di input / terminale diretto", "", "text.cursor") { [weak self] in self?.toggleInputMode() }
            add("act.log", "Registro della sessione con orari", "Attiva o disattiva", "doc.text") { [weak self] in self?.toggleLogging() }
            add("act.find", "Cerca nell'output", "", "magnifyingglass") { [weak self] in self?.showFind() }
            add("act.reconnect", "Riconnetti", "Riavvia la sessione in primo piano", "arrow.clockwise") { [weak self] in self?.reconnectFocused() }
            if focusedSession?.profile.kind == .serial {
                add("act.break", "Invia BREAK", "Segnale di interruzione sulla seriale", "bolt.horizontal") { [weak self] in self?.sendBreak() }
            }
        }
        add("act.logs", "Apri la cartella dei registri", AppPaths.logsDir.path, "folder") { [weak self] in self?.openLogsFolder() }
        add("act.zoomIn", "Ingrandisci il carattere", "", "textformat.size.larger") { [weak self] in self?.zoom(1) }
        add("act.zoomOut", "Riduci il carattere", "", "textformat.size.smaller") { [weak self] in self?.zoom(-1) }
        add("act.ssh", "Rileggi ~/.ssh/config", "", "arrow.triangle.2.circlepath") { [weak self] in self?.store.reloadSSHConfig() }
        add("act.serial", "Rileva le porte seriali", "", "cable.connector") { [weak self] in self?.store.refreshSerialPorts() }
        for theme in TerminalTheme.all {
            add("theme.\(theme.id)", "Tema: \(theme.name)", "", "paintpalette") { [weak self] in self?.settings.themeID = theme.id }
        }
        for item in store.allItems {
            let profile = item.profile
            add("open.\(item.id)", "Connetti: \(item.title)", item.subtitle, item.symbol) { [weak self] in self?.open(profile) }
        }
        return items
    }
}
