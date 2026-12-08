import SwiftUI
import TPPCore

struct ContentView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 230, ideal: 270, max: 380)
        } detail: {
            DetailView()
        }
        .navigationTitle("Terminal++")
        .toolbar {
            ToolbarItemGroup {
                Button { model.showPalette = true } label: { Label("Tavolozza dei comandi", systemImage: "command") }
                    .help("Cerca azioni e connessioni (⌘K)")
            }
        }
        .sheet(isPresented: $model.showPalette) { CommandPalette() }
        .sheet(item: $model.editor) { request in ConnectionEditor(request: request) }
    }
}

// MARK: - Barra laterale

private struct SidebarView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var store: ProfileStore
    @State private var selection: String?

    var body: some View {
        List(selection: $selection) {
            Section("Questo Mac") {
                Label("Shell locale", systemImage: ConnectionKind.local.symbol)
                    .tag("local")
            }
            if !store.savedItems.isEmpty {
                Section("Connessioni") {
                    ForEach(store.savedItems) { SidebarRow(item: $0).tag($0.id) }
                }
            }
            if !store.imported.isEmpty {
                Section("~/.ssh/config") {
                    ForEach(store.imported) { SidebarRow(item: $0).tag($0.id) }
                }
            }
            Section("Porte seriali") {
                if store.serialItems.isEmpty {
                    Text("Nessun adattatore collegato").font(.caption).foregroundStyle(.secondary)
                } else {
                    ForEach(store.serialItems) { SidebarRow(item: $0).tag($0.id) }
                }
            }
        }
        .contextMenu(forSelectionType: String.self) { ids in
            menu(for: ids)
        } primaryAction: { ids in
            for id in ids { open(id) }
        }
        .safeAreaInset(edge: .bottom) { footer }
    }

    private func open(_ id: String) {
        if id == "local" {
            model.newLocalTab()
        } else if let item = store.item(id: id) {
            model.open(item.profile)
        }
    }

    @ViewBuilder
    private func menu(for ids: Set<String>) -> some View {
        if let id = ids.first, let item = store.item(id: id) {
            Button("Connetti") { model.open(item.profile) }
            if item.isSaved {
                Button("Modifica…") { model.edit(item.profile) }
                Button("Duplica") { model.edit(store.duplicate(item.profile)) }
                Divider()
                Button("Elimina", role: .destructive) { store.delete(item.profile) }
            } else if item.profile.kind == .ssh {
                Button("Salva una copia modificabile…") { model.saveCopyAndEdit(item.profile) }
            } else if item.profile.kind == .serial {
                Button("Salva con questi parametri…") { model.saveCopyAndEdit(item.profile) }
            }
        } else if ids.first == "local" {
            Button("Apri una shell locale") { model.newLocalTab() }
        }
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Menu {
                ForEach(ConnectionKind.allCases.filter { $0 != .local }) { kind in
                    Button { model.newConnection(kind: kind) } label: { Label(kind.label, systemImage: kind.symbol) }
                }
            } label: {
                Label("Nuova connessione", systemImage: "plus")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            Spacer()
            Button {
                store.reloadSSHConfig()
                store.refreshSerialPorts()
            } label: { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.borderless)
                .help("Rileggi ~/.ssh/config e rileva le porte seriali")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(.bar)
    }
}

private struct SidebarRow: View {
    let item: SidebarItem
    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).lineLimit(1)
                Text(item.subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        } icon: {
            Image(systemName: item.symbol)
        }
    }
}

// MARK: - Area principale

private struct DetailView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        // La barra delle schede sta IN CIMA alla colonna, non sovrapposta ai pannelli. Con `safeAreaInset`
        // la prima riga di ogni terminale finiva sotto la barra: i pannelli divisi (HSplitView/VSplitView,
        // cioè NSSplitView) non rispettavano quel margine. Causa dedotta dallo screenshot, non documentata.
        // La barra resta in vetro ma occupa il suo spazio. I comandi principali stanno nella finestra e non
        // nella toolbar, così macOS non può nasconderli nel menu di overflow (»).
        VStack(spacing: 0) {
            TabBar()
                .padding(.horizontal, 12).padding(.vertical, 8)
                .glassPanel(cornerRadius: 20)
                .padding(.horizontal, 12).padding(.top, 8).padding(.bottom, 2)
            Group {
                if let tab = model.selectedTab {
                    PaneRoot(tab: tab)
                        .id(tab.id)
                } else {
                    WelcomeView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

/// Radice dei pannelli: osserva la scheda, così una divisione o una chiusura ridisegna l'albero.
private struct PaneRoot: View {
    @ObservedObject var tab: TerminalTab
    var body: some View { PaneTreeView(tab: tab, tree: tab.tree) }
}

private struct TabBar: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HStack(spacing: 10) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(model.tabs) { tab in
                        TabChip(tab: tab, selected: tab.id == model.selectedTabID)
                    }
                }
                .padding(.vertical, 2)
            }
            .layoutPriority(-1)

            newTabMenu
            if let tab = model.selectedTab { PaneControls(tab: tab) }
        }
    }

    private var newTabMenu: some View {
        Menu {
            Button { model.newLocalTab() } label: { Label("Shell locale", systemImage: ConnectionKind.local.symbol) }
            Divider()
            ForEach(ConnectionKind.allCases.filter { $0 != .local }) { kind in
                Button { model.newConnection(kind: kind) } label: { Label("\(kind.label)…", systemImage: kind.symbol) }
            }
        } label: {
            Image(systemName: "plus")
        } primaryAction: {
            model.newLocalTab()
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help("Nuova scheda locale (⌘T) — il menu offre gli altri protocolli")
    }
}

private struct TabChip: View {
    @ObservedObject var tab: TerminalTab
    let selected: Bool

    var body: some View {
        if let session = tab.focused {
            ChipContent(tab: tab, session: session, selected: selected)
        }
    }
}

private struct ChipContent: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var tab: TerminalTab
    @ObservedObject var session: Session
    let selected: Bool

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: session.profile.kind.symbol).font(.caption)
            Text(session.title).lineLimit(1).frame(maxWidth: 160)
            if tab.broadcast {
                Image(systemName: "dot.radiowaves.left.and.right").font(.caption).foregroundStyle(.orange)
            }
            if session.isLogging {
                Image(systemName: "record.circle").font(.caption).foregroundStyle(.red)
            }
            Button { model.closeTab(tab) } label: { Image(systemName: "xmark") }
                .buttonStyle(.plain)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .help("Chiudi la scheda intera, con tutti i suoi pannelli (⇧⌘W)")
        }
        .font(.callout)
        .padding(.horizontal, 10).padding(.vertical, 5)
        .glassCapsule(tint: selected ? Color.accentColor : nil)
        .contentShape(Capsule())
        .onTapGesture { model.select(tab) }
    }
}

/// Comandi del pannello in primo piano: divisione, broadcast, barra di input, registro, ricerca, BREAK.
private struct PaneControls: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var tab: TerminalTab

    var body: some View {
        if let session = tab.focused {
            Controls(tab: tab, session: session)
        }
    }

    private struct Controls: View {
        @EnvironmentObject private var model: AppModel
        @ObservedObject var tab: TerminalTab
        @ObservedObject var session: Session

        var body: some View {
            GlassGroup(spacing: 8) {
                HStack(spacing: 6) {
                    icon("rectangle.split.2x1", tab.canSplit ? "Dividi a destra (⌘D)" : limitHelp, enabled: tab.canSplit) { model.splitFocused(.horizontal) }
                    icon("rectangle.split.1x2", tab.canSplit ? "Dividi in basso (⇧⌘D)" : limitHelp, enabled: tab.canSplit) { model.splitFocused(.vertical) }
                    icon("dot.radiowaves.left.and.right", "Broadcast: scrivi in tutti i pannelli (⌥⌘B)",
                         active: tab.broadcast, tint: .orange) { model.toggleBroadcast() }
                    icon("text.cursor", session.inputMode == .bar ? "Barra di input attiva: passa al terminale diretto (⌥⌘I)"
                                                                  : "Terminale diretto: passa alla barra con evidenziazione (⌥⌘I)",
                         active: session.inputMode == .bar, tint: .teal) { model.toggleInputMode() }
                    icon("record.circle", session.isLogging ? "Registro attivo: clic per fermarlo (⌥⌘L)" : "Registra la sessione con orari (⌥⌘L)",
                         active: session.isLogging, tint: .red) { model.toggleLogging() }
                    icon("magnifyingglass", "Cerca nell'output (⌘F)") { model.showFind() }
                    if tab.sessions.count > 1 {
                        icon("xmark.rectangle", "Chiudi il pannello in primo piano (⌘W)") { model.closeFocusedPane() }
                        icon("rectangle.compress.vertical", "Tieni solo questo pannello: chiude gli altri") { model.keepOnlyFocused() }
                    }
                    if session.profile.kind == .serial {
                        icon("bolt.horizontal", "Invia BREAK sulla seriale") { model.sendBreak() }
                    }
                }
            }
            .fixedSize()
            .layoutPriority(2)
        }

        private var limitHelp: String { "Limite di \(TerminalTab.maxPanes) pannelli per scheda: chiudine uno o apri una nuova scheda" }

        private func icon(_ symbol: String, _ help: String, active: Bool = false, tint: Color = .accentColor,
                          enabled: Bool = true, action: @escaping () -> Void) -> some View {
            Button(action: action) { Image(systemName: symbol).frame(width: 18, height: 18) }
                .glassButton(prominent: active)
                .tint(active ? tint : nil)
                .disabled(!enabled)
                .help(help)
        }
    }
}

// MARK: - Benvenuto

private struct WelcomeView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "terminal")
                .font(.system(size: 54, weight: .light))
                .foregroundStyle(.tint)
            Text("Terminal++").font(.largeTitle.bold())
            Text("Shell locale, SSH, Mosh, Telnet, seriale, TCP e TLS: un solo terminale, con l'evidenziazione già dentro.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 440)
            GlassGroup(spacing: 12) {
                HStack(spacing: 12) {
                    Button { model.newLocalTab() } label: { Label("Shell locale", systemImage: "terminal") }
                        .glassButton(prominent: true)
                        .controlSize(.large)
                    Button { model.newConnection(kind: .ssh) } label: { Label("Nuova connessione SSH", systemImage: "lock.shield") }
                        .glassButton()
                        .controlSize(.large)
                    Button { model.showPalette = true } label: { Label("Tavolozza ⌘K", systemImage: "command") }
                        .glassButton()
                        .controlSize(.large)
                }
            }
        }
        .padding(40)
        .glassPanel(cornerRadius: 28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
