import AppKit
import SwiftUI
import TPPCore

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Serve solo se il binario parte fuori da un .app (es. `swift run`).
        guard Bundle.main.bundleURL.pathExtension != "app" else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct TerminalPlusPlusApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .environmentObject(model.store)
                .environmentObject(model.settings)
                .frame(minWidth: 980, minHeight: 620)
                .onAppear { if model.tabs.isEmpty { model.newLocalTab() } }
        }
        .commands { menus }

        Settings {
            SettingsView()
                .environmentObject(model)
                .environmentObject(model.settings)
        }
    }

    @CommandsBuilder
    private var menus: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("Nuova scheda locale") { model.newLocalTab() }
                .keyboardShortcut("t")
            Button("Nuova connessione…") { model.newConnection(kind: .ssh) }
                .keyboardShortcut("n")
            Button("Tavolozza dei comandi…") { model.showPalette = true }
                .keyboardShortcut("k")
        }
        CommandGroup(replacing: .saveItem) {
            Button("Chiudi pannello") { model.closeFocusedPane() }
                .keyboardShortcut("w")
            Button("Chiudi scheda") { model.closeSelectedTab() }
                .keyboardShortcut("w", modifiers: [.command, .shift])
        }
        CommandMenu("Terminale") {
            Button("Dividi a destra") { model.splitFocused(.horizontal) }
                .keyboardShortcut("d")
            Button("Dividi in basso") { model.splitFocused(.vertical) }
                .keyboardShortcut("d", modifiers: [.command, .shift])
            Divider()
            Button("Pannello successivo") { model.focusPane(forward: true) }
                .keyboardShortcut("]")
            Button("Pannello precedente") { model.focusPane(forward: false) }
                .keyboardShortcut("[")
            Button("Scheda successiva") { model.selectTab(offset: 1) }
                .keyboardShortcut("]", modifiers: [.command, .shift])
            Button("Scheda precedente") { model.selectTab(offset: -1) }
                .keyboardShortcut("[", modifiers: [.command, .shift])
            Divider()
            Button("Cerca nell'output…") { model.showFind() }
                .keyboardShortcut("f")
            Toggle("Broadcast: scrivi in tutti i pannelli", isOn: Binding(
                get: { model.selectedTab?.broadcast ?? false },
                set: { _ in model.toggleBroadcast() }))
                .keyboardShortcut("b", modifiers: [.command, .option])
            Button("Alterna barra di input / terminale diretto") { model.toggleInputMode() }
                .keyboardShortcut("i", modifiers: [.command, .option])
            Button("Registra la sessione con orari") { model.toggleLogging() }
                .keyboardShortcut("l", modifiers: [.command, .option])
            Button("Apri la cartella dei registri") { model.openLogsFolder() }
            Button("Invia BREAK (seriale)") { model.sendBreak() }
            Divider()
            Button("Riconnetti") { model.reconnectFocused() }
            Divider()
            Button("Ingrandisci il carattere") { model.zoom(1) }
                .keyboardShortcut("=")
            Button("Riduci il carattere") { model.zoom(-1) }
                .keyboardShortcut("-")
            Button("Dimensione predefinita") { model.resetZoom() }
                .keyboardShortcut("0")
        }
    }
}

/// Impostazioni (⌘,).
struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var settings: AppSettings

    private var highlightInstalled: Bool {
        ZshIntegration.isHighlightInstalled(fileExists: FileManager.default.fileExists(atPath:))
    }

    var body: some View {
        Form {
            Section("Aspetto") {
                Picker("Tema colori", selection: $settings.themeID) {
                    ForEach(TerminalTheme.all) { Text($0.name).tag($0.id) }
                }
                Stepper("Dimensione del carattere: \(Int(settings.fontSize)) pt", value: $settings.fontSize, in: 9...32, step: 1)
            }
            Section("Tastiera") {
                Toggle("Usa Option come tasto Meta (Alt-b, Alt-f…)", isOn: $settings.optionAsMeta)
                Text("Lascialo spento se scrivi con una tastiera non americana: con Option attivo come Meta la @ (⌥ò), il # (⌥à) e le parentesi quadre e graffe non si scrivono.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Evidenziazione del testo") {
                Toggle("Shell locale: evidenziazione dentro il terminale (zsh)", isOn: $settings.localInlineHighlight)
                HStack {
                    Image(systemName: highlightInstalled ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(highlightInstalled ? Color.green : Color.orange)
                    Text(highlightInstalled ? "zsh-syntax-highlighting è installato" : "zsh-syntax-highlighting non è installato")
                    Spacer()
                    if !highlightInstalled {
                        Button("Installa con Homebrew") { model.installHighlightPlugins() }
                    }
                }
                Picker("Sessioni remote, seriali e di rete", selection: $settings.remoteInputMode) {
                    ForEach(InputMode.allCases) { Text($0.label).tag($0) }
                }
                Text("Con la barra di input l'evidenziazione funziona su qualsiasi protocollo, anche dove non puoi installare nulla. Ogni connessione può sovrascrivere questa scelta.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Registri") {
                Toggle("Registra ogni nuova sessione con data e ora per riga", isOn: $settings.loggingEnabled)
                HStack {
                    Text(AppPaths.logsDir.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button("Apri") { model.openLogsFolder() }
                }
            }
            Section("Cronologia della barra") {
                Button("Cancella la cronologia (\(settings.history.count) righe)") { settings.clearHistory() }
                    .disabled(settings.history.isEmpty)
            }
        }
        .formStyle(.grouped)
        .frame(width: 520, height: 520)
    }
}
