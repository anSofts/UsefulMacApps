import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Serve solo se il binario è lanciato fuori dal bundle .app (es. `swift run`):
        // dentro il bundle l'Info.plist basta già, e forzarlo aggiunge lavoro all'avvio.
        guard Bundle.main.bundleURL.pathExtension != "app" else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct NetScannerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var vm = ScanViewModel()

    var body: some Scene {
        WindowGroup("netScanner") {
            ContentView()
                .environmentObject(vm)
                .frame(minWidth: 960, minHeight: 520)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .saveItem) {
                Button("Esporta risultati in CSV…") { vm.exportCSV(vm.hosts) }
                    .keyboardShortcut("e", modifiers: .command)
                    .disabled(vm.hosts.isEmpty)
            }
            CommandMenu("Scansione") {
                Button("Avvia / interrompi scansione") { vm.toggleScan() }
                    .keyboardShortcut("r", modifiers: .command)
                Button("Rileggi interfacce di rete") { vm.refreshInterfaces() }
                Divider()
                Button("Wake-on-LAN manuale…") { vm.showWakeSheet = true }
                    .keyboardShortcut("w", modifiers: [.command, .shift])
                Divider()
                Button("Aggiorna database produttori") { vm.updateVendorDatabase() }
            }
        }
    }
}
