import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Solo se il binario è lanciato fuori dal bundle .app (es. `swift run`).
        guard Bundle.main.bundleURL.pathExtension != "app" else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct MercuriusApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var vm = AnalysisViewModel()

    var body: some Scene {
        WindowGroup("Mercurius") {
            ContentView()
                .environmentObject(vm)
                .frame(minWidth: 980, minHeight: 620)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .saveItem) {
                Button("Esporta report Markdown…") { vm.exportMarkdown() }
                    .keyboardShortcut("e", modifiers: .command)
            }
            CommandMenu("Analisi") {
                Button("Analizza") { vm.analyze() }
                    .keyboardShortcut("r", modifiers: .command)
                Button("Panoramica") { vm.selection = .overview }
                    .keyboardShortcut("1", modifiers: .command)
                Button("Interroga DNS") { vm.selection = .query }
                    .keyboardShortcut("d", modifiers: .command)
                Button("Analizza intestazioni") { vm.selection = .headers }
                    .keyboardShortcut("h", modifiers: [.command, .shift])
                Button("Report DMARC") { vm.selection = .dmarcReports }
                    .keyboardShortcut("m", modifiers: [.command, .shift])
                Divider()
                Button("Rileggi i DNS di sistema") { vm.reloadResolvers() }
            }
        }
    }
}
