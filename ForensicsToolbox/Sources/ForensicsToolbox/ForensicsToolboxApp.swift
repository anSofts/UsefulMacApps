import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        guard Bundle.main.bundleURL.pathExtension != "app" else { return }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct ForensicsToolboxApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = ForensicsToolboxModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 1100, minHeight: 720)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .toolbar) {
                Button("Scegli il caso…") { model.chooseCaseDirectory() }
                    .keyboardShortcut("o", modifiers: [.command, .shift])
            }
            CommandMenu("Moduli") {
                Button("Rileva installati") { Task { await model.refresh() } }
                    .keyboardShortcut("r", modifiers: .command)
                Button("Aggiorna tutto (brew upgrade)") { model.updateAll() }
                    .disabled(!model.environment.hasBrew)
                Divider()
                Button("Installa la categoria corrente") {
                    if let category = model.selectedCategory { model.installCategory(category) }
                }
                .disabled(!model.environment.hasBrew)
            }
        }
    }
}
