import Combine
import Foundation
import TPPCore

/// Una riga della barra laterale.
struct SidebarItem: Identifiable {
    let id: String
    let title: String
    let subtitle: String
    let symbol: String
    let profile: ConnectionProfile
    let isSaved: Bool
}

/// Rubrica delle connessioni: quelle salvate dall'utente (JSON), gli host letti da ~/.ssh/config
/// (sola lettura: ssh resta l'unico a decidere come collegarsi) e le porte seriali presenti.
final class ProfileStore: ObservableObject {
    @Published private(set) var saved: [ConnectionProfile] = []
    @Published private(set) var imported: [SidebarItem] = []
    @Published private(set) var serialPorts: [String] = []

    init() {
        load()
        reloadSSHConfig()
        refreshSerialPorts()
    }

    // MARK: Elenchi per l'interfaccia

    var savedItems: [SidebarItem] {
        saved.map { SidebarItem(id: "saved:\($0.id.uuidString)", title: $0.displayName, subtitle: $0.summary,
                                symbol: $0.kind.symbol, profile: $0, isSaved: true) }
            .sorted { ($0.profile.group, $0.title.lowercased()) < ($1.profile.group, $1.title.lowercased()) }
    }

    var serialItems: [SidebarItem] {
        serialPorts.map { path in
            var profile = ConnectionProfile(name: (path as NSString).lastPathComponent, kind: .serial)
            profile.serial.device = path
            return SidebarItem(id: "serial:\(path)", title: (path as NSString).lastPathComponent,
                               subtitle: "Seriale · \(profile.serial.shortDescription)",
                               symbol: ConnectionKind.serial.symbol, profile: profile, isSaved: false)
        }
    }

    var allItems: [SidebarItem] { savedItems + imported + serialItems }

    func item(id: String) -> SidebarItem? { allItems.first { $0.id == id } }

    // MARK: Modifiche

    func upsert(_ profile: ConnectionProfile) {
        if let index = saved.firstIndex(where: { $0.id == profile.id }) {
            saved[index] = profile
        } else {
            saved.append(profile)
        }
        persist()
    }

    func delete(_ profile: ConnectionProfile) {
        saved.removeAll { $0.id == profile.id }
        persist()
    }

    func duplicate(_ profile: ConnectionProfile) -> ConnectionProfile {
        var copy = profile
        copy.id = UUID()
        copy.name = profile.displayName + " (copia)"
        copy.useSSHConfigAlias = profile.useSSHConfigAlias
        return copy
    }

    // MARK: Persistenza

    private func load() {
        guard let data = try? Data(contentsOf: AppPaths.profilesURL),
              let profiles = try? JSONDecoder().decode([ConnectionProfile].self, from: data) else { return }
        saved = profiles
    }

    private func persist() {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(saved) else { return }
        try? data.write(to: AppPaths.profilesURL, options: .atomic)
    }

    // MARK: ~/.ssh/config

    func reloadSSHConfig() {
        let home = NSHomeDirectory()
        var entries: [SSHHostEntry] = []

        func read(_ path: String, depth: Int) {
            guard depth < 5, let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
            let parsed = SSHConfigParser.parse(text)
            entries += parsed.hosts
            for pattern in parsed.includes {
                for resolved in Self.expand(pattern, home: home) { read(resolved, depth: depth + 1) }
            }
        }
        read(home + "/.ssh/config", depth: 0)

        var seen = Set<String>()
        imported = entries.compactMap { entry -> SidebarItem? in
            guard seen.insert(entry.alias).inserted else { return nil }
            var profile = ConnectionProfile(name: entry.alias, kind: .ssh)
            profile.host = entry.alias
            profile.useSSHConfigAlias = true
            profile.user = entry.user ?? ""
            profile.port = entry.port
            profile.group = "~/.ssh/config"
            let target = [entry.user.map { "\($0)@" } ?? "", entry.hostName ?? entry.alias, entry.port.map { ":\($0)" } ?? ""].joined()
            return SidebarItem(id: "ssh:\(entry.alias)", title: entry.alias, subtitle: "SSH · \(target)",
                               symbol: ConnectionKind.ssh.symbol, profile: profile, isSaved: false)
        }
    }

    /// Espande il percorso di una direttiva Include (tilde, relativo a ~/.ssh, caratteri jolly).
    static func expand(_ pattern: String, home: String) -> [String] {
        var path = pattern
        if path.hasPrefix("~") {
            path = home + String(path.dropFirst())
        } else if !path.hasPrefix("/") {
            path = home + "/.ssh/" + path
        }
        guard path.contains("*") || path.contains("?") else { return [path] }
        let dir = (path as NSString).deletingLastPathComponent
        let mask = (path as NSString).lastPathComponent
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []
        return names.sorted().filter { fnmatch(mask, $0, 0) == 0 }.map { dir + "/" + $0 }
    }

    // MARK: Seriali

    func refreshSerialPorts() {
        serialPorts = SerialPorts.available()
    }
}
