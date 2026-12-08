import AppKit
import Foundation
import NetScannerCore

/// Servizio raggiungibile su un host, con l'azione che lo apre nell'app di macOS giusta.
struct Service: Identifiable {
    enum Launch {
        case url(String)   // "%@" viene sostituito con l'IP
        case rdp
        case terminal(String)
    }

    let id: String
    let port: UInt16?
    let title: String
    let systemImage: String
    let launch: Launch

    static let catalog: [Service] = [
        Service(id: "https5001", port: 5001, title: "Web HTTPS (porta 5001)", systemImage: "lock.shield", launch: .url("https://%@:5001")),
        Service(id: "https", port: 443, title: "Web HTTPS", systemImage: "lock.shield", launch: .url("https://%@")),
        Service(id: "http5000", port: 5000, title: "Web HTTP (porta 5000)", systemImage: "globe", launch: .url("http://%@:5000")),
        Service(id: "http", port: 80, title: "Web HTTP", systemImage: "globe", launch: .url("http://%@")),
        Service(id: "http8080", port: 8080, title: "Web HTTP (porta 8080)", systemImage: "globe", launch: .url("http://%@:8080")),
        Service(id: "smb", port: 445, title: "Cartelle condivise (SMB)", systemImage: "folder", launch: .url("smb://%@")),
        Service(id: "afp", port: 548, title: "Cartelle condivise (AFP)", systemImage: "folder", launch: .url("afp://%@")),
        Service(id: "ssh", port: 22, title: "SSH nel Terminale", systemImage: "terminal", launch: .url("ssh://%@")),
        Service(id: "rdp", port: 3389, title: "Desktop remoto (RDP)", systemImage: "display", launch: .rdp),
        Service(id: "vnc", port: 5900, title: "Condivisione schermo (VNC)", systemImage: "rectangle.on.rectangle", launch: .url("vnc://%@")),
        Service(id: "ftp", port: 21, title: "FTP", systemImage: "arrow.up.arrow.down", launch: .url("ftp://%@")),
        Service(id: "telnet", port: 23, title: "Telnet nel Terminale", systemImage: "terminal", launch: .url("telnet://%@"))
    ]

    static let tools: [Service] = [
        Service(id: "ping", port: nil, title: "Ping continuo", systemImage: "waveform.path.ecg", launch: .terminal("ping %@")),
        Service(id: "traceroute", port: nil, title: "Traceroute", systemImage: "point.3.connected.trianglepath.dotted", launch: .terminal("traceroute %@"))
    ]

    static func detected(on host: HostResult) -> [Service] {
        catalog.filter { service in
            guard let port = service.port else { return false }
            return host.openPorts.contains(port) || (service.id == "smb" && host.openPorts.contains(139))
        }
    }

    /// Azione del doppio clic: il servizio "più utile" disponibile.
    static func preferred(for host: HostResult) -> Service? {
        detected(on: host).first
    }

    func run(on ip: IPv4) {
        let address = ip.description
        switch launch {
        case .url(let template):
            if let url = URL(string: template.replacingOccurrences(of: "%@", with: address)) {
                NSWorkspace.shared.open(url)
            }
        case .rdp:
            HostActions.openRDP(address)
        case .terminal(let template):
            HostActions.runInTerminal(template.replacingOccurrences(of: "%@", with: address))
        }
    }
}

enum HostActions {
    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    /// Crea un file .rdp temporaneo e lo apre con l'app predefinita (Windows App / Microsoft Remote Desktop).
    static func openRDP(_ address: String) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(address).rdp")
        let content = "full address:s:\(address)\r\nprompt for credentials:i:1\r\nscreen mode id:i:2\r\n"
        do {
            try content.write(to: url, atomically: true, encoding: .utf8)
            NSWorkspace.shared.open(url)
        } catch {
            NSSound.beep()
        }
    }

    /// Apre un comando in una nuova finestra del Terminale (macOS chiederà il permesso di automazione la prima volta).
    static func runInTerminal(_ command: String) {
        let escaped = command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let source = """
        tell application "Terminal"
            activate
            do script "\(escaped)"
        end tell
        """
        var error: NSDictionary?
        _ = NSAppleScript(source: source)?.executeAndReturnError(&error)
        if error != nil { NSSound.beep() }
    }
}
