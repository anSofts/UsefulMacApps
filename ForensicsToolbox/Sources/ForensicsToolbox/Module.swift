import Foundation
import SwiftUI

/// Come si installa un modulo. Tutto passa da gestori di pacchetti ufficiali e verificabili:
/// nessun binario scaricato "alla cieca".
enum InstallKind: Equatable, Sendable {
    case brewFormula(String)   // strumento da riga di comando (brew install <nome>)
    case brewCask(String)      // app con interfaccia grafica (brew install --cask <nome>)
    case pipx(String)          // CLI Python isolato (pipx install <nome>)
    case builtIn               // già presente in macOS (es. tcpdump, dtrace)
    case manual(URL)           // da scaricare a mano dal sito del progetto

    func installCommand() -> String? {
        switch self {
        case .brewFormula(let n): return "brew install \(n)"
        case .brewCask(let n):    return "brew install --cask \(n)"
        case .pipx(let n):        return "pipx install \(n)"
        case .builtIn, .manual:   return nil
        }
    }

    func uninstallCommand() -> String? {
        switch self {
        case .brewFormula(let n): return "brew uninstall \(n)"
        case .brewCask(let n):    return "brew uninstall --cask \(n)"
        case .pipx(let n):        return "pipx uninstall \(n)"
        case .builtIn, .manual:   return nil
        }
    }

    var packageManagerLabel: String {
        switch self {
        case .brewFormula: return "Homebrew"
        case .brewCask:    return "Homebrew (app)"
        case .pipx:        return "pipx"
        case .builtIn:     return "incluso in macOS"
        case .manual:      return "download manuale"
        }
    }
}

/// Come si avvia un modulo, una volta installato.
enum LaunchKind: Equatable, Sendable {
    case none                  // libreria o dipendenza: nessun avvio diretto
    case cli(String)           // comando da eseguire in una sessione isolata (es. "nmap")
    case openApp(String)       // app grafica da aprire (es. "Wireshark")
    case openURL(URL)          // risorsa web (es. CyberChef)
}

/// Un modulo è uno strumento "impacchettato": sa come installarsi, quali ricette offre
/// e in che contenitore (isolamento) gira per impostazione predefinita.
struct Module: Identifiable, Equatable, Sendable {
    let id: String
    let name: String
    let summary: String
    let category: ModuleCategory
    let install: InstallKind
    let launch: LaunchKind
    let homepage: URL?
    /// true per gli strumenti a doppio uso (test di sicurezza): chiedono conferma dell'autorizzazione.
    let requiresAuthorization: Bool

    init(_ id: String, _ name: String, _ summary: String, _ category: ModuleCategory,
         _ install: InstallKind, launch: LaunchKind = .none, homepage: String? = nil,
         auth: Bool = false) {
        self.id = id
        self.name = name
        self.summary = summary
        self.category = category
        self.install = install
        self.launch = launch
        self.homepage = homepage.flatMap(URL.init(string:))
        self.requiresAuthorization = auth
    }

    /// Il comando base (senza "sudo" né argomenti), se il modulo è un CLI.
    var command: String? {
        guard case .cli(let line) = launch else { return nil }
        return line
    }

    /// Nome dell'eseguibile, utile per "--help".
    var executable: String? {
        guard let line = command else { return nil }
        let parts = line.split(separator: " ").map(String.init)
        return parts.first == "sudo" ? parts.dropFirst().first : parts.first
    }

    var isRunnableInSession: Bool { command != nil }

    /// Ricette del modulo: quelle scritte a mano più due generiche sempre presenti.
    var recipes: [Recipe] { RecipeBook.recipes(for: self) }

    /// Contenitore predefinito: chi analizza campioni sospetti parte in quarantena.
    var defaultContainment: Containment {
        switch category {
        case .malware, .reversing: return .quarantine
        case .forensics:           return .confined
        default:                   return .open
        }
    }
}

enum ModuleCategory: String, CaseIterable, Identifiable, Sendable {
    case discovery   = "Rete: scoperta e scansione"
    case traffic     = "Rete: analisi del traffico"
    case webapp      = "Applicazioni web"
    case credentials = "Password e hash"
    case forensics   = "Forensics e imaging"
    case malware     = "Memoria e malware"
    case reversing   = "Reverse engineering"
    case mobile      = "Dispositivi mobili"
    case osint       = "OSINT"
    case cloud       = "Cloud e container"
    case monitoring  = "Monitoraggio macOS"
    case crypto      = "Crittografia e privacy"
    case utilities   = "Utilità e dati"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .discovery:   return "antenna.radiowaves.left.and.right"
        case .traffic:     return "waveform.path.ecg"
        case .webapp:      return "globe"
        case .credentials: return "key.horizontal"
        case .forensics:   return "internaldrive"
        case .malware:     return "ant"
        case .reversing:   return "cpu"
        case .mobile:      return "iphone"
        case .osint:       return "magnifyingglass"
        case .cloud:       return "cloud"
        case .monitoring:  return "speedometer"
        case .crypto:      return "lock.shield"
        case .utilities:   return "wrench.and.screwdriver"
        }
    }

    /// Colore di categoria, usato con parsimonia (icona del modulo e scheda).
    var tint: Color {
        switch self {
        case .discovery, .traffic:    return .blue
        case .webapp:                 return .indigo
        case .credentials:            return .purple
        case .forensics:              return .teal
        case .malware:                return .red
        case .reversing:              return .orange
        case .mobile:                 return .pink
        case .osint:                  return .mint
        case .cloud:                  return .cyan
        case .monitoring:             return .green
        case .crypto:                 return .yellow
        case .utilities:              return .gray
        }
    }
}
