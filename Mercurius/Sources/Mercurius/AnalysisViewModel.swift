import AppKit
import MercuriusCore
import Foundation
import SwiftUI
import UniformTypeIdentifiers

enum SidebarItem: Hashable {
    case overview
    case check(CheckID)
    case query
    case headers
    case dmarcReports
}

@MainActor
final class AnalysisViewModel: ObservableObject {
    @Published var domainInput = ""
    @Published var resolvers: [Resolver] = []
    @Published var resolverID = ""
    @Published var selectorsText = ""
    @Published var extraIPsText = ""
    @Published var checkCertificates = true
    @Published var checkBlacklists = true
    @Published var selection: SidebarItem? = .overview
    @Published var alertMessage: String?

    @Published private(set) var results: [CheckID: CheckResult] = [:]
    @Published private(set) var report: DomainReport?
    @Published private(set) var isRunning = false
    @Published private(set) var analyzedDomain: String?

    init() {
        reloadResolvers()
    }

    var resolver: Resolver {
        resolvers.first { $0.id == resolverID } ?? .cloudflare
    }

    func reloadResolvers() {
        var seen = Set<String>()
        resolvers = (Resolver.system() + Resolver.publicResolvers).filter { seen.insert($0.address).inserted }
        if !resolvers.contains(where: { $0.id == resolverID }) {
            resolverID = resolvers.first?.id ?? Resolver.cloudflare.id
        }
    }

    /// Il controllo è in corso (analisi avviata e risultato non ancora arrivato)?
    func isPending(_ id: CheckID) -> Bool {
        guard isRunning, results[id] == nil else { return false }
        if id == .certificates && !checkCertificates { return false }
        if id == .blacklist && !checkBlacklists { return false }
        return true
    }

    func analyze() {
        guard !isRunning else { return }
        guard let domain = DomainAnalyzer.normalize(domainInput) else {
            alertMessage = "Inserisci un dominio valido, per esempio esempio.it (per i domini con accenti usa la forma xn--)."
            return
        }
        domainInput = domain
        results = [:]
        report = nil
        analyzedDomain = domain
        isRunning = true
        if case .check? = selection {} else { selection = .overview }

        var options = AnalysisOptions()
        options.dkimSelectors = Self.split(selectorsText)
        options.extraIPs = Self.split(extraIPsText)
        options.checkCertificates = checkCertificates
        options.checkBlacklists = checkBlacklists

        let analyzer = DomainAnalyzer(resolver: resolver)
        Task {
            let finished = await analyzer.run(domain: domain, options: options) { [weak self] result in
                guard let self else { return }
                Task { @MainActor in self.results[result.id] = result }
            }
            for result in finished.results { results[result.id] = result }
            report = finished
            isRunning = false
        }
    }

    /// Avvia l'analisi completa di un dominio aggiungendo un selettore DKIM (dall'analisi delle intestazioni).
    func analyze(domain: String, selector: String) {
        domainInput = domain
        var selectors = Self.split(selectorsText)
        if !selectors.contains(selector) { selectors.insert(selector, at: 0) }
        selectorsText = selectors.joined(separator: ", ")
        selection = .overview
        analyze()
    }

    func exportMarkdown() {
        guard let report else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        panel.nameFieldStringValue = "Mercurius-\(report.domain).md"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try ReportExporter.markdown(report).write(to: url, atomically: true, encoding: .utf8)
        } catch {
            alertMessage = "Impossibile salvare il report: \(error.localizedDescription)"
        }
    }

    static func split(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }).map(String.init)
    }
}

enum Clipboard {
    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

extension Severity {
    var color: Color {
        switch self {
        case .ok: return .green
        case .info: return .blue
        case .warning: return .orange
        case .error: return .red
        }
    }
}
