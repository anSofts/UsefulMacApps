import AppKit
import MercuriusCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Supporto al trascinamento di file

enum FileDrop {
    /// Estrae gli URL dei file trascinati (macOS 13 compatibile).
    static func urls(from providers: [NSItemProvider], completion: @escaping ([URL]) -> Void) -> Bool {
        let matching = providers.filter { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }
        guard !matching.isEmpty else { return false }
        let group = DispatchGroup()
        let collected = URLBox()
        for provider in matching {
            group.enter()
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                if let data = item as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                    collected.append(url)
                } else if let url = item as? URL {
                    collected.append(url)
                }
                group.leave()
            }
        }
        group.notify(queue: .main) { completion(collected.all) }
        return true
    }

    static func readText(_ url: URL) -> String? {
        (try? String(contentsOf: url, encoding: .utf8)) ?? (try? String(contentsOf: url, encoding: .isoLatin1))
    }
}

private final class URLBox: @unchecked Sendable {
    private var urls: [URL] = []
    private let lock = NSLock()
    func append(_ url: URL) { lock.lock(); urls.append(url); lock.unlock() }
    var all: [URL] { lock.lock(); defer { lock.unlock() }; return urls }
}

// MARK: - Analizzatore di intestazioni

struct HeaderAnalyzerView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    @State private var raw = ""
    @State private var analysis: HeaderAnalysis?
    @State private var dropTargeted = false

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Intestazioni del messaggio").font(.headline)
                Text("Incollale qui o trascina un file .eml. In Mail: Vista › Messaggio › Tutte le intestazioni.")
                    .font(.caption).foregroundStyle(.secondary)
                TextEditor(text: $raw)
                    .font(.system(.callout, design: .monospaced))
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .strokeBorder(dropTargeted ? Color.accentColor : Color.secondary.opacity(0.3), lineWidth: dropTargeted ? 2 : 1))
                    .onDrop(of: [UTType.fileURL], isTargeted: $dropTargeted) { providers in
                        FileDrop.urls(from: providers) { urls in
                            if let url = urls.first, let text = FileDrop.readText(url) {
                                raw = text
                                analyze()
                            }
                        }
                    }
                HStack {
                    Button("Apri .eml…", action: openFile)
                        .glassButton()
                    Button("Svuota") { raw = ""; analysis = nil }
                        .glassButton()
                    Spacer()
                    Button("Analizza", action: analyze)
                        .glassButton(prominent: true)
                        .keyboardShortcut(.defaultAction)
                        .disabled(raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(16)
            .frame(minWidth: 320, idealWidth: 380)

            ScrollView {
                if let analysis {
                    HeaderResultView(analysis: analysis)
                        .padding(20)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(spacing: 10) {
                        Image(systemName: "envelope.open").font(.system(size: 44)).foregroundStyle(.secondary)
                        Text("Percorso, ritardi, SPF/DKIM/DMARC e segnali di phishing di un messaggio.")
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, minHeight: 300)
                }
            }
            .frame(minWidth: 420)
        }
    }

    private func analyze() {
        analysis = HeaderAnalyzer.analyze(raw)
    }

    private func openFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "eml") ?? .plainText, .plainText, .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if let text = FileDrop.readText(url) {
            raw = text
            analyze()
        }
    }
}

private struct HeaderResultView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let analysis: HeaderAnalysis

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text(analysis.subject ?? "(senza oggetto)").font(.title2.bold()).textSelection(.enabled)
                if let from = analysis.from { Text("Da: \(from)").textSelection(.enabled) }
                HStack(spacing: 14) {
                    if let date = analysis.date { Text(date.formatted(date: .abbreviated, time: .standard)) }
                    if let transit = analysis.totalTransit {
                        Label(HeaderAnalyzer.formatDuration(max(0, transit)), systemImage: "timer")
                    }
                    if let server = analysis.authServer { Label(server, systemImage: "server.rack") }
                }
                .font(.callout).foregroundStyle(.secondary)
            }

            GlassGroup(spacing: 10) {
                HStack(spacing: 10) {
                    ForEach(["spf", "dkim", "dmarc"], id: \.self) { method in
                        AuthBadge(method: method, result: analysis.verdict(method)?.result)
                    }
                }
            }

            if !analysis.dkimSignatures.isEmpty, let fromDomain = analysis.fromDomain {
                GroupBox("Firme DKIM") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(analysis.dkimSignatures.enumerated()), id: \.offset) { _, signature in
                            HStack {
                                Text("d=\(signature.domain)  s=\(signature.selector)")
                                    .font(.system(.callout, design: .monospaced))
                                    .textSelection(.enabled)
                                Spacer()
                                if HeaderAnalyzer.aligned(signature.domain, fromDomain) {
                                    Button("Analizza \(signature.domain)") {
                                        vm.analyze(domain: signature.domain, selector: signature.selector)
                                    }
                                    .glassButton()
                                    .help("Avvia l'analisi completa usando questo selettore DKIM")
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(4)
                }
            }

            ForEach(analysis.findings) { finding in
                FindingCard(finding: finding, context: nil)
            }

            if !analysis.hops.isEmpty {
                Text("Percorso (\(analysis.hops.count) passaggi)").font(.title3.bold())
                ForEach(analysis.hops) { hop in
                    HopRow(hop: hop)
                }
            }
        }
    }
}

private struct AuthBadge: View {
    let method: String
    let result: String?

    private var color: Color {
        switch result {
        case "pass"?: return .green
        case "fail"?: return .red
        case "softfail"?, "permerror"?, "temperror"?: return .orange
        case nil: return .secondary
        default: return .blue
        }
    }

    var body: some View {
        VStack(spacing: 2) {
            Text(method.uppercased()).font(.caption.bold())
            Text(result ?? "—").font(.headline)
        }
        .foregroundStyle(color)
        .frame(width: 100, height: 52)
        .glassPanel(cornerRadius: 14, tint: result == nil ? nil : color)
    }
}

private struct HopRow: View {
    let hop: ReceivedHop

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(hop.id)")
                .font(.callout.bold().monospacedDigit())
                .frame(width: 26, height: 26)
                .background(Color.accentColor.opacity(0.15), in: Circle())
            VStack(alignment: .leading, spacing: 3) {
                Text("\(hop.from ?? "?")  →  \(hop.by ?? "?")")
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                HStack(spacing: 10) {
                    if let ip = hop.ip { Text(ip) }
                    if let proto = hop.protocolName {
                        Label(proto, systemImage: hop.isEncrypted ? "lock.fill" : "lock.open")
                    }
                    if let date = hop.date { Text(date.formatted(date: .omitted, time: .standard)) }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let delay = hop.delay {
                Text(HeaderAnalyzer.formatDuration(delay))
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(delay > 300 ? Color.orange : (delay < -120 ? Color.purple : Color.secondary))
            }
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Report DMARC

@MainActor
final class DMARCReportsModel: ObservableObject {
    @Published private(set) var aggregate: DMARCAggregate?
    @Published private(set) var errors: [String] = []
    @Published private(set) var isLoading = false

    func load(_ urls: [URL], resolver: Resolver) {
        guard !urls.isEmpty else { return }
        isLoading = true
        Task {
            let result = await Self.process(urls, resolver: resolver)
            aggregate = result.0
            errors = result.1
            isLoading = false
        }
    }

    /// Lettura, aggregazione e reverse DNS delle fonti principali, fuori dal main thread.
    private nonisolated static func process(_ urls: [URL], resolver: Resolver) async -> (DMARCAggregate?, [String]) {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let loaded = DMARCReportLoader.load(urls)
                guard !loaded.reports.isEmpty else {
                    continuation.resume(returning: (nil, loaded.errors))
                    return
                }
                var aggregate = DMARCAggregator.aggregate(loaded.reports)
                let dns = DNSClient()
                let top = Array(aggregate.sources.prefix(60))
                let names = PTRBox(count: top.count)
                DispatchQueue.concurrentPerform(iterations: top.count) { index in
                    names.set(index, dns.ptr(top[index].ip, via: resolver).first)
                }
                for index in top.indices {
                    aggregate.sources[index].reverseName = names.get(index)
                }
                aggregate.findings = DMARCAggregator.assess(aggregate)
                continuation.resume(returning: (aggregate, loaded.errors))
            }
        }
    }
}

private final class PTRBox: @unchecked Sendable {
    private var values: [String?]
    private let lock = NSLock()
    init(count: Int) { values = Array(repeating: nil, count: count) }
    func set(_ index: Int, _ value: String?) { lock.lock(); values[index] = value; lock.unlock() }
    func get(_ index: Int) -> String? { lock.lock(); defer { lock.unlock() }; return values[index] }
}

struct DMARCReportsView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    @StateObject private var model = DMARCReportsModel()
    @State private var dropTargeted = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                dropZone
                ForEach(model.errors, id: \.self) { error in
                    Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.callout)
                }
                if let data = model.aggregate {
                    summary(data)
                    ForEach(data.findings) { finding in
                        FindingCard(finding: finding, context: nil)
                    }
                    sourcesTable(data)
                }
            }
            .padding(20)
            .frame(maxWidth: 1100, alignment: .leading)
        }
    }

    private var dropZone: some View {
        VStack(spacing: 8) {
            if model.isLoading {
                ProgressView("Lettura dei report…")
            } else {
                Image(systemName: "tray.and.arrow.down.fill").font(.system(size: 30)).foregroundStyle(.tint)
                Text("Trascina qui i report DMARC aggregati (.xml, .gz, .zip)").font(.headline)
                Text("Sono gli allegati che ricevi all'indirizzo indicato nel tag rua del record DMARC.")
                    .font(.caption).foregroundStyle(.secondary)
                Button("Scegli i file…", action: openFiles)
                    .glassButton(prominent: true)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 130)
        .glassPanel(cornerRadius: 20, tint: dropTargeted ? Color.accentColor : nil)
        .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous)
            .strokeBorder(style: StrokeStyle(lineWidth: dropTargeted ? 2 : 1, dash: [6]))
            .foregroundStyle(dropTargeted ? Color.accentColor : Color.secondary.opacity(0.4)))
        .onDrop(of: [UTType.fileURL], isTargeted: $dropTargeted) { providers in
            FileDrop.urls(from: providers) { urls in model.load(urls, resolver: vm.resolver) }
        }
    }

    private func summary(_ data: DMARCAggregate) -> some View {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.locale = Locale(identifier: "it_IT")
        let period = [data.begin, data.end].compactMap { $0 }.map { formatter.string(from: $0) }.joined(separator: " – ")
        return VStack(alignment: .leading, spacing: 8) {
            Text(data.domains.sorted().joined(separator: ", ")).font(.title.bold())
            HStack(spacing: 18) {
                Stat(value: "\(data.reportCount)", label: "report")
                Stat(value: "\(data.totalMessages)", label: "messaggi")
                Stat(value: String(format: "%.1f%%", data.passRate * 100), label: "superano DMARC")
                Stat(value: "\(data.sources.count)", label: "IP di origine")
                Stat(value: data.policies.sorted().joined(separator: "/"), label: "policy")
            }
            Text("\(period) · da \(data.reporters.sorted().joined(separator: ", "))")
                .font(.callout).foregroundStyle(.secondary)
        }
    }

    private func sourcesTable(_ data: DMARCAggregate) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Fonti di invio").font(.title3.bold())
            Table(data.sources) {
                TableColumn("IP / host") { source in
                    VStack(alignment: .leading) {
                        Text(source.ip).font(.system(.callout, design: .monospaced))
                        Text(source.reverseName ?? "—").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .width(min: 200, ideal: 280)
                TableColumn("Messaggi") { source in Text("\(source.messages)").monospacedDigit() }
                    .width(min: 70, ideal: 80)
                TableColumn("DMARC") { source in
                    Text(String(format: "%.0f%%", source.passRate * 100))
                        .monospacedDigit()
                        .foregroundStyle(source.passRate >= 0.98 ? Color.green : (source.passRate > 0 ? Color.orange : Color.red))
                }
                .width(min: 60, ideal: 70)
                TableColumn("DKIM alline.") { source in Text("\(source.dkimAligned)").monospacedDigit() }
                    .width(min: 80, ideal: 90)
                TableColumn("SPF alline.") { source in Text("\(source.spfAligned)").monospacedDigit() }
                    .width(min: 80, ideal: 90)
                TableColumn("Bloccati") { source in Text("\(source.rejected + source.quarantined)").monospacedDigit() }
                    .width(min: 60, ideal: 70)
                TableColumn("From") { source in Text(source.headerFroms.sorted().joined(separator: ", ")).font(.caption) }
            }
            .frame(minHeight: 260)
        }
    }

    private func openFiles() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.allowedContentTypes = [.xml, .gzip, .zip, .data]
        guard panel.runModal() == .OK else { return }
        model.load(panel.urls, resolver: vm.resolver)
    }
}

private struct Stat: View {
    let value: String
    let label: String

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(value).font(.title2.bold().monospacedDigit())
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}
