import MercuriusCore
import SwiftUI

struct QueryRow: Identifiable {
    let id = UUID()
    let server: String
    let address: String
    let authoritative: Bool
    let status: String
    let answers: [String]
    let ttl: String
    let ms: String
    let flags: String
    var differs = false

    var answerText: String { answers.isEmpty ? "—" : answers.joined(separator: "\n") }
}

@MainActor
final class QueryModel: ObservableObject {
    @Published var name = ""
    @Published var type: RRType = .a
    @Published var compare = true
    @Published private(set) var rows: [QueryRow] = []
    @Published private(set) var isRunning = false
    @Published private(set) var note: String?

    func run(resolvers: [Resolver], selected: Resolver) {
        var target = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while target.hasSuffix(".") { target.removeLast() }
        guard !target.isEmpty, !isRunning else { return }
        name = target
        isRunning = true
        rows = []
        note = nil
        let type = self.type
        let compare = self.compare

        Task {
            let (result, message) = await Self.perform(name: target, type: type,
                                                       servers: compare ? resolvers : [selected],
                                                       includeAuthoritative: compare, selected: selected)
            rows = result
            note = message
            isRunning = false
        }
    }

    /// Lavoro bloccante (socket) fuori dal main thread.
    private nonisolated static func perform(name: String, type: RRType, servers: [Resolver],
                                            includeAuthoritative: Bool, selected: Resolver) async -> ([QueryRow], String?) {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let dns = DNSClient()
                var targets = servers.map { ($0, false) }
                var message: String?
                if includeAuthoritative {
                    if let zone = dns.locateZone(for: name, via: selected) {
                        targets += zone.authoritativeResolvers.map { ($0, true) }
                        message = "Zona \(zone.apex): i server autoritativi sono la fonte di verità."
                    } else {
                        message = "Zona non trovata: confronto solo tra resolver."
                    }
                }

                let lock = NSLock()
                let jobs = targets   // copia immutabile per il lavoro parallelo
                let box = RowBox(count: jobs.count)
                DispatchQueue.concurrentPerform(iterations: jobs.count) { index in
                    let (server, authoritative) = jobs[index]
                    let row: QueryRow
                    do {
                        let response = try dns.query(name, type, server: server, recursion: !authoritative)
                        let relevant = response.answers.filter { $0.type == type.rawValue || $0.type == RRType.cname.rawValue }
                        var flags: [String] = []
                        if response.authoritative { flags.append("AA") }
                        if response.authenticatedData { flags.append("AD") }
                        row = QueryRow(server: server.name, address: server.address, authoritative: authoritative,
                                       status: response.rcodeName,
                                       answers: relevant.map { "\($0.typeName) \($0.value)" }.sorted(),
                                       ttl: relevant.map(\.ttl).min().map(String.init) ?? "—",
                                       ms: String(format: "%.0f", response.elapsedMs),
                                       flags: flags.joined(separator: " "))
                    } catch {
                        row = QueryRow(server: server.name, address: server.address, authoritative: authoritative,
                                       status: error.localizedDescription, answers: [], ttl: "—", ms: "—", flags: "")
                    }
                    lock.lock(); box.rows[index] = row; lock.unlock()
                }

                var rows = box.rows.compactMap { $0 }
                // Riferimento: la risposta del primo autoritativo, altrimenti quella più comune.
                let reference = rows.first(where: \.authoritative)?.answers
                    ?? Dictionary(grouping: rows, by: \.answers).max(by: { $0.value.count < $1.value.count })?.key
                if let reference, rows.count > 1 {
                    for index in rows.indices { rows[index].differs = rows[index].answers != reference }
                }
                continuation.resume(returning: (rows, message))
            }
        }
    }
}

private final class RowBox: @unchecked Sendable {
    var rows: [QueryRow?]
    init(count: Int) { rows = Array(repeating: nil, count: count) }
}

struct QueryView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    @StateObject private var model = QueryModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                TextField("nome, es. _dmarc.esempio.it", text: $model.name)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(run)
                Picker("Tipo", selection: $model.type) {
                    ForEach(RRType.allCases, id: \.self) { type in Text(type.name).tag(type) }
                }
                .labelsHidden()
                .frame(width: 100)
                Toggle("Confronta resolver e autoritativi", isOn: $model.compare)
                Button(action: run) {
                    if model.isRunning { ProgressView().controlSize(.small) } else { Text("Interroga") }
                }
                .glassButton(prominent: true)
                .keyboardShortcut(.defaultAction)
                .disabled(model.isRunning)
            }

            if let note = model.note {
                Label(note, systemImage: "info.circle").font(.callout).foregroundStyle(.secondary)
            }
            if model.rows.contains(where: \.differs) {
                Label("Le risposte non coincidono: la modifica non si è ancora propagata ovunque, oppure i nameserver non sono sincronizzati.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }

            Table(model.rows) {
                TableColumn("Server") { row in
                    HStack(spacing: 6) {
                        if row.differs {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        } else if row.authoritative {
                            Image(systemName: "star.fill").foregroundStyle(.yellow).help("Server autoritativo")
                        }
                        VStack(alignment: .leading) {
                            Text(row.server)
                            Text(row.address).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .width(min: 180, ideal: 240)
                TableColumn("Esito") { row in Text(row.status) }.width(min: 80, ideal: 100)
                TableColumn("Risposta") { row in
                    Text(row.answerText)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(nil)
                }
                .width(min: 260, ideal: 420)
                TableColumn("TTL") { row in Text(row.ttl).monospacedDigit() }.width(min: 50, ideal: 60)
                TableColumn("ms") { row in Text(row.ms).monospacedDigit() }.width(min: 40, ideal: 50)
                TableColumn("Flag") { row in Text(row.flags).font(.caption) }.width(min: 50, ideal: 60)
            }
            .overlay {
                if model.rows.isEmpty && !model.isRunning {
                    Text("Interroga un nome per confrontare le risposte dei server DNS.")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(20)
        .onAppear {
            if model.name.isEmpty, let domain = vm.analyzedDomain { model.name = domain }
        }
    }

    private func run() {
        model.run(resolvers: vm.resolvers, selected: vm.resolver)
    }
}
