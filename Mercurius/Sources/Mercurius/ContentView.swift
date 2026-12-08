import MercuriusCore
import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    @State private var showOptions = false

    var body: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 230, ideal: 260)
        } detail: {
            switch vm.selection {
            case .check(let id)?:
                CheckDetailView(id: id)
            case .query?:
                QueryView()
            case .headers?:
                HeaderAnalyzerView()
            case .dmarcReports?:
                DMARCReportsView()
            default:
                OverviewView()
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .principal) {
                TextField("dominio, es. esempio.it", text: $vm.domainInput)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 300)
                    .onSubmit { vm.analyze() }
                    .disabled(vm.isRunning)
                Button {
                    vm.analyze()
                } label: {
                    if vm.isRunning {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Analizza", systemImage: "stethoscope")
                    }
                }
                .disabled(vm.isRunning || vm.domainInput.trimmingCharacters(in: .whitespaces).isEmpty)
                .help("Analizza il dominio (Invio)")
            }
            ToolbarItemGroup(placement: .primaryAction) {
                Picker("Resolver", selection: $vm.resolverID) {
                    ForEach(vm.resolvers) { resolver in
                        Text(resolver.name).tag(resolver.id)
                    }
                }
                .frame(width: 190)
                .help("Server DNS da usare per l'analisi")
                .disabled(vm.isRunning)

                Button { showOptions.toggle() } label: {
                    Label("Opzioni", systemImage: "slider.horizontal.3")
                }
                .popover(isPresented: $showOptions, arrowEdge: .bottom) { OptionsView().environmentObject(vm) }

                Button { vm.exportMarkdown() } label: {
                    Label("Esporta", systemImage: "square.and.arrow.up")
                }
                .disabled(vm.report == nil)
                .help("Salva il report in Markdown")
            }
        }
        .alert("Mercurius", isPresented: Binding(get: { vm.alertMessage != nil },
                                                   set: { if !$0 { vm.alertMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(vm.alertMessage ?? "")
        }
    }
}

private struct OptionsView: View {
    @EnvironmentObject private var vm: AnalysisViewModel

    var body: some View {
        Form {
            Section("DKIM") {
                TextField("Selettori aggiuntivi (separati da virgola)", text: $vm.selectorsText)
                Text("Lo trovi nell'intestazione DKIM-Signature di un messaggio: il valore di s=…")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Blacklist") {
                Toggle("Controlla le blacklist", isOn: $vm.checkBlacklists)
                TextField("IP di invio aggiuntivi (es. 203.0.113.10)", text: $vm.extraIPsText)
                Text("Utile se spedisci da un IP diverso dagli MX (gestionale, stampanti, server applicativi).")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Certificati") {
                Toggle("Controlla i certificati HTTPS e SMTP", isOn: $vm.checkCertificates)
            }
        }
        .formStyle(.grouped)
        .frame(width: 400)
        .padding(.vertical, 6)
    }
}

// MARK: - Barra laterale

private struct SidebarView: View {
    @EnvironmentObject private var vm: AnalysisViewModel

    var body: some View {
        List(selection: $vm.selection) {
            Section("Analisi") {
                HStack {
                    Label("Panoramica", systemImage: "gauge.medium")
                    Spacer()
                    if let report = vm.report {
                        Text(report.grade)
                            .font(.caption.bold())
                            .padding(.horizontal, 7).padding(.vertical, 2)
                            .background(GradeStyle.color(report.grade).opacity(0.2), in: Capsule())
                            .foregroundStyle(GradeStyle.color(report.grade))
                    }
                }
                .tag(SidebarItem.overview)

                ForEach(CheckID.allCases) { id in
                    CheckRow(id: id).tag(SidebarItem.check(id))
                }
            }
            Section("Strumenti") {
                Label("Interroga DNS", systemImage: "terminal").tag(SidebarItem.query)
                Label("Analizza intestazioni", systemImage: "envelope.open").tag(SidebarItem.headers)
                Label("Report DMARC", systemImage: "chart.bar.doc.horizontal").tag(SidebarItem.dmarcReports)
            }
        }
        .listStyle(.sidebar)
    }
}

private struct CheckRow: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let id: CheckID

    var body: some View {
        HStack(spacing: 8) {
            status.frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(id.title)
                if let result = vm.results[id] {
                    Text(result.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
        }
    }

    @ViewBuilder
    private var status: some View {
        if vm.isPending(id) {
            ProgressView().controlSize(.small)
        } else if let result = vm.results[id] {
            Image(systemName: result.severity.symbol).foregroundStyle(result.severity.color)
        } else {
            Image(systemName: id.symbol).foregroundStyle(.secondary)
        }
    }
}

enum GradeStyle {
    static func color(_ grade: String) -> Color {
        switch grade {
        case "A": return .green
        case "B": return .mint
        case "C": return .yellow
        case "D": return .orange
        default: return .red
        }
    }
}
