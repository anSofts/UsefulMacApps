import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        NavigationSplitView {
            Sidebar()
        } content: {
            ModuleListColumn()
        } detail: {
            VSplitView {
                ModuleDetail()
                    .frame(minHeight: 240)
                SessionsDock()
                    .frame(minHeight: 180, idealHeight: 300)
            }
        }
        .navigationTitle("ForensicsToolbox")
        .toolbar { toolbar }
        .alert(item: $model.pendingAuth) { pending in
            Alert(
                title: Text("Strumento a doppio uso"),
                message: Text("\(pending.module.name) va usato solo su sistemi di tua proprietà o con autorizzazione scritta. L'uso non autorizzato è illegale.\n\nComando:\n\(pending.command)"),
                primaryButton: .default(Text("Ho l'autorizzazione")) { model.confirmPending() },
                secondaryButton: .cancel(Text("Annulla")) { model.cancelPending() }
            )
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            if model.isDetecting { ProgressView().controlSize(.small) }
        }
        ToolbarItemGroup {
            CaseButton()
            Button {
                Task { await model.refresh() }
            } label: { Label("Rileva", systemImage: "arrow.clockwise") }
                .help("Rileggi cosa è installato")
            Button {
                model.updateAll()
            } label: { Label("Aggiorna", systemImage: "arrow.down.circle") }
                .help("brew update && brew upgrade")
                .disabled(!model.environment.hasBrew)
        }
    }
}

/// Pulsante del caso corrente (cartella di lavoro e confine di scrittura).
private struct CaseButton: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    var body: some View {
        Button {
            model.chooseCaseDirectory()
        } label: {
            Label(model.workCase.name, systemImage: "folder.badge.gearshape")
        }
        .help("Caso corrente: \(model.workCase.directory.path)\nÈ la cartella di lavoro e il confine di scrittura dei contenitori.")
    }
}

// MARK: - Colonna 1: categorie

private struct Sidebar: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        List(selection: $model.selectedCategory) {
            Section("Categorie") {
                ForEach(ModuleCategory.allCases) { category in
                    Label {
                        HStack {
                            Text(category.rawValue)
                            Spacer()
                            Text("\(model.installedCount(in: category))/\(ModuleCatalog.modules(in: category).count)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: category.symbol).foregroundStyle(category.tint)
                    }
                    .tag(category)
                }
            }
        }
        .safeAreaInset(edge: .bottom) { BrewStatusBar() }
        .frame(minWidth: 250)
    }
}

private struct BrewStatusBar: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if model.environment.hasBrew {
                Label("\(model.totalInstalled) moduli installati", systemImage: "checkmark.seal")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Label("Homebrew non trovato", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
                Button("Prepara l'installazione di Homebrew") { model.stageHomebrewInstall() }
                    .font(.caption).buttonStyle(.plain).foregroundStyle(.tint)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.bar)
    }
}

// MARK: - Colonna 2: elenco moduli

private struct ModuleListColumn: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        List(model.visibleModules, selection: $model.selectedModuleID) { module in
            ModuleRow(module: module, installed: model.isInstalled(module)).tag(module.id)
        }
        .searchable(text: $model.search, placement: .toolbar,
                    prompt: "Cerca tra \(ModuleCatalog.all.count) moduli")
        .frame(minWidth: 300)
        .overlay {
            if model.visibleModules.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").font(.largeTitle).foregroundStyle(.secondary)
                    Text(model.search.isEmpty ? "Nessun modulo" : "Nessun risultato")
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

private struct ModuleRow: View {
    let module: Module
    let installed: Bool
    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(installed ? Color.green : Color.secondary.opacity(0.3))
                .frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(module.name).fontWeight(.medium)
                    if module.requiresAuthorization {
                        Image(systemName: "exclamationmark.shield").font(.caption2).foregroundStyle(.orange)
                    }
                }
                Text(module.summary).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Text(module.install.packageManagerLabel)
                .font(.caption2).foregroundStyle(.secondary)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(.quaternary, in: Capsule())
        }
        .padding(.vertical, 2)
    }
}
