import AppKit
import SwiftUI

struct ModuleDetail: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        if let module = model.selectedModule {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Header(module: module, installed: model.isInstalled(module))
                    Text(module.summary).font(.title3).foregroundStyle(.secondary)
                    if module.requiresAuthorization { AuthNotice() }
                    InstallBar(module: module, installed: model.isInstalled(module))
                    if model.isInstalled(module) || moduleRunnableWithoutInstall(module) {
                        RecipesSection(module: module)
                    } else {
                        Label("Installa il modulo per usarne le ricette.", systemImage: "arrow.down.circle")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    Metadata(module: module)
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            VStack(spacing: 10) {
                Image(systemName: "shippingbox").font(.system(size: 44)).foregroundStyle(.secondary)
                Text("Scegli un modulo").font(.title3)
                Text("Ogni modulo si installa con un clic e si lancia in una sessione isolata, nel contenitore adatto.")
                    .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 380)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func moduleRunnableWithoutInstall(_ module: Module) -> Bool {
        if case .builtIn = module.install { return true }
        return false
    }
}

private struct Header: View {
    let module: Module
    let installed: Bool
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: module.category.symbol)
                .font(.title).foregroundStyle(module.category.tint)
                .frame(width: 46, height: 46)
                .background(module.category.tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 11))
            VStack(alignment: .leading, spacing: 2) {
                Text(module.name).font(.title.bold())
                Text(module.category.rawValue).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Label(installed ? "Installato" : "Non installato",
                  systemImage: installed ? "checkmark.circle.fill" : "circle")
                .font(.callout).foregroundStyle(installed ? .green : .secondary)
        }
    }
}

private struct AuthNotice: View {
    var body: some View {
        Label("Strumento a doppio uso: usalo solo su sistemi autorizzati.", systemImage: "exclamationmark.shield.fill")
            .font(.callout).foregroundStyle(.orange)
            .padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct InstallBar: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    let module: Module
    let installed: Bool

    var body: some View {
        HStack(spacing: 10) {
            if installed {
                if case .openApp = module.launch {
                    Button { model.quickLaunch(module) } label: { Label("Apri l'app", systemImage: "macwindow") }
                        .glassButton(prominent: true)
                } else if case .openURL = module.launch {
                    Button { model.quickLaunch(module) } label: { Label("Apri", systemImage: "safari") }
                        .glassButton(prominent: true)
                }
                if module.install.uninstallCommand() != nil {
                    Button(role: .destructive) { model.uninstall(module) } label: {
                        Label("Disinstalla", systemImage: "trash")
                    }
                    .glassButton()
                }
            } else if let command = module.install.installCommand() {
                Button { model.install(module) } label: { Label("Installa", systemImage: "arrow.down.circle.fill") }
                    .glassButton(prominent: true)
                Button { model.showInstallCommand(module) } label: { Label("Copia comando", systemImage: "doc.on.doc") }
                    .glassButton()
                    .help(command)
            } else if case .manual(let url) = module.install {
                Button { NSWorkspace.shared.open(url) } label: { Label("Pagina di download", systemImage: "arrow.down.circle") }
                    .glassButton(prominent: true)
            }
            if let homepage = module.homepage {
                Button { NSWorkspace.shared.open(homepage) } label: { Label("Sito", systemImage: "safari") }
                    .glassButton()
            }
            Spacer()
        }
    }
}

private struct Metadata: View {
    let module: Module
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            LabeledContent("Installazione", value: module.install.packageManagerLabel)
            if let command = module.install.installCommand() {
                LabeledContent("Comando") {
                    Text(command).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                }
            }
            LabeledContent("Contenitore predefinito") {
                Label(module.defaultContainment.label, systemImage: module.defaultContainment.symbol)
            }
        }
        .font(.callout)
    }
}

// MARK: - Ricette

private struct RecipesSection: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    let module: Module

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Ricette", systemImage: "list.bullet.rectangle").font(.headline)
            ForEach(module.recipes) { recipe in
                RecipeCard(module: module, recipe: recipe)
            }
        }
    }
}

/// Scheda di una ricetta: titolo, campi (se servono), anteprima del comando, contenitore e avvio.
private struct RecipeCard: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    let module: Module
    let recipe: Recipe

    @State private var values: [String: String] = [:]
    @State private var sudo: Bool
    @State private var containment: Containment

    init(module: Module, recipe: Recipe) {
        self.module = module
        self.recipe = recipe
        _sudo = State(initialValue: recipe.needsSudo)
        _containment = State(initialValue: recipe.defaultContainment ?? module.defaultContainment)
    }

    private var command: String? { recipe.command(values: values, sudo: sudo) }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(recipe.title).font(.callout.weight(.semibold))
                Text(recipe.detail).font(.caption).foregroundStyle(.secondary)
            }

            ForEach(recipe.fields) { field in
                FieldInput(field: field, value: binding(for: field))
            }

            HStack(spacing: 10) {
                ContainmentPicker(selection: $containment)
                if recipe.needsSudo {
                    Toggle("sudo", isOn: $sudo).toggleStyle(.checkbox).font(.caption)
                }
                Spacer()
            }

            CommandPreview(command: command)

            HStack(spacing: 8) {
                Button {
                    if let command { model.launch(module: module, recipe: recipe, command: command, containment: containment) }
                } label: {
                    Label("Prepara e lancia", systemImage: "play.fill")
                }
                .glassButton(prominent: true)
                .disabled(command == nil)
                .help("Apre una sessione isolata con il comando pronto: lo rileggi e premi Invio.")

                if let command {
                    Button { Clipboard.copy(command) } label: { Image(systemName: "doc.on.doc") }
                        .glassButton()
                        .help("Copia il comando")
                }
            }
        }
        .padding(12)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
    }

    private func binding(for field: RecipeField) -> Binding<String> {
        Binding(
            get: { values[field.id] ?? field.defaultValue },
            set: { values[field.id] = $0 }
        )
    }
}

private struct FieldInput: View {
    let field: RecipeField
    @Binding var value: String

    var body: some View {
        HStack(spacing: 8) {
            Text(field.label).font(.caption).foregroundStyle(.secondary)
                .frame(width: 130, alignment: .leading)
            switch field.kind {
            case .choice(let options):
                Picker("", selection: $value) {
                    ForEach(options, id: \.self) { Text($0).tag($0) }
                }.labelsHidden()
            default:
                TextField(field.placeholder, text: $value)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.callout, design: .monospaced))
                if field.kind == .path {
                    Button { pick() } label: { Image(systemName: "folder") }
                        .help("Scegli dal Finder")
                }
            }
        }
    }

    private func pick() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url { value = url.path }
    }
}

private struct ContainmentPicker: View {
    @Binding var selection: Containment
    var body: some View {
        Picker(selection: $selection) {
            ForEach(Containment.allCases) { c in
                Label(c.label, systemImage: c.symbol).tag(c)
            }
        } label: {
            Label("Contenitore", systemImage: selection.symbol)
        }
        .pickerStyle(.menu)
        .frame(maxWidth: 220)
        .help(selection.explanation)
    }
}

private struct CommandPreview: View {
    let command: String?
    var body: some View {
        HStack {
            Image(systemName: "terminal").foregroundStyle(.secondary)
            Text(command ?? "Compila i campi obbligatori…")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(command == nil ? .secondary : .primary)
                .textSelection(.enabled)
                .lineLimit(2)
            Spacer()
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 8))
    }
}
