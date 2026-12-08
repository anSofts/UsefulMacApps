import AppKit
import SwiftUI
import TPPCore

/// Editor di una connessione: i campi cambiano secondo il protocollo scelto.
struct ConnectionEditor: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss

    @State private var draft: ConnectionProfile
    @State private var portText: String
    @State private var forwardsText: String
    @State private var errorText: String?
    private let isNew: Bool

    init(request: EditorRequest) {
        _draft = State(initialValue: request.profile)
        _portText = State(initialValue: request.profile.port.map(String.init) ?? "")
        _forwardsText = State(initialValue: request.profile.forwards.map(\.text).joined(separator: "\n"))
        isNew = request.isNew
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                general
                switch draft.kind {
                case .local:
                    EmptyView()
                case .ssh, .mosh:
                    sshSection
                case .telnet, .tcp, .tls:
                    socketSection
                case .serial:
                    serialSection
                }
                advanced
            }
            .formStyle(.grouped)

            Divider()
            footer
        }
        .frame(width: 540, height: 640)
    }

    // MARK: Sezioni

    private var general: some View {
        Section("Generale") {
            TextField("Nome", text: $draft.name, prompt: Text(draft.displayName))
            Picker("Protocollo", selection: $draft.kind) {
                ForEach(ConnectionKind.allCases) { kind in
                    Label(kind.label, systemImage: kind.symbol).tag(kind)
                }
            }
            TextField("Gruppo", text: $draft.group, prompt: Text("facoltativo"))
        }
    }

    private var sshSection: some View {
        Section(draft.kind == .mosh ? "Mosh" : "SSH") {
            Toggle("L'host è un alias di ~/.ssh/config", isOn: $draft.useSSHConfigAlias)
            TextField(draft.useSSHConfigAlias ? "Alias" : "Host", text: $draft.host)
            if !draft.useSSHConfigAlias {
                TextField("Utente", text: $draft.user, prompt: Text("facoltativo"))
                TextField("Porta", text: $portText, prompt: Text("22"))
                HStack {
                    TextField("Chiave privata", text: $draft.identityFile, prompt: Text("facoltativo"))
                    Button("Scegli…") { chooseIdentity() }
                }
                TextField("Salto (ProxyJump)", text: $draft.jumpHost, prompt: Text("utente@bastion — facoltativo"))
            }
            if draft.kind == .ssh {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Inoltro di porte").font(.callout)
                    TextEditor(text: $forwardsText)
                        .font(.system(.callout, design: .monospaced))
                        .frame(height: 64)
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.primary.opacity(0.15)))
                    Text("Una regola per riga:  L:8080:localhost:80  ·  R:9000:localhost:22  ·  D:1080 (SOCKS)")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var socketSection: some View {
        Section(draft.kind.label) {
            TextField("Host", text: $draft.host)
            TextField("Porta", text: $portText, prompt: Text(draft.kind.defaultPort.map(String.init) ?? "obbligatoria"))
            if draft.kind == .tls {
                Toggle("Verifica il certificato del server", isOn: $draft.tlsVerify)
                if !draft.tlsVerify {
                    Text("Senza verifica la connessione è cifrata ma chiunque può spacciarsi per il server: va bene per apparati con certificato autofirmato su una rete che controlli.")
                        .font(.caption).foregroundStyle(.orange)
                }
            }
        }
    }

    private var serialSection: some View {
        Section("Porta seriale") {
            HStack {
                Picker("Dispositivo", selection: $draft.serial.device) {
                    if !store.serialPorts.contains(draft.serial.device) {
                        Text(draft.serial.device.isEmpty ? "— scegli —" : draft.serial.device).tag(draft.serial.device)
                    }
                    ForEach(store.serialPorts, id: \.self) { Text($0).tag($0) }
                }
                Button { store.refreshSerialPorts() } label: { Image(systemName: "arrow.clockwise") }
                    .help("Rileva di nuovo le porte")
            }
            Picker("Velocità (baud)", selection: $draft.serial.baud) {
                if !SerialSettings.commonBauds.contains(draft.serial.baud) {
                    Text("\(draft.serial.baud) (personalizzata)").tag(draft.serial.baud)
                }
                ForEach(SerialSettings.commonBauds, id: \.self) { Text("\($0)").tag($0) }
            }
            TextField("Velocità personalizzata", value: $draft.serial.baud, format: .number.grouping(.never))
            Picker("Bit di dati", selection: $draft.serial.dataBits) {
                ForEach([5, 6, 7, 8], id: \.self) { Text("\($0)").tag($0) }
            }
            Picker("Parità", selection: $draft.serial.parity) {
                Text("Nessuna").tag(SerialSettings.Parity.none)
                Text("Pari").tag(SerialSettings.Parity.even)
                Text("Dispari").tag(SerialSettings.Parity.odd)
            }
            Picker("Bit di stop", selection: $draft.serial.stopBits) {
                Text("1").tag(1)
                Text("2").tag(2)
            }
            Picker("Controllo di flusso", selection: $draft.serial.flow) {
                Text("Nessuno").tag(SerialSettings.Flow.none)
                Text("Hardware (RTS/CTS)").tag(SerialSettings.Flow.hardware)
                Text("Software (XON/XOFF)").tag(SerialSettings.Flow.software)
            }
            Text("Notazione: \(draft.serial.shortDescription). Le console di rete usano quasi sempre 9600 8N1.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var advanced: some View {
        Section("Avanzate") {
            Picker("Tasto Invio invia", selection: $draft.lineEnding) {
                Text("Automatico (\(autoLineEnding.label))").tag(LineEnding?.none)
                ForEach(LineEnding.allCases) { Text($0.label).tag(LineEnding?.some($0)) }
            }
            Picker("Eco locale", selection: $draft.localEcho) {
                Text("Automatico").tag(Bool?.none)
                Text("Acceso").tag(Bool?.some(true))
                Text("Spento").tag(Bool?.some(false))
            }
            Picker("Scrittura", selection: $draft.inputMode) {
                Text("Come da impostazioni").tag(InputMode?.none)
                ForEach(InputMode.allCases) { Text($0.label).tag(InputMode?.some($0)) }
            }
            TextField("Comando all'avvio", text: $draft.startupCommand, prompt: Text("facoltativo"))
        }
    }

    private var autoLineEnding: LineEnding {
        var probe = draft
        probe.lineEnding = nil
        return probe.effectiveLineEnding
    }

    // MARK: Piè di pagina

    private var footer: some View {
        HStack(spacing: 10) {
            if let errorText {
                Label(errorText, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
            }
            Spacer()
            Button("Annulla") { dismiss() }
                .glassButton()
                .keyboardShortcut(.cancelAction)
            Button("Salva") { _ = commit(connect: false) }
                .glassButton()
            Button("Salva e connetti") { _ = commit(connect: true) }
                .glassButton(prominent: true)
                .keyboardShortcut(.defaultAction)
        }
        .padding(14)
    }

    private func commit(connect: Bool) -> Bool {
        var profile = draft
        let trimmedPort = portText.trimmingCharacters(in: .whitespaces)
        if trimmedPort.isEmpty {
            profile.port = nil
        } else if let port = Int(trimmedPort) {
            profile.port = port
        } else {
            errorText = "La porta deve essere un numero."
            return false
        }

        profile.forwards = []
        if profile.kind == .ssh {
            for line in forwardsText.split(whereSeparator: \.isNewline) {
                let text = line.trimmingCharacters(in: .whitespaces)
                if text.isEmpty { continue }
                guard let forward = PortForward.parse(text) else {
                    errorText = "Regola di inoltro non valida: \(text)"
                    return false
                }
                profile.forwards.append(forward)
            }
        }
        if profile.kind == .serial { profile.host = "" }

        if let problem = profile.validate() {
            errorText = problem
            return false
        }
        store.upsert(profile)
        let model = self.model      // preso ora, mentre la vista è ancora nella gerarchia
        dismiss()
        if connect {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { model.open(profile) }
        }
        return true
    }

    private func chooseIdentity() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.showsHiddenFiles = true
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory() + "/.ssh")
        if panel.runModal() == .OK, let url = panel.url { draft.identityFile = url.path }
    }
}
