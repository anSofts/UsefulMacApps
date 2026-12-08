import NetScannerCore
import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var vm: ScanViewModel
    @State private var selection = Set<HostResult.ID>()
    @State private var sortOrder = [KeyPathComparator(\HostResult.ipKey)]
    @State private var search = ""

    private var rows: [HostResult] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        let filtered = query.isEmpty ? vm.hosts : vm.hosts.filter { host in
            [host.displayName, host.ip.description, host.vendor ?? "", host.mac ?? "",
             host.servicesDescription, host.workgroup ?? "", host.dnsName ?? ""]
                .contains { $0.lowercased().contains(query) }
        }
        return filtered.sorted(using: sortOrder)
    }

    var body: some View {
        table
            // Barra di comando in vetro fluttuante sopra la tabella: i controlli di scansione stanno qui,
            // NON nella toolbar, così macOS non può mai spostarli nel menu di overflow (»).
            .safeAreaInset(edge: .top, spacing: 0) {
                commandBar
                    .padding(.horizontal, 12).padding(.vertical, 10)
                    .glassPanel(cornerRadius: 20)
                    .padding(.horizontal, 12).padding(.top, 8).padding(.bottom, 4)
            }
            .navigationTitle("netScanner")
            .searchable(text: $search, placement: .toolbar, prompt: "Filtra per nome, IP, MAC, produttore")
        .sheet(isPresented: $vm.showWakeSheet) { WakeOnLANSheet() }
        .alert("netScanner", isPresented: Binding(
            get: { vm.alertMessage != nil },
            set: { if !$0 { vm.alertMessage = nil } }
        )) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(vm.alertMessage ?? "")
        }
    }

    // MARK: Barra di comando

    private var commandBar: some View {
        HStack(spacing: 10) {
            Picker("Interfaccia", selection: $vm.selectedInterfaceID) {
                ForEach(vm.interfaces) { iface in
                    Text(iface.label).tag(iface.id)
                }
            }
            .pickerStyle(.menu)
            .labelsHidden()
            .frame(width: 230)
            .help("Interfaccia di rete da cui scansionare")
            .disabled(vm.isScanning)

            Button {
                vm.refreshInterfaces()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .glassButton()
            .help("Rileggi le interfacce di rete")
            .disabled(vm.isScanning)

            TextField("es. 192.168.10.0/24 oppure 192.168.10.1-254", text: $vm.targetText)
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
                .frame(minWidth: 170, idealWidth: 250, maxWidth: 300)
                .onSubmit { vm.startScan() }
                .disabled(vm.isScanning)
                .help("Intervallo da scansionare")

            statusArea
                .frame(maxWidth: .infinity, alignment: .leading)
                .layoutPriority(-1)          // se manca spazio si accorcia questo, mai il pulsante

            Button {
                vm.toggleScan()
            } label: {
                Label(vm.isScanning ? "Interrompi" : "Scansiona",
                      systemImage: vm.isScanning ? "stop.fill" : "dot.radiowaves.left.and.right")
                    .font(.headline)
                    .frame(minWidth: 118)
            }
            .glassButton(prominent: true)
            .tint(vm.isScanning ? Color.red : Color.accentColor)
            .controlSize(.large)
            .keyboardShortcut("r", modifiers: .command)
            .fixedSize()
            .layoutPriority(2)
            .help(vm.isScanning ? "Interrompi la scansione" : "Avvia la scansione (⌘R)")
        }
    }

    private var statusArea: some View {
        HStack(spacing: 8) {
            if vm.isScanning {
                ProgressView(value: vm.progress)
                    .frame(width: 110)
            } else {
                Image(systemName: "checkmark.circle").foregroundStyle(.secondary)
            }
            Text(vm.statusText)
                .lineLimit(1)
                .truncationMode(.tail)
                .foregroundStyle(.secondary)
        }
        .font(.callout)
        .help(vm.isUpdatingVendors ? "Aggiornamento del database produttori…"
              : (vm.vendorCount > 0 ? "\(vm.vendorCount) produttori in archivio" : "Database produttori assente"))
    }

    // MARK: Tabella

    private var table: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Nome", value: \.nameKey) { host in
                HStack(spacing: 8) {
                    Image(systemName: DeviceIcon.symbol(for: host))
                        .foregroundStyle(host.isSelf ? Color.accentColor : Color.secondary)
                        .frame(width: 18)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(host.displayName.isEmpty ? "—" : host.displayName)
                            .fontWeight(host.isSelf ? .semibold : .regular)
                        if let group = host.workgroup {
                            Text(group).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .help(nameTooltip(host))
            }
            .width(min: 160, ideal: 220)

            TableColumn("IP", value: \.ipKey) { host in
                Text(host.ip.description).monospacedDigit()
            }
            .width(min: 100, ideal: 120)

            TableColumn("Produttore", value: \.vendorKey) { host in
                Text(host.vendor ?? "—")
                    .foregroundStyle(host.vendor == nil ? Color.secondary : Color.primary)
            }
            .width(min: 120, ideal: 200)

            TableColumn("MAC", value: \.macKey) { host in
                Text(host.mac ?? "—")
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(host.mac == nil ? Color.secondary : Color.primary)
            }
            .width(min: 130, ideal: 150)

            TableColumn("Servizi") { host in
                Text(host.servicesDescription.isEmpty ? "—" : host.servicesDescription)
                    .foregroundStyle(host.openPorts.isEmpty ? Color.secondary : Color.primary)
                    .help("Rilevato con: \(host.detectionDescription)")
            }
            .width(min: 120, ideal: 220)

            TableColumn("Latenza", value: \.latencyKey) { host in
                Text(latencyText(host))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            .width(min: 60, ideal: 70)
        }
        .contextMenu(forSelectionType: HostResult.ID.self) { ids in
            rowMenu(for: ids)
        } primaryAction: { ids in
            guard ids.count == 1, let host = vm.hosts.first(where: { ids.contains($0.id) }) else { return }
            Service.preferred(for: host)?.run(on: host.ip)
        }
        .overlay {
            if vm.hosts.isEmpty {
                emptyState
            }
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        if vm.isScanning {
            ProgressView("Ricerca dispositivi in corso…")
        } else {
            VStack(spacing: 10) {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .font(.system(size: 42))
                    .foregroundStyle(.tint)
                Text("Pronto a scansionare").font(.title3.bold())
                Text("Scegli l'interfaccia in alto, controlla l'intervallo e premi Scansiona (⌘R).")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(28)
            .glassPanel(cornerRadius: 24)
        }
    }

    @ViewBuilder
    private func rowMenu(for ids: Set<HostResult.ID>) -> some View {
        let selected = vm.hosts.filter { ids.contains($0.id) }
        let macs = selected.compactMap(\.mac)

        if selected.count == 1, let host = selected.first {
            let detected = Service.detected(on: host)
            if !detected.isEmpty {
                Section("Apri") {
                    ForEach(detected) { service in
                        Button { service.run(on: host.ip) } label: {
                            Label(service.title, systemImage: service.systemImage)
                        }
                    }
                }
            }
            Menu("Connetti comunque con…") {
                ForEach(Service.catalog) { service in
                    Button { service.run(on: host.ip) } label: {
                        Label(service.title, systemImage: service.systemImage)
                    }
                }
            }
            Menu("Strumenti") {
                ForEach(Service.tools) { tool in
                    Button { tool.run(on: host.ip) } label: {
                        Label(tool.title, systemImage: tool.systemImage)
                    }
                }
            }
            Divider()
        }

        if !selected.isEmpty {
            Button("Copia IP") { HostActions.copy(selected.map(\.ip.description).joined(separator: "\n")) }
            Button("Copia MAC") { HostActions.copy(macs.joined(separator: "\n")) }
                .disabled(macs.isEmpty)
            Button("Copia nome") { HostActions.copy(selected.map(\.displayName).joined(separator: "\n")) }
            Divider()
            Button("Wake-on-LAN") { vm.wake(macs: macs) }
                .disabled(macs.isEmpty)
            Button("Esporta selezione in CSV…") { vm.exportCSV(selected.sorted(using: sortOrder)) }
        }
    }

    // MARK: Helper

    private func latencyText(_ host: HostResult) -> String {
        guard let ms = host.latencyMs else { return "—" }
        if host.isSelf { return "locale" }
        return ms < 1 ? "<1 ms" : String(format: "%.0f ms", ms)
    }

    private func nameTooltip(_ host: HostResult) -> String {
        var lines: [String] = []
        if let n = host.netbiosName { lines.append("NetBIOS: \(n)") }
        if let g = host.workgroup { lines.append("Gruppo/dominio: \(g)") }
        if let m = host.mdnsName { lines.append("Bonjour: \(m)") }
        if let d = host.dnsName { lines.append("DNS: \(d)") }
        lines.append("Rilevato con: \(host.detectionDescription)")
        return lines.joined(separator: "\n")
    }
}

/// Icona indicativa del dispositivo in base a produttore e porte aperte.
enum DeviceIcon {
    static func symbol(for host: HostResult) -> String {
        if host.isSelf { return "laptopcomputer" }
        let vendor = (host.vendor ?? "").lowercased()
        let ports = Set(host.openPorts)
        if vendor.contains("synology") || vendor.contains("qnap") || ports.contains(5001) { return "externaldrive.connected.to.line.below" }
        if ports.contains(9100) || ports.contains(631) { return "printer" }
        if ports.contains(53) || host.ip.octets.last == 1 || host.ip.octets.last == 254 { return "wifi.router" }
        if ports.contains(3389) { return "pc" }
        if vendor.contains("apple") || ports.contains(548) { return "desktopcomputer" }
        if vendor.contains("ubiquiti") || vendor.contains("cisco") || vendor.contains("tp-link") { return "network" }
        if host.mac.map(MACAddress.isRandomized) == true { return "iphone" }
        if ports.contains(22) || ports.contains(80) || ports.contains(443) { return "server.rack" }
        return "questionmark.circle"
    }
}

struct WakeOnLANSheet: View {
    @EnvironmentObject private var vm: ScanViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var mac = ""

    private var isValid: Bool { MACAddress.normalize(mac) != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Wake-on-LAN").font(.title2.bold())
            Text("Invia il «magic packet» a un dispositivo spento della rete locale. Il dispositivo deve avere il Wake-on-LAN abilitato nel BIOS/firmware.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextField("Indirizzo MAC, es. 00:11:32:AB:CD:EF", text: $mac)
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
                .onSubmit(send)
            HStack {
                Spacer()
                Button("Annulla", role: .cancel) { dismiss() }
                    .glassButton()
                    .keyboardShortcut(.cancelAction)
                Button("Invia", action: send)
                    .glassButton(prominent: true)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isValid)
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    private func send() {
        guard let normalized = MACAddress.normalize(mac) else { return }
        dismiss()
        vm.wake(macs: [normalized])
    }
}
