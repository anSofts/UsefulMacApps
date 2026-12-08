import AppKit
import Foundation
import NetScannerCore
import SwiftUI
import UniformTypeIdentifiers

/// Stato dell'app. Tutte le modifiche alle proprietà @Published avvengono sul main thread.
final class ScanViewModel: ObservableObject {
    @Published var interfaces: [NetworkInterface] = []
    @Published var selectedInterfaceID = "" {
        didSet {
            guard oldValue != selectedInterfaceID, let iface = selectedInterface else { return }
            targetText = iface.suggestedRange
        }
    }
    @Published var targetText = ""
    @Published private(set) var hosts: [HostResult] = []
    @Published private(set) var isScanning = false
    @Published private(set) var progress: Double = 0
    @Published private(set) var statusText = "Pronto"
    @Published private(set) var vendorCount = 0
    @Published private(set) var isUpdatingVendors = false
    @Published var showWakeSheet = false
    @Published var alertMessage: String?

    private var indexByID: [UInt32: Int] = [:]
    private var scanner: NetworkScanner?
    private var startedAt = Date()

    init() {
        OUIDatabase.shared.loadFromDisk()
        vendorCount = OUIDatabase.shared.count
        refreshInterfaces()
        if vendorCount == 0 { updateVendorDatabase(silent: true) }
    }

    var selectedInterface: NetworkInterface? {
        interfaces.first { $0.id == selectedInterfaceID }
    }

    // MARK: Interfacce

    func refreshInterfaces() {
        interfaces = NetworkInterface.current()
        if selectedInterface == nil, let first = interfaces.first {
            selectedInterfaceID = first.id
        }
        if targetText.isEmpty, let iface = selectedInterface {
            targetText = iface.suggestedRange
        }
    }

    // MARK: Scansione

    func toggleScan() {
        isScanning ? stopScan() : startScan()
    }

    func startScan() {
        guard !isScanning else { return }
        let targets: [IPv4]
        do {
            targets = try TargetParser.parse(targetText)
        } catch {
            alertMessage = error.localizedDescription
            return
        }

        hosts = []
        indexByID = [:]
        progress = 0
        isScanning = true
        startedAt = Date()
        statusText = "Scansione di \(targets.count) indirizzi…"

        let scanner = NetworkScanner()
        self.scanner = scanner
        let local = interfaces
        var lastProgressUpdate = Date.distantPast
        let progressLock = NSLock()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            scanner.run(targets: targets, localInterfaces: local, onHost: { host in
                DispatchQueue.main.async { self?.upsert(host) }
            }, onProgress: { done, total in
                // Limita gli aggiornamenti della barra a ~20 al secondo.
                progressLock.lock()
                let now = Date()
                let shouldUpdate = done == total || now.timeIntervalSince(lastProgressUpdate) > 0.05
                if shouldUpdate { lastProgressUpdate = now }
                progressLock.unlock()
                guard shouldUpdate else { return }
                DispatchQueue.main.async { self?.progress = Double(done) / Double(max(total, 1)) }
            })
            DispatchQueue.main.async { self?.finishScan(cancelled: scanner.isCancelled) }
        }
    }

    func stopScan() {
        scanner?.cancel()
        statusText = "Interruzione in corso…"
    }

    private func upsert(_ host: HostResult) {
        if let index = indexByID[host.id] {
            hosts[index] = host
        } else {
            indexByID[host.id] = hosts.count
            hosts.append(host)
        }
    }

    private func finishScan(cancelled: Bool) {
        isScanning = false
        progress = 1
        scanner = nil
        let elapsed = Date().timeIntervalSince(startedAt)
        let found = hosts.count == 1 ? "1 dispositivo attivo" : "\(hosts.count) dispositivi attivi"
        statusText = cancelled
            ? "Interrotta — \(found)"
            : "\(found) · completata in \(String(format: "%.1f", elapsed)) s"
    }

    // MARK: Produttori

    func updateVendorDatabase(silent: Bool = false) {
        guard !isUpdatingVendors else { return }
        isUpdatingVendors = true
        // Il Task gira sul main actor: il download avviene in background dentro URLSession,
        // e al ritorno dall'await siamo già sul main thread per aggiornare la UI.
        Task { @MainActor [weak self] in
            do {
                let count = try await OUIDatabase.shared.update()
                guard let self else { return }
                self.isUpdatingVendors = false
                self.vendorCount = count
                self.refreshVendors()
                if !silent { self.alertMessage = "Database produttori aggiornato: \(count) voci." }
            } catch {
                guard let self else { return }
                self.isUpdatingVendors = false
                if !silent { self.alertMessage = "Aggiornamento non riuscito: \(error.localizedDescription)" }
            }
        }
    }

    private func refreshVendors() {
        for index in hosts.indices {
            hosts[index].vendor = OUIDatabase.shared.label(for: hosts[index].mac)
        }
    }

    // MARK: Wake-on-LAN ed export

    var broadcastAddresses: [IPv4] { interfaces.map(\.broadcast) }

    func wake(macs: [String]) {
        do {
            for mac in macs { try WakeOnLAN.send(mac: mac, broadcasts: broadcastAddresses) }
            alertMessage = macs.count == 1
                ? "Pacchetto Wake-on-LAN inviato a \(macs[0])."
                : "Pacchetti Wake-on-LAN inviati a \(macs.count) dispositivi."
        } catch {
            alertMessage = error.localizedDescription
        }
    }

    func exportCSV(_ rows: [HostResult]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        let stamp = Date().formatted(.iso8601.year().month().day())
        panel.nameFieldStringValue = "Scansione-\(stamp).csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            // BOM UTF-8: Excel riconosce correttamente gli accenti.
            let data = Data([0xEF, 0xBB, 0xBF]) + Data(CSVExporter.csv(rows).utf8)
            try data.write(to: url, options: .atomic)
        } catch {
            alertMessage = "Impossibile salvare il file: \(error.localizedDescription)"
        }
    }
}
