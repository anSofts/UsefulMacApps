import Foundation

/// Database dei produttori (OUI = i primi 3 byte del MAC).
/// Scaricato dall'IEEE (fonte ufficiale) con il file "manuf" di Wireshark come riserva,
/// e salvato in ~/Library/Application Support/netScanner/oui.txt.
public final class OUIDatabase: @unchecked Sendable {
    public static let shared = OUIDatabase()

    public static let sources = [
        URL(string: "https://standards-oui.ieee.org/oui/oui.txt")!,
        URL(string: "https://www.wireshark.org/download/automated/data/manuf")!
    ]

    private var table: [String: String] = [:]
    private let lock = NSLock()

    public init() {}

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return table.count
    }

    public static var storeURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return base.appendingPathComponent("netScanner", isDirectory: true).appendingPathComponent("oui.txt")
    }

    public func loadFromDisk() {
        guard let data = try? Data(contentsOf: Self.storeURL) else { return }
        replace(with: Self.parse(String(decoding: data, as: UTF8.self)))
    }

    public func vendor(for mac: String) -> String? {
        let key = String(mac.filter { $0.isHexDigit }.prefix(6)).uppercased()
        guard key.count == 6 else { return nil }
        lock.lock(); defer { lock.unlock() }
        return table[key]
    }

    /// Etichetta da mostrare: produttore, oppure avviso per i MAC privati/casuali.
    public func label(for mac: String?) -> String? {
        guard let mac else { return nil }
        if let vendor = vendor(for: mac) { return vendor }
        if MACAddress.isRandomized(mac) { return "MAC privato (casuale)" }
        return nil
    }

    @discardableResult
    public func update() async throws -> Int {
        var lastError: Error = URLError(.cannotLoadFromNetwork)
        for url in Self.sources {
            do {
                var request = URLRequest(url: url, timeoutInterval: 60)
                request.setValue("netScanner/1.0 (macOS)", forHTTPHeaderField: "User-Agent")
                let (data, response) = try await URLSession.shared.data(for: request)
                guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
                let parsed = Self.parse(String(decoding: data, as: UTF8.self))
                guard parsed.count > 1000 else { throw URLError(.cannotParseResponse) }
                try FileManager.default.createDirectory(at: Self.storeURL.deletingLastPathComponent(),
                                                        withIntermediateDirectories: true)
                try data.write(to: Self.storeURL, options: .atomic)
                replace(with: parsed)
                return parsed.count
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private func replace(with newTable: [String: String]) {
        lock.lock(); table = newTable; lock.unlock()
    }

    /// Supporta sia il formato IEEE ("00-11-32   (hex)\t\tSynology Incorporated")
    /// sia il formato Wireshark ("00:11:32\tSynology\tSynology Incorporated").
    public static func parse(_ text: String) -> [String: String] {
        var result: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            if let marker = line.range(of: "(hex)") {
                let prefix = line[..<marker.lowerBound].filter { $0.isHexDigit }.uppercased()
                let vendor = line[marker.upperBound...].trimmingCharacters(in: .whitespaces)
                if prefix.count == 6, !vendor.isEmpty { result[prefix] = vendor }
                continue
            }
            if line.hasPrefix("#") { continue }
            let columns = line.split(separator: "\t", omittingEmptySubsequences: true)
            guard columns.count >= 2, !columns[0].contains("/") else { continue }
            let prefix = columns[0].filter { $0.isHexDigit }.uppercased()
            guard prefix.count == 6 else { continue }
            let vendor = (columns.count >= 3 ? columns[2] : columns[1]).trimmingCharacters(in: .whitespaces)
            if !vendor.isEmpty, result[prefix] == nil { result[prefix] = vendor }
        }
        return result
    }
}
