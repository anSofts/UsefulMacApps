import Foundation

public enum KnownPorts {
    public static let defaults: [UInt16] = [21, 22, 23, 53, 80, 139, 443, 445, 548, 631, 3389, 5000, 5001, 5900, 8080, 9100]

    public static func label(_ port: UInt16) -> String {
        switch port {
        case 21: return "FTP"
        case 22: return "SSH"
        case 23: return "Telnet"
        case 53: return "DNS"
        case 80: return "HTTP"
        case 139: return "NetBIOS"
        case 443: return "HTTPS"
        case 445: return "SMB"
        case 548: return "AFP"
        case 631: return "IPP"
        case 3389: return "RDP"
        case 5000: return "HTTP:5000"
        case 5001: return "HTTPS:5001"
        case 5900: return "VNC"
        case 8080: return "HTTP:8080"
        case 9100: return "Stampa"
        default: return String(port)
        }
    }
}

public struct HostResult: Identifiable, Hashable, Sendable {
    public var id: UInt32 { ip.raw }
    public let ip: IPv4
    public var latencyMs: Double?
    public var mac: String?
    public var vendor: String?
    public var netbiosName: String?
    public var workgroup: String?
    public var mdnsName: String?
    public var dnsName: String?
    public var openPorts: [UInt16] = []
    public var isSelf = false
    public var respondedToPing = false
    public var seenInARP = false

    public init(ip: IPv4) { self.ip = ip }

    /// Nome migliore disponibile: NetBIOS (Windows), poi Bonjour, poi DNS.
    public var displayName: String {
        netbiosName ?? mdnsName ?? dnsName ?? ""
    }

    public var servicesDescription: String {
        openPorts.map(KnownPorts.label).joined(separator: ", ")
    }

    /// Come è stato trovato l'host (utile per capire firewall che bloccano il ping).
    public var detectionDescription: String {
        var methods: [String] = []
        if isSelf { methods.append("questo Mac") }
        if respondedToPing { methods.append("ping") }
        if !openPorts.isEmpty { methods.append("TCP") }
        if seenInARP { methods.append("ARP") }
        return methods.isEmpty ? "TCP" : methods.joined(separator: " + ")
    }

    // Chiavi di ordinamento non opzionali per la tabella.
    public var ipKey: UInt32 { ip.raw }
    public var nameKey: String { displayName.lowercased() }
    public var vendorKey: String { vendor ?? "" }
    public var macKey: String { mac ?? "" }
    public var latencyKey: Double { latencyMs ?? .infinity }
}

public enum CSVExporter {
    /// Separatore ";" perché Excel/Numbers in italiano lo aprono direttamente in colonne.
    public static func csv(_ hosts: [HostResult]) -> String {
        let header = ["Nome", "IP", "Produttore", "MAC", "Servizi", "Latenza (ms)", "NetBIOS", "Gruppo", "Bonjour", "DNS", "Rilevato con"]
        let rows = hosts.map { h -> [String] in
            [h.displayName, h.ip.description, h.vendor ?? "", h.mac ?? "", h.servicesDescription,
             h.latencyMs.map { String(format: "%.1f", $0) } ?? "", h.netbiosName ?? "", h.workgroup ?? "",
             h.mdnsName ?? "", h.dnsName ?? "", h.detectionDescription]
        }
        return ([header] + rows).map { $0.map(escape).joined(separator: ";") }.joined(separator: "\r\n") + "\r\n"
    }

    static func escape(_ field: String) -> String {
        guard field.contains(where: { $0 == ";" || $0 == "\"" || $0.isNewline }) else { return field }
        return "\"" + field.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }
}
