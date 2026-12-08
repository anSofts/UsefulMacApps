import Foundation

public enum Severity: Int, Comparable, Sendable, CaseIterable {
    case ok = 0, info = 1, warning = 2, error = 3

    public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rawValue < rhs.rawValue }

    public var label: String {
        switch self {
        case .ok: return "OK"
        case .info: return "Info"
        case .warning: return "Attenzione"
        case .error: return "Errore"
        }
    }

    public var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    public var emoji: String {
        switch self {
        case .ok: return "✅"
        case .info: return "ℹ️"
        case .warning: return "⚠️"
        case .error: return "❌"
        }
    }
}

public struct Finding: Identifiable, Hashable, Sendable {
    public let id = UUID()
    public let severity: Severity
    public let title: String
    public let detail: String
    /// Correzione proposta (spesso un record DNS pronto da copiare).
    public let fix: String?
    /// Riferimento normativo (RFC o documentazione).
    public let reference: String?

    public init(_ severity: Severity, _ title: String, _ detail: String = "", fix: String? = nil, reference: String? = nil) {
        self.severity = severity
        self.title = title
        self.detail = detail
        self.fix = fix
        self.reference = reference
    }
}

public enum CheckID: String, CaseIterable, Identifiable, Sendable {
    case registration, dns, mx, spf, dkim, dmarc, transport, bimi, certificates, blacklist

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .registration: return "Dati di registrazione"
        case .dns: return "DNS e DNSSEC"
        case .mx: return "Server di posta (MX)"
        case .spf: return "SPF"
        case .dkim: return "DKIM"
        case .dmarc: return "DMARC"
        case .transport: return "MTA-STS e TLS-RPT"
        case .bimi: return "BIMI"
        case .certificates: return "Certificati TLS"
        case .blacklist: return "Blacklist"
        }
    }

    public var symbol: String {
        switch self {
        case .registration: return "calendar.badge.clock"
        case .dns: return "point.3.connected.trianglepath.dotted"
        case .mx: return "tray.and.arrow.down"
        case .spf: return "person.badge.shield.checkmark"
        case .dkim: return "signature"
        case .dmarc: return "shield.lefthalf.filled"
        case .transport: return "lock.rectangle.stack"
        case .bimi: return "photo.badge.checkmark"
        case .certificates: return "checkmark.seal"
        case .blacklist: return "hand.raised"
        }
    }

    /// Peso nel punteggio complessivo (la posta conta di più dei controlli opzionali).
    var weight: Int {
        switch self {
        case .spf, .dkim, .dmarc, .mx: return 3
        case .registration, .dns, .certificates, .blacklist: return 2
        case .transport, .bimi: return 1
        }
    }
}

public struct CheckResult: Identifiable, Sendable {
    public let id: CheckID
    public var summary: String
    public var findings: [Finding]
    /// Record e dettagli grezzi mostrati in carattere monospaziato.
    public var records: [String]
    /// Solo per "Dati di registrazione": dati strutturati per l'interfaccia dedicata.
    public var registration: RegistrationInfo? = nil

    public init(id: CheckID, summary: String, findings: [Finding], records: [String] = []) {
        self.id = id
        self.summary = summary
        self.findings = findings.sorted { $0.severity > $1.severity }
        self.records = records
    }

    public var severity: Severity { findings.map(\.severity).max() ?? .info }
}

public struct DomainReport: Sendable {
    public let domain: String
    public let date: Date
    public let resolver: Resolver
    public let results: [CheckResult]
    /// Dati strutturati usati dai suggerimenti (opzionali).
    public var dmarc: DMARCPolicy? = nil
    public var mx: MXInfo? = nil

    public func result(_ id: CheckID) -> CheckResult? { results.first { $0.id == id } }

    /// Punti persi da un singolo controllo (quanto si recupera sistemandolo).
    public func penalty(_ id: CheckID) -> Int {
        guard let result = self.result(id) else { return 0 }
        return result.findings.reduce(0) { total, finding in
            switch finding.severity {
            case .error: return total + 6 * id.weight
            case .warning: return total + 2 * id.weight
            default: return total
            }
        }
    }

    /// Punteggio 0–100: ogni errore e avviso pesa in base all'importanza del controllo.
    public var score: Int {
        max(0, 100 - CheckID.allCases.reduce(0) { $0 + penalty($1) })
    }

    public var grade: String {
        switch score {
        case 90...: return "A"
        case 75..<90: return "B"
        case 60..<75: return "C"
        case 40..<60: return "D"
        default: return "F"
        }
    }

    public var topIssues: [(CheckID, Finding)] {
        results.flatMap { result in result.findings.map { (result.id, $0) } }
            .filter { $0.1.severity >= .warning }
            .sorted { $0.1.severity > $1.1.severity }
    }
}
