import Darwin
import Foundation

// MARK: - Modello

public struct ContactField: Sendable, Hashable {
    public let label: String
    public let value: String
}

/// Un contatto così come lo pubblica il registro (nessun dato viene nascosto dall'app).
public struct RegistrationContact: Sendable, Hashable {
    public var role: String
    public var fields: [ContactField] = []
    /// true solo quando è il REGISTRO a pubblicare il contatto oscurato (es. "REDACTED FOR PRIVACY").
    public var redactedBySource = false
}

/// Dati pubblici di registrazione del dominio (RDAP + catena WHOIS completa).
public struct RegistrationInfo: Sendable {
    public var domain: String
    public var registrar: String?
    public var registrarIANAID: String?
    public var registrarURL: String?
    public var registrarWhoisServer: String?
    public var abuseEmail: String?
    public var abusePhone: String?
    public var created: Date?
    public var expires: Date?
    public var updated: Date?
    public var statuses: [String] = []
    public var nameservers: [String] = []
    public var dnssecSigned: Bool?
    public var dsRecords: [String] = []
    public var contacts: [RegistrationContact] = []
    public var source: String = ""
    public var rdapURL: String?
    public var rawRDAP: String?
    public var rawWhois: String?
    public var whoisServers: [String] = []

    public init(domain: String) { self.domain = domain }

    public var daysToExpiry: Int? {
        expires.map { Int(floor($0.timeIntervalSinceNow / 86_400)) }
    }

    /// Completa i campi mancanti con quelli di un'altra fonte (RDAP ha la precedenza, WHOIS integra).
    mutating func fill(from other: RegistrationInfo) {
        registrar = registrar ?? other.registrar
        registrarIANAID = registrarIANAID ?? other.registrarIANAID
        registrarURL = registrarURL ?? other.registrarURL
        registrarWhoisServer = registrarWhoisServer ?? other.registrarWhoisServer
        abuseEmail = abuseEmail ?? other.abuseEmail
        abusePhone = abusePhone ?? other.abusePhone
        created = created ?? other.created
        expires = expires ?? other.expires
        updated = updated ?? other.updated
        if statuses.isEmpty { statuses = other.statuses }
        if nameservers.isEmpty { nameservers = other.nameservers }
        dnssecSigned = dnssecSigned ?? other.dnssecSigned
        if dsRecords.isEmpty { dsRecords = other.dsRecords }
        // Contatti: si tengono quelli più ricchi (spesso il registrar pubblica più del registro).
        let mine = contacts.reduce(0) { $0 + $1.fields.count }
        let theirs = other.contacts.reduce(0) { $0 + $1.fields.count }
        if theirs > mine { contacts = other.contacts }
        rawWhois = rawWhois ?? other.rawWhois
        if whoisServers.isEmpty { whoisServers = other.whoisServers }
    }
}

// MARK: - Stati EPP spiegati

public enum EPPStatus {
    /// "client transfer prohibited", "clientTransferProhibited https://icann.org/epp#…" → "clienttransferprohibited"
    static func key(_ status: String) -> String {
        let first = status.split(separator: " ").count > 1 && status.contains("http")
            ? String(status.split(separator: " ")[0]) : status
        return first.lowercased().filter { $0.isLetter }
    }

    public static func explain(_ status: String) -> String {
        switch key(status) {
        case "ok", "active": return "Nessuna operazione in sospeso: stato normale."
        case "clienttransferprohibited": return "Trasferimento bloccato dal registrar (protezione contro i furti di dominio)."
        case "servertransferprohibited": return "Trasferimento bloccato dal registro."
        case "clientdeleteprohibited": return "Cancellazione bloccata dal registrar."
        case "serverdeleteprohibited": return "Cancellazione bloccata dal registro."
        case "clientupdateprohibited": return "Modifiche bloccate dal registrar."
        case "serverupdateprohibited": return "Modifiche bloccate dal registro."
        case "clientrenewprohibited": return "Rinnovo bloccato dal registrar."
        case "serverrenewprohibited": return "Rinnovo bloccato dal registro."
        case "clienthold": return "SOSPESO dal registrar: il dominio non è pubblicato nel DNS."
        case "serverhold": return "SOSPESO dal registro: il dominio non è pubblicato nel DNS."
        case "redemptionperiod": return "Scaduto e in fase di recupero: si salva solo dal registrar, spesso a pagamento."
        case "pendingdelete": return "In cancellazione: a breve tornerà libero per chiunque."
        case "pendingtransfer": return "Trasferimento verso un altro registrar in corso."
        case "pendingrenew": return "Rinnovo in corso."
        case "pendingupdate": return "Modifica in corso."
        case "pendingcreate": return "Registrazione in corso."
        case "autorenewperiod": return "Appena rinnovato automaticamente."
        case "renewperiod": return "Appena rinnovato."
        case "addperiod": return "Appena registrato."
        case "transferperiod": return "Appena trasferito."
        case "inactive": return "Nessun nameserver associato: il dominio non risolve."
        case "notdelegated", "nodelegation": return "Non delegato: il dominio non è pubblicato nel DNS."
        default: return ""
        }
    }
}

// MARK: - RDAP (RFC 9083)

enum RDAPParser {
    static let roleNames: [String: String] = [
        "registrant": "Intestatario", "administrative": "Amministrativo", "technical": "Tecnico",
        "billing": "Fatturazione", "abuse": "Abuso", "reseller": "Rivenditore", "sponsor": "Sponsor"
    ]

    static func parse(_ data: Data, domain: String) -> RegistrationInfo? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        guard (json["objectClassName"] as? String)?.lowercased() == "domain" || json["ldhName"] != nil else { return nil }
        var info = RegistrationInfo(domain: domain)
        info.source = "RDAP"
        if let pretty = try? JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .withoutEscapingSlashes]) {
            info.rawRDAP = String(decoding: pretty, as: UTF8.self)
        }

        for event in json["events"] as? [[String: Any]] ?? [] {
            guard let action = (event["eventAction"] as? String)?.lowercased(),
                  let dateText = event["eventDate"] as? String,
                  let date = RegistrationDates.parse(dateText) else { continue }
            switch action {
            case "registration": info.created = date
            case "expiration": info.expires = date
            case "last changed": info.updated = date
            default: break
            }
        }
        info.statuses = (json["status"] as? [String]) ?? []
        info.nameservers = (json["nameservers"] as? [[String: Any]] ?? []).compactMap {
            ($0["ldhName"] as? String)?.lowercased()
        }
        if let secure = json["secureDNS"] as? [String: Any] {
            info.dnssecSigned = secure["delegationSigned"] as? Bool
            for ds in secure["dsData"] as? [[String: Any]] ?? [] {
                let parts = ["keyTag", "algorithm", "digestType", "digest"].map { "\(ds[$0] ?? "")" }
                info.dsRecords.append(parts.joined(separator: " "))
            }
        }

        for entity in json["entities"] as? [[String: Any]] ?? [] {
            let roles = (entity["roles"] as? [String]) ?? []
            if roles.contains("registrar") {
                info.registrar = vcardName(entity["vcardArray"]) ?? (entity["handle"] as? String)
                if let ids = entity["publicIds"] as? [[String: Any]],
                   let iana = ids.first(where: { ($0["type"] as? String)?.lowercased().contains("iana") == true }) {
                    info.registrarIANAID = iana["identifier"] as? String
                }
                for link in entity["links"] as? [[String: Any]] ?? [] where (link["rel"] as? String) == "about" {
                    info.registrarURL = link["href"] as? String
                }
                // Il contatto per gli abusi è annidato nell'entità del registrar.
                for nested in entity["entities"] as? [[String: Any]] ?? []
                where ((nested["roles"] as? [String]) ?? []).contains("abuse") {
                    let fields = vcardFields(nested["vcardArray"])
                    info.abuseEmail = fields.first { $0.label == "Email" }?.value
                    info.abusePhone = fields.first { $0.label == "Telefono" }?.value
                }
                continue
            }
            let fields = vcardFields(entity["vcardArray"]) + ((entity["handle"] as? String).map { [ContactField(label: "ID contatto", value: $0)] } ?? [])
            guard !fields.isEmpty else { continue }
            for role in roles {
                var contact = RegistrationContact(role: roleNames[role] ?? role.capitalized, fields: fields)
                contact.redactedBySource = WhoisParser.looksRedacted(fields.map(\.value))
                info.contacts.append(contact)
            }
        }
        return info
    }

    /// vcardArray = ["vcard", [["fn", {}, "text", "Nome"], ...]]
    static func vcardName(_ value: Any?) -> String? {
        vcardFields(value).first { $0.label == "Nome" }?.value
            ?? vcardFields(value).first { $0.label == "Organizzazione" }?.value
    }

    static func vcardFields(_ value: Any?) -> [ContactField] {
        guard let array = value as? [Any], array.count > 1, let properties = array[1] as? [Any] else { return [] }
        var fields: [ContactField] = []
        for case let property as [Any] in properties where property.count >= 4 {
            guard let name = (property[0] as? String)?.lowercased() else { continue }
            let params = property[1] as? [String: Any] ?? [:]
            let raw = property[3]
            func text(_ any: Any) -> String {
                if let s = any as? String { return s }
                if let list = any as? [Any] { return list.map { text($0) }.filter { !$0.isEmpty }.joined(separator: ", ") }
                return ""
            }
            switch name {
            case "fn": fields.append(ContactField(label: "Nome", value: text(raw)))
            case "org": fields.append(ContactField(label: "Organizzazione", value: text(raw)))
            case "email": fields.append(ContactField(label: "Email", value: text(raw)))
            case "tel":
                let number = text(raw).replacingOccurrences(of: "tel:", with: "")
                let isFax = (params["type"] as? String)?.lowercased() == "fax" || (params["type"] as? [String])?.contains("fax") == true
                fields.append(ContactField(label: isFax ? "Fax" : "Telefono", value: number))
            case "adr":
                if let label = params["label"] as? String, !label.isEmpty {
                    fields.append(ContactField(label: "Indirizzo", value: label.replacingOccurrences(of: "\n", with: ", ")))
                } else {
                    let address = text(raw)
                    if !address.isEmpty { fields.append(ContactField(label: "Indirizzo", value: address)) }
                }
                if let cc = params["cc"] as? String { fields.append(ContactField(label: "Paese", value: cc)) }
            case "url": fields.append(ContactField(label: "Sito", value: text(raw)))
            default: break
            }
        }
        return fields.filter { !$0.value.trimmingCharacters(in: .whitespaces).isEmpty }
    }
}

// MARK: - WHOIS (formati gTLD "Chiave: valore" e formato a blocchi del .it)

enum WhoisParser {
    static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .anchorsMatchLines]) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range), match.numberOfRanges > 1,
              let captured = Range(match.range(at: 1), in: text) else { return nil }
        let value = text[captured].trimmingCharacters(in: .whitespaces)
        return value.isEmpty ? nil : value
    }

    static func allMatches(_ pattern: String, in text: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .anchorsMatchLines]) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        return regex.matches(in: text, range: range).compactMap { match in
            guard match.numberOfRanges > 1, let captured = Range(match.range(at: 1), in: text) else { return nil }
            return text[captured].trimmingCharacters(in: .whitespaces)
        }
    }

    static let redactionMarkers = ["redacted", "data protected", "not disclosed", "privacy", "gdpr", "withheld",
                                   "non pubblicato", "statutory masking"]

    /// Il registro ha oscurato i dati? (lo diciamo solo se è il testo stesso a dichiararlo)
    static func looksRedacted(_ values: [String]) -> Bool {
        let meaningful = values.filter { !$0.isEmpty }
        guard !meaningful.isEmpty else { return false }
        return meaningful.allSatisfy { value in redactionMarkers.contains { value.lowercased().contains($0) } }
    }

    static let fieldNames: [String: String] = [
        "name": "Nome", "organization": "Organizzazione", "organisation": "Organizzazione", "street": "Indirizzo",
        "address": "Indirizzo", "city": "Città", "state/province": "Provincia", "postal code": "CAP",
        "country": "Paese", "phone": "Telefono", "phone ext": "Interno", "fax": "Fax", "fax ext": "Interno fax",
        "email": "Email", "contactid": "ID contatto", "id": "ID contatto", "created": "Creato",
        "last update": "Ultima modifica", "web": "Sito"
    ]

    static func label(_ english: String) -> String {
        fieldNames[english.lowercased().trimmingCharacters(in: .whitespaces)] ?? english.trimmingCharacters(in: .whitespaces)
    }

    /// Contatti in stile gTLD: "Registrant Organization: …", "Admin Email: …", "Tech Phone: …".
    static func gTLDContacts(_ text: String) -> [RegistrationContact] {
        let roles: [(String, String)] = [("Registrant", "Intestatario"), ("Admin", "Amministrativo"),
                                         ("Administrative", "Amministrativo"), ("Tech", "Tecnico"),
                                         ("Technical", "Tecnico"), ("Billing", "Fatturazione")]
        var result: [RegistrationContact] = []
        for (prefix, role) in roles {
            guard let regex = try? NSRegularExpression(pattern: "^[ \\t]*\(prefix)[ \\t]+([A-Za-z/ ]+?)[ \\t]*:[ \\t]*(.*)$",
                                                       options: [.caseInsensitive, .anchorsMatchLines]) else { continue }
            var fields: [ContactField] = []
            for match in regex.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                guard let keyRange = Range(match.range(at: 1), in: text),
                      let valueRange = Range(match.range(at: 2), in: text) else { continue }
                let value = text[valueRange].trimmingCharacters(in: .whitespaces)
                guard !value.isEmpty else { continue }
                fields.append(ContactField(label: label(String(text[keyRange])), value: value))
            }
            if !fields.isEmpty, !result.contains(where: { $0.role == role }) {
                var contact = RegistrationContact(role: role, fields: fields)
                contact.redactedBySource = looksRedacted(fields.map(\.value))
                result.append(contact)
            }
        }
        return result
    }

    /// Formato a blocchi (.it e simili): un'intestazione, poi righe rientrate "Chiave: valore".
    static func blockSections(_ text: String) -> [(header: String, fields: [ContactField], plain: [String])] {
        var sections: [(header: String, fields: [ContactField], plain: [String])] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.replacingOccurrences(of: "\r", with: "")
            if line.trimmingCharacters(in: .whitespaces).isEmpty { continue }
            let indented = line.first == " " || line.first == "\t"
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if !indented {
                if !trimmed.contains(":") { sections.append((trimmed, [], [])) }
                else { sections.append(("", [], [])) }           // riga "Chiave: valore" di primo livello
                continue
            }
            guard !sections.isEmpty, !sections[sections.count - 1].header.isEmpty else { continue }
            if let colon = trimmed.firstIndex(of: ":"), trimmed.distance(from: trimmed.startIndex, to: colon) < 24 {
                let key = String(trimmed[..<colon])
                let value = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                sections[sections.count - 1].fields.append(ContactField(label: label(key), value: value))
            } else if var last = sections[sections.count - 1].fields.popLast() {
                // riga di continuazione (es. indirizzo su più righe)
                last = ContactField(label: last.label, value: last.value + ", " + trimmed)
                sections[sections.count - 1].fields.append(last)
            } else {
                sections[sections.count - 1].plain.append(trimmed)
            }
        }
        return sections.filter { !$0.header.isEmpty }
    }

    static func parse(_ text: String, domain: String) -> RegistrationInfo? {
        let lower = text.lowercased()
        if lower.contains("no match") || lower.contains("not found") || lower.contains("status: available")
            || lower.contains("no entries found") {
            return nil
        }
        var info = RegistrationInfo(domain: domain)
        info.source = "WHOIS"
        let expiry = firstMatch(#"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expir(?:y|ation) Date|Expire Date|Expires(?: On)?|paid-till|expire)\s*:\s*(.+)$"#, in: text)
        info.expires = expiry.flatMap(RegistrationDates.parse)
        let created = firstMatch(#"^\s*(?:Creation Date|Created(?: On)?|Registered(?: On)?|Registration Time|created)\s*:\s*(.+)$"#, in: text)
        info.created = created.flatMap(RegistrationDates.parse)
        let updated = firstMatch(#"^\s*(?:Updated Date|Last Update|Last Updated|Changed|changed)\s*:\s*(.+)$"#, in: text)
        info.updated = updated.flatMap(RegistrationDates.parse)
        info.registrar = firstMatch(#"^Registrar\s*\n\s*Organization\s*:\s*(.+)$"#, in: text)
            ?? firstMatch(#"^\s*Registrar(?: Name)?\s*:\s*(.+)$"#, in: text)
        info.registrarIANAID = firstMatch(#"^\s*Registrar IANA ID\s*:\s*(\S+)"#, in: text)
        info.registrarURL = firstMatch(#"^\s*Registrar URL\s*:\s*(\S+)"#, in: text)
        info.registrarWhoisServer = firstMatch(#"^\s*Registrar WHOIS Server\s*:\s*(\S+)"#, in: text)
        info.abuseEmail = firstMatch(#"^\s*Registrar Abuse Contact Email\s*:\s*(\S+)"#, in: text)
        info.abusePhone = firstMatch(#"^\s*Registrar Abuse Contact Phone\s*:\s*(\S+)"#, in: text)
        info.statuses = allMatches(#"^\s*(?:Domain )?Status\s*:\s*(\S+)"#, in: text)
        info.nameservers = allMatches(#"^\s*(?:Name Server|nserver)\s*:\s*(\S+)"#, in: text).map { $0.lowercased() }
        if let dnssec = firstMatch(#"^\s*(?:DNSSEC|Signed)\s*:\s*(\S+)"#, in: text)?.lowercased() {
            info.dnssecSigned = dnssec.hasPrefix("signed") || dnssec == "yes"
        }
        info.dsRecords = allMatches(#"^\s*DS Record\s*:\s*(.+)$"#, in: text)

        // Contatti: prima lo stile gTLD, poi il formato a blocchi.
        info.contacts = gTLDContacts(text)
        let blocks = blockSections(text)
        let blockRoles: [(String, String)] = [("registrant", "Intestatario"), ("admin", "Amministrativo"),
                                              ("technical", "Tecnico"), ("tech", "Tecnico"), ("billing", "Fatturazione")]
        for block in blocks {
            let header = block.header.lowercased()
            if header == "registrar" {
                if info.registrar == nil { info.registrar = block.fields.first { $0.label == "Organizzazione" }?.value }
                if info.registrarURL == nil { info.registrarURL = block.fields.first { $0.label == "Sito" }?.value }
                continue
            }
            if header.hasPrefix("nameserver") {
                if info.nameservers.isEmpty { info.nameservers = block.plain.map { $0.lowercased().split(separator: " ").first.map(String.init) ?? $0 } }
                continue
            }
            guard let role = blockRoles.first(where: { header.hasPrefix($0.0) })?.1,
                  !info.contacts.contains(where: { $0.role == role }), !block.fields.isEmpty else { continue }
            var contact = RegistrationContact(role: role, fields: block.fields)
            contact.redactedBySource = looksRedacted(block.fields.map(\.value))
            info.contacts.append(contact)
        }

        if info.expires == nil && info.created == nil && info.registrar == nil { return nil }
        return info
    }

    /// Server WHOIS del TLD indicato da whois.iana.org ("whois: whois.nic.it").
    static func referral(_ text: String) -> String? {
        firstMatch(#"^\s*(?:whois|refer)\s*:\s*(\S+)"#, in: text)
    }
}

enum RegistrationDates {
    static func parse(_ text: String) -> Date? {
        let value = text.trimmingCharacters(in: .whitespaces)
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: value) { return date }
        iso.formatOptions = [.withInternetDateTime]
        if let date = iso.date(from: value) { return date }

        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        for format in ["yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd", "dd-MMM-yyyy",
                       "yyyy.MM.dd", "dd.MM.yyyy", "yyyy/MM/dd"] {
            formatter.dateFormat = format
            // Le date WHOIS hanno spesso suffissi (fuso, testo): proviamo prefissi della lunghezza giusta.
            if let date = formatter.date(from: value) { return date }
            let prefix = String(value.prefix(format.replacingOccurrences(of: "'", with: "").count))
            if let date = formatter.date(from: prefix) { return date }
        }
        return nil
    }
}

/// Client WHOIS minimale (TCP porta 43).
enum WhoisClient {
    static func query(_ text: String, server: String, dns: DNSClient, resolver: Resolver, timeout: TimeInterval = 8) -> String? {
        guard let address = dns.addresses(server, via: resolver).first else { return nil }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(43).bigEndian
        guard inet_pton(AF_INET, address, &addr.sin_addr) == 1 else { return nil }

        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 {
            guard errno == EINPROGRESS else { return nil }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, Int32(timeout * 1000)) > 0 else { return nil }
            var soError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &length)
            guard soError == 0 else { return nil }
        }
        _ = fcntl(fd, F_SETFL, flags)
        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let request = Array((text + "\r\n").utf8)
        let sent = request.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        guard sent == request.count else { return nil }

        var response: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 8192)
        while response.count < 256 * 1024 {
            let n = buffer.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
            if n <= 0 { break }
            response += buffer[0..<n]
        }
        return response.isEmpty ? nil : String(decoding: response, as: UTF8.self)
    }
}

/// Elenco ufficiale IANA dei server RDAP per TLD (scaricato una volta per sessione).
actor RDAPBootstrap {
    static let shared = RDAPBootstrap()
    private var services: [String: URL]?

    func baseURL(for tld: String) async -> URL? {
        if services == nil { services = await Self.download() }
        return services?[tld.lowercased()]
    }

    private static func download() async -> [String: URL] {
        guard let url = URL(string: "https://data.iana.org/rdap/dns.json"),
              let fetched = try? await URLSession.shared.data(from: url),
              let json = try? JSONSerialization.jsonObject(with: fetched.0) as? [String: Any],
              let entries = json["services"] as? [[Any]] else { return [:] }
        var map: [String: URL] = [:]
        for entry in entries where entry.count >= 2 {
            guard let tlds = entry[0] as? [String], let urls = entry[1] as? [String],
                  let first = urls.first(where: { $0.hasPrefix("https") }) ?? urls.first,
                  let base = URL(string: first.hasSuffix("/") ? first : first + "/") else { continue }
            for tld in tlds { map[tld.lowercased()] = base }
        }
        return map
    }
}

// MARK: - Analisi

public final class RegistrationAnalyzer {
    let dns: DNSClient
    let resolver: Resolver

    public init(dns: DNSClient, resolver: Resolver) {
        self.dns = dns
        self.resolver = resolver
    }

    /// Candidati per il dominio registrato: "esempio.it" e, per i suffissi a due livelli, "esempio.co.uk".
    static func candidates(for domain: String) -> [String] {
        let labels = domain.lowercased().split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return [] }
        var result = [labels.suffix(2).joined(separator: ".")]
        if labels.count >= 3 { result.append(labels.suffix(3).joined(separator: ".")) }
        return result
    }

    /// RDAP e catena WHOIS in parallelo: RDAP dà i dati strutturati, WHOIS il testo integrale.
    public func lookup(domain: String) async -> RegistrationInfo? {
        for candidate in Self.candidates(for: domain) {
            let dns = self.dns
            let resolver = self.resolver
            async let rdapInfo = rdap(candidate)
            async let whoisInfo = runBlocking { Self.whois(candidate, dns: dns, resolver: resolver) }
            let fromRDAP = await rdapInfo
            let fromWhois = await whoisInfo
            switch (fromRDAP, fromWhois) {
            case (var primary?, let secondary?):
                primary.fill(from: secondary)
                primary.source = "RDAP + WHOIS"
                return primary
            case (let primary?, nil):
                return primary
            case (nil, let secondary?):
                return secondary
            default:
                continue
            }
        }
        return nil
    }

    private func rdap(_ domain: String) async -> RegistrationInfo? {
        guard let tld = domain.split(separator: ".").last.map(String.init),
              let base = await RDAPBootstrap.shared.baseURL(for: tld),
              let url = URL(string: "domain/\(domain)", relativeTo: base) else { return nil }
        var request = URLRequest(url: url, timeoutInterval: 10)
        request.setValue("application/rdap+json", forHTTPHeaderField: "Accept")
        guard let fetched = try? await URLSession.shared.data(for: request),
              (fetched.1 as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        var info = RDAPParser.parse(fetched.0, domain: domain)
        info?.rdapURL = url.absoluteString
        return info
    }

    /// Catena completa: IANA → server del registro → server del registrar (per i registri "thin").
    static func whois(_ domain: String, dns: DNSClient, resolver: Resolver) -> RegistrationInfo? {
        guard let tld = domain.split(separator: ".").last.map(String.init),
              let iana = WhoisClient.query(tld, server: "whois.iana.org", dns: dns, resolver: resolver),
              let registry = WhoisParser.referral(iana),
              let registryText = WhoisClient.query(domain, server: registry, dns: dns, resolver: resolver) else { return nil }

        var raw = "### \(registry)\n\n\(registryText.trimmingCharacters(in: .whitespacesAndNewlines))"
        var servers = [registry]
        var info = WhoisParser.parse(registryText, domain: domain)

        if let registrarServer = info?.registrarWhoisServer?.lowercased()
            .replacingOccurrences(of: "whois://", with: "").replacingOccurrences(of: "http://", with: "")
            .replacingOccurrences(of: "https://", with: "").trimmingCharacters(in: CharacterSet(charactersIn: "/")),
           !registrarServer.isEmpty, registrarServer != registry.lowercased(),
           let registrarText = WhoisClient.query(domain, server: registrarServer, dns: dns, resolver: resolver) {
            raw += "\n\n### \(registrarServer)\n\n\(registrarText.trimmingCharacters(in: .whitespacesAndNewlines))"
            servers.append(registrarServer)
            if var registrarInfo = WhoisParser.parse(registrarText, domain: domain) {
                // Il registrar è più completo sui contatti; il registro è la fonte ufficiale sulle date.
                if let registryInfo = info { registrarInfo.fill(from: registryInfo); registrarInfo.expires = registryInfo.expires ?? registrarInfo.expires }
                info = registrarInfo
            }
        }
        info?.rawWhois = raw
        info?.whoisServers = servers
        info?.source = "WHOIS"
        return info
    }

    public func analyze(domain: String) async -> CheckResult {
        guard let info = await lookup(domain: domain) else {
            return CheckResult(id: .registration, summary: "Dati non disponibili",
                               findings: [Finding(.info, "Dati di registrazione non disponibili",
                                                  "Né RDAP né WHOIS hanno restituito dati (registro senza RDAP, limiti di frequenza o porta 43 bloccata dalla rete). Controlla la scadenza dal pannello del registrar.")])
        }
        var findings: [Finding] = []
        var records: [String] = []
        let formatter = DateFormatter()
        formatter.dateStyle = .long
        formatter.locale = Locale(identifier: "it_IT")

        // --- Scadenza: il dato più importante ---
        if let expires = info.expires, let days = info.daysToExpiry {
            let date = formatter.string(from: expires)
            if days < 0 {
                findings.append(Finding(.error, "Dominio SCADUTO il \(date)",
                                        "Sito e posta smettono di funzionare e il nome può essere registrato da altri.",
                                        fix: "Rinnovalo subito dal pannello del registrar\(info.registrar.map { " (\($0))" } ?? "")."))
            } else if days <= 7 {
                findings.append(Finding(.error, "Il dominio scade tra \(days) giorni (\(date))", fix: "Rinnovalo ora."))
            } else if days <= 30 {
                findings.append(Finding(.warning, "Il dominio scade tra \(days) giorni (\(date))",
                                        fix: "Verifica il rinnovo automatico e il metodo di pagamento presso il registrar."))
            } else {
                findings.append(Finding(.ok, "Scade il \(date), tra \(days) giorni"))
            }
        } else {
            findings.append(Finding(.info, "Data di scadenza non pubblicata dal registro"))
        }

        // --- Stati EPP ---
        let keys = info.statuses.map(EPPStatus.key)
        if keys.contains(where: { $0 == "redemptionperiod" || $0 == "pendingdelete" }) {
            findings.append(Finding(.error, "Dominio in cancellazione (redemption / pending delete)",
                                    "Il dominio è scaduto e sta per essere cancellato: si recupera solo dal registrar, spesso a pagamento."))
        }
        if keys.contains(where: { $0.hasSuffix("hold") }) {
            findings.append(Finding(.error, "Dominio sospeso (hold)",
                                    "Con lo stato hold il dominio non viene pubblicato nel DNS: sito e posta non funzionano."))
        }
        if keys.contains("pendingtransfer") {
            findings.append(Finding(.warning, "Trasferimento in corso",
                                    "Se non l'hai richiesto tu, contatta subito il registrar: potrebbe essere un tentativo di furto del dominio."))
        }
        if !keys.isEmpty, !keys.contains(where: { $0.contains("transferprohibited") }), !info.source.hasPrefix("WHOIS") {
            findings.append(Finding(.info, "Blocco del trasferimento non attivo",
                                    "Con clientTransferProhibited nessuno può spostare il dominio senza sbloccarlo prima dal pannello.",
                                    fix: "Attiva il \"blocco trasferimento\" (registrar lock) presso il registrar."))
        }

        // --- Delega: NS al registro vs NS della zona ---
        if !info.nameservers.isEmpty {
            let dns = self.dns
            let resolver = self.resolver
            let zoneNS = await runBlocking { () -> [String] in
                dns.locateZone(for: info.domain, via: resolver)?.nameservers.map { $0.name.lowercased() } ?? []
            }
            let registry = Set(info.nameservers.map { $0.hasSuffix(".") ? String($0.dropLast()) : $0 })
            let zone = Set(zoneNS)
            if !zone.isEmpty, registry != zone {
                findings.append(Finding(.warning, "Nameserver diversi tra registro e zona",
                                        "Registro: \(registry.sorted().joined(separator: ", "))\nZona: \(zone.sorted().joined(separator: ", "))\nCapita dopo un cambio di provider DNS fatto a metà.",
                                        fix: "Allinea i record NS della zona con la delega impostata presso il registrar."))
            } else if !zone.isEmpty {
                findings.append(Finding(.ok, "Delega coerente con i NS della zona"))
            }
        }

        // --- Riepilogo testuale (usato anche dal report Markdown) ---
        records.append("Dominio: \(info.domain)")
        if let expires = info.expires { records.append("SCADENZA: \(formatter.string(from: expires))" + (info.daysToExpiry.map { " (tra \($0) giorni)" } ?? "")) }
        if let created = info.created { records.append("Registrato: \(formatter.string(from: created))") }
        if let updated = info.updated { records.append("Ultima modifica: \(formatter.string(from: updated))") }
        if let registrar = info.registrar {
            records.append("Registrar: \(registrar)" + (info.registrarIANAID.map { " (IANA \($0))" } ?? ""))
        }
        if let url = info.registrarURL { records.append("Sito del registrar: \(url)") }
        if let abuse = info.abuseEmail { records.append("Segnalazioni abusi: \(abuse)" + (info.abusePhone.map { ", \($0)" } ?? "")) }
        for status in info.statuses {
            let explanation = EPPStatus.explain(status)
            records.append("Stato: \(status.split(separator: " ").first.map(String.init) ?? status)" + (explanation.isEmpty ? "" : " — \(explanation)"))
        }
        if !info.nameservers.isEmpty { records.append("Nameserver: \(info.nameservers.joined(separator: ", "))") }
        if let signed = info.dnssecSigned { records.append("DNSSEC: \(signed ? "delega firmata" : "non firmato")") }
        for ds in info.dsRecords { records.append("DS: \(ds)") }
        for contact in info.contacts {
            records.append("\(contact.role): " + contact.fields.map { "\($0.label) \($0.value)" }.joined(separator: " · "))
        }
        records.append("Fonte: \(info.source)" + (info.whoisServers.isEmpty ? "" : " — \(info.whoisServers.joined(separator: " → "))"))

        let summary: String
        if let expires = info.expires, let days = info.daysToExpiry {
            summary = days < 0 ? "SCADUTO il \(formatter.string(from: expires))" : "Scade il \(formatter.string(from: expires)) · tra \(days) giorni"
        } else {
            summary = "Registrar: \(info.registrar ?? "?")"
        }
        var result = CheckResult(id: .registration, summary: summary, findings: findings, records: records)
        result.registration = info
        return result
    }
}
