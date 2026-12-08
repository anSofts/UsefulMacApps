import AppKit
import MercuriusCore
import SwiftUI
import UniformTypeIdentifiers

/// Pannello completo dei dati pubblici di registrazione, con la scadenza in evidenza.
struct RegistrationPanel: View {
    let info: RegistrationInfo
    @State private var rawSource = 0

    private static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .long
        formatter.locale = Locale(identifier: "it_IT")
        return formatter
    }()

    private func format(_ date: Date?) -> String? { date.map { Self.dateFormatter.string(from: $0) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ExpiryCard(info: info)

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 320), spacing: 14, alignment: .top)], alignment: .leading, spacing: 14) {
                InfoBox(title: "Registrar", symbol: "building.columns") {
                    row("Nome", info.registrar)
                    row("ID IANA", info.registrarIANAID)
                    row("Sito", info.registrarURL, link: true)
                    row("Server WHOIS", info.registrarWhoisServer)
                    row("Email abusi", info.abuseEmail)
                    row("Telefono abusi", info.abusePhone)
                }
                InfoBox(title: "Date", symbol: "calendar") {
                    row("Registrato", format(info.created))
                    row("Ultima modifica", format(info.updated))
                    row("Scadenza", format(info.expires), emphasized: true)
                }
                if !info.statuses.isEmpty {
                    InfoBox(title: "Stato del dominio", symbol: "lock.shield") {
                        ForEach(info.statuses, id: \.self) { status in
                            let name = status.split(separator: " ").first.map(String.init) ?? status
                            let text = EPPStatus.explain(status)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(name).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                                if !text.isEmpty {
                                    Text(text).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
                InfoBox(title: "Nameserver e DNSSEC", symbol: "server.rack") {
                    ForEach(info.nameservers, id: \.self) { ns in
                        Text(ns).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                    }
                    if let signed = info.dnssecSigned {
                        row("DNSSEC", signed ? "delega firmata" : "non firmato")
                    }
                    ForEach(info.dsRecords, id: \.self) { ds in
                        Text("DS \(ds)").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                            .lineLimit(2)
                    }
                }
                ForEach(Array(info.contacts.enumerated()), id: \.offset) { _, contact in
                    InfoBox(title: contact.role, symbol: "person.text.rectangle") {
                        if contact.redactedBySource {
                            Label("Il registro pubblica questo contatto oscurato", systemImage: "eye.slash")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(Array(contact.fields.enumerated()), id: \.offset) { _, field in
                            row(field.label, field.value)
                        }
                    }
                }
            }

            rawResponse

            Text("Fonte: \(info.source)" + (info.whoisServers.isEmpty ? "" : " · WHOIS: \(info.whoisServers.joined(separator: " → "))")
                 + (info.rdapURL.map { " · RDAP: \($0)" } ?? ""))
                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
        }
    }

    @ViewBuilder
    private func row(_ label: String, _ value: String?, link: Bool = false, emphasized: Bool = false) -> some View {
        if let value, !value.isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(label).foregroundStyle(.secondary).frame(width: 118, alignment: .leading)
                if link, let url = URL(string: value.hasPrefix("http") ? value : "https://\(value)") {
                    Link(value, destination: url)
                } else {
                    Text(value).fontWeight(emphasized ? .bold : .regular).textSelection(.enabled)
                }
            }
            .font(.callout)
        }
    }

    @ViewBuilder
    private var rawResponse: some View {
        let options: [(String, String)] = [("WHOIS", info.rawWhois ?? ""), ("RDAP (JSON)", info.rawRDAP ?? "")]
            .filter { !$0.1.isEmpty }
        if !options.isEmpty {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        if options.count > 1 {
                            Picker("Fonte", selection: $rawSource) {
                                ForEach(options.indices, id: \.self) { index in Text(options[index].0).tag(index) }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(width: 260)
                        } else {
                            Text(options[0].0).font(.callout.bold())
                        }
                        Spacer()
                        let text = options[min(rawSource, options.count - 1)].1
                        Button { Clipboard.copy(text) } label: { Label("Copia", systemImage: "doc.on.doc") }
                            .glassButton()
                        Button { save(text) } label: { Label("Salva…", systemImage: "square.and.arrow.down") }
                            .glassButton()
                    }
                    ScrollView([.vertical, .horizontal]) {
                        Text(options[min(rawSource, options.count - 1)].1)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                    }
                    .frame(minHeight: 160, maxHeight: 380)
                }
            } label: {
                Label("Risposta completa", systemImage: "doc.plaintext")
            }
        }
    }

    private func save(_ text: String) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        panel.nameFieldStringValue = "whois-\(info.domain).txt"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }
}

/// La scadenza in evidenza: data grande, giorni rimanenti, colore secondo l'urgenza.
private struct ExpiryCard: View {
    let info: RegistrationInfo

    private var color: Color {
        guard let days = info.daysToExpiry else { return .secondary }
        switch days {
        case ..<8: return .red
        case 8...30: return .orange
        case 31...90: return .yellow
        default: return .green
        }
    }

    var body: some View {
        HStack(alignment: .center, spacing: 22) {
            Image(systemName: (info.daysToExpiry ?? 999) < 0 ? "exclamationmark.octagon.fill" : "calendar.badge.clock")
                .font(.system(size: 40))
                .foregroundStyle(color)
            VStack(alignment: .leading, spacing: 4) {
                Text("Scadenza del dominio").font(.callout).foregroundStyle(.secondary)
                if let expires = info.expires {
                    Text(expires.formatted(.dateTime.day().month(.wide).year().locale(Locale(identifier: "it_IT"))))
                        .font(.title.bold())
                        .textSelection(.enabled)
                } else {
                    Text("Non pubblicata dal registro").font(.title3.bold())
                }
                if let registrar = info.registrar {
                    Text("Rinnovo presso \(registrar)").font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if let days = info.daysToExpiry {
                VStack(spacing: 0) {
                    Text(days < 0 ? "\(-days)" : "\(days)")
                        .font(.system(size: 46, weight: .heavy, design: .rounded))
                        .monospacedDigit()
                        .foregroundStyle(color)
                    Text(days < 0 ? "giorni fa" : (days == 1 ? "giorno" : "giorni"))
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassPanel(cornerRadius: 22, tint: color)
    }
}

/// Riquadro con titolo e icona per un gruppo di dati.
private struct InfoBox<Content: View>: View {
    let title: String
    let symbol: String
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: symbol).font(.headline)
            content()
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}
