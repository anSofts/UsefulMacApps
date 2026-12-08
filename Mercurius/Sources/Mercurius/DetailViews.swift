import MercuriusCore
import SwiftUI

// MARK: - Panoramica

struct OverviewView: View {
    @EnvironmentObject private var vm: AnalysisViewModel

    var body: some View {
        if vm.analyzedDomain == nil {
            WelcomeView()
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    header
                    GlassGroup(spacing: 12) {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12)], spacing: 12) {
                            ForEach(CheckID.allCases) { id in
                                CheckCard(id: id)
                            }
                        }
                    }
                    if let report = vm.report {
                        ActionPlanView(report: report)
                    }
                }
                .padding(24)
                .frame(maxWidth: 1100, alignment: .leading)
            }
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 20) {
            VStack(alignment: .leading, spacing: 4) {
                Text(vm.analyzedDomain ?? "").font(.largeTitle.bold()).textSelection(.enabled)
                Text(vm.isRunning ? "Analisi in corso con \(vm.resolver.name)…" : "Analizzato con \(vm.resolver.name)")
                    .foregroundStyle(.secondary)
                if let info = vm.results[.registration]?.registration, let days = info.daysToExpiry {
                    Button { vm.selection = .check(.registration) } label: {
                        Label(days < 0 ? "Dominio scaduto da \(-days) giorni" : "Il dominio scade tra \(days) giorni",
                              systemImage: "calendar.badge.clock")
                            .font(.callout.bold())
                            .padding(.horizontal, 12).padding(.vertical, 5)
                            .glassCapsule(tint: days <= 7 ? .red : (days <= 30 ? .orange : nil))
                    }
                    .buttonStyle(.plain)
                    .help("Apri i dati di registrazione")
                }
            }
            Spacer()
            if let report = vm.report {
                VStack(spacing: 2) {
                    Text(report.grade)
                        .font(.system(size: 44, weight: .heavy, design: .rounded))
                        .foregroundStyle(GradeStyle.color(report.grade))
                    Text("\(report.score)/100").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                }
                .frame(width: 96, height: 96)
                .glassPanel(cornerRadius: 24, tint: GradeStyle.color(report.grade))
            } else {
                ProgressView().controlSize(.large)
            }
        }
    }
}

private struct CheckCard: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let id: CheckID

    var body: some View {
        let result = vm.results[id]
        Button {
            vm.selection = .check(id)
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Group {
                    if vm.isPending(id) {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: result?.severity.symbol ?? id.symbol)
                            .foregroundStyle(result?.severity.color ?? Color.secondary)
                    }
                }
                .font(.title3)
                .frame(width: 24)
                VStack(alignment: .leading, spacing: 3) {
                    Text(id.title).font(.headline)
                    Text(result?.summary ?? (vm.isPending(id) ? "In corso…" : "Non eseguito"))
                        .font(.callout).foregroundStyle(.secondary).lineLimit(2)
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .frame(maxWidth: .infinity, minHeight: 74, alignment: .topLeading)
            .glassPanel(cornerRadius: 16, tint: (result?.severity ?? .ok) >= .warning ? result?.severity.color : nil)
        }
        .buttonStyle(.plain)
    }
}

private struct WelcomeView: View {
    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "envelope.badge.shield.half.filled")
                .font(.system(size: 52)).foregroundStyle(.tint)
            Text("Diagnostica di DNS, posta e certificati").font(.title2.bold())
            Text("Scrivi un dominio in alto e premi Invio. Controllo scadenza del dominio, MX, SPF, DKIM, DMARC (RFC 9989), MTA-STS, TLS-RPT, BIMI, DNSSEC, CAA, certificati e blacklist, con un piano d'azione e le correzioni pronte da copiare. Tra gli strumenti trovi l'analisi delle intestazioni e il lettore dei report DMARC.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 480)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - Dettaglio di un controllo

struct CheckDetailView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let id: CheckID

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 12) {
                    Image(systemName: id.symbol)
                        .font(.title).foregroundStyle(.tint)
                        .frame(width: 46, height: 46)
                        .glassPanel(cornerRadius: 14)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(id.title).font(.title.bold())
                        if let result = vm.results[id] {
                            Text(result.summary).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if let result = vm.results[id] {
                        Label(result.severity.label, systemImage: result.severity.symbol)
                            .foregroundStyle(result.severity.color)
                            .padding(.horizontal, 12).padding(.vertical, 6)
                            .glassCapsule(tint: result.severity.color)
                    }
                }

                if let result = vm.results[id] {
                    if let registration = result.registration {
                        RegistrationPanel(info: registration)
                    }
                    ForEach(result.findings) { finding in
                        FindingCard(finding: finding, context: nil)
                    }
                    if !result.records.isEmpty, result.registration == nil {
                        RecordsBox(lines: result.records)
                    }
                } else if vm.isPending(id) {
                    HStack { ProgressView(); Text("Controllo in corso…").foregroundStyle(.secondary) }
                } else {
                    Text(vm.analyzedDomain == nil ? "Avvia un'analisi dalla barra in alto." : "Controllo non eseguito (vedi Opzioni).")
                        .foregroundStyle(.secondary)
                }
            }
            .padding(24)
            .frame(maxWidth: 1000, alignment: .leading)
        }
    }
}

struct FindingCard: View {
    let finding: Finding
    let context: String?

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: finding.severity.symbol)
                .foregroundStyle(finding.severity.color)
                .font(.title3)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                    Text(finding.title).font(.headline).textSelection(.enabled)
                    if let context {
                        Text(context).font(.caption).foregroundStyle(.secondary)
                            .padding(.horizontal, 6).padding(.vertical, 1)
                            .background(.quaternary, in: Capsule())
                    }
                }
                if !finding.detail.isEmpty {
                    Text(finding.detail).foregroundStyle(.secondary).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let fix = finding.fix {
                    HStack(alignment: .top) {
                        Text(fix)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 8)
                        Button { Clipboard.copy(fix) } label: { Image(systemName: "doc.on.doc") }
                            .buttonStyle(.borderless)
                            .help("Copia")
                    }
                    .padding(10)
                    .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8))
                }
                if let reference = finding.reference {
                    Text(reference).font(.caption).foregroundStyle(.tertiary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .background(finding.severity.color.opacity(finding.severity >= .warning ? 0.07 : 0.0),
                    in: RoundedRectangle(cornerRadius: 10))
    }
}

struct RecordsBox: View {
    let lines: [String]

    var body: some View {
        GroupBox {
            ScrollView(.horizontal) {
                Text(lines.joined(separator: "\n"))
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
            }
        } label: {
            HStack {
                Text("Record e dettagli")
                Spacer()
                Button { Clipboard.copy(lines.joined(separator: "\n")) } label: {
                    Label("Copia", systemImage: "doc.on.doc")
                }
                .buttonStyle(.borderless)
            }
        }
    }
}
