import MercuriusCore
import SwiftUI

/// Piano d'azione: giudizio legato al voto + interventi ordinati per priorità.
struct ActionPlanView: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let report: DomainReport

    var body: some View {
        let advice = Advisor.advise(report)
        let potential = advice.potentialScore(from: report.score)

        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "lightbulb.fill")
                    .font(.title2)
                    .foregroundStyle(GradeStyle.color(report.grade))
                VStack(alignment: .leading, spacing: 6) {
                    Text(advice.headline).font(.title3.bold())
                    Text(advice.message).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if potential > report.score {
                        HStack(spacing: 6) {
                            Text("\(report.score)").monospacedDigit()
                            Image(systemName: "arrow.right")
                            Text("\(potential)/100").bold().monospacedDigit()
                            Text("applicando i suggerimenti").foregroundStyle(.secondary)
                        }
                        .font(.callout)
                    }
                }
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassPanel(cornerRadius: 20, tint: GradeStyle.color(report.grade))

            if !advice.quickWins.isEmpty {
                HStack(spacing: 8) {
                    Label("Vittorie rapide", systemImage: "bolt.fill").font(.callout.bold()).foregroundStyle(.orange)
                    ForEach(advice.quickWins.prefix(4)) { item in
                        Button { vm.selection = .check(item.check) } label: {
                            Text("\(item.check.title) +\(item.gain)")
                                .font(.caption)
                                .padding(.horizontal, 10).padding(.vertical, 4)
                                .glassCapsule(tint: .orange)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            if advice.recommendations.isEmpty {
                Label("Nessun intervento necessario.", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
            } else {
                Text("Piano d'azione").font(.title3.bold())
                ForEach(Array(advice.recommendations.enumerated()), id: \.element.id) { index, item in
                    RecommendationCard(number: index + 1, item: item)
                }
            }
        }
    }
}

private struct RecommendationCard: View {
    @EnvironmentObject private var vm: AnalysisViewModel
    let number: Int
    let item: Recommendation

    private var color: Color {
        switch item.priority {
        case 1: return .red
        case 2: return .orange
        case 3: return .blue
        default: return .secondary
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Text("\(number)")
                .font(.headline.monospacedDigit())
                .frame(width: 30, height: 30)
                .background(color.opacity(0.15), in: Circle())
                .foregroundStyle(color)
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(item.title).font(.headline)
                    Text(item.priorityLabel)
                        .font(.caption.bold())
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .background(color.opacity(0.15), in: Capsule())
                        .foregroundStyle(color)
                    Spacer()
                    if item.gain > 0 {
                        Text("+\(item.gain) punti").font(.callout.bold().monospacedDigit()).foregroundStyle(.green)
                    }
                }
                Text(item.why).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(item.steps.enumerated()), id: \.offset) { index, step in
                        HStack(alignment: .top, spacing: 6) {
                            Text("\(index + 1).").monospacedDigit().foregroundStyle(.secondary)
                            Text(step).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                        .font(.callout)
                    }
                }
                HStack {
                    Label(item.effort.label, systemImage: item.effort.symbol)
                        .font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Vai a \(item.check.title)") { vm.selection = .check(item.check) }
                        .buttonStyle(.link)
                        .font(.caption)
                }
            }
        }
        .padding(14)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12))
    }
}
