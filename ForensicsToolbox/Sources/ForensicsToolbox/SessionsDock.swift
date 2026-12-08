import SwiftUI

/// Il "dock" delle sessioni: una scheda per ogni mini-contenitore in esecuzione,
/// con il terminale della sessione attiva sotto.
struct SessionsDock: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        VStack(spacing: 0) {
            TabStrip()
            Divider()
            if let session = model.activeSession {
                SessionView(session: session)
            } else {
                EmptyDock()
            }
        }
    }
}

private struct TabStrip: View {
    @EnvironmentObject private var model: ForensicsToolboxModel

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Label("Sessioni", systemImage: "square.stack.3d.up")
                    .font(.caption.weight(.medium)).foregroundStyle(.secondary)
                    .padding(.trailing, 4)
                ForEach(model.sessions) { session in
                    SessionTab(session: session, active: session.id == model.activeSessionID)
                        .onTapGesture { model.activeSessionID = session.id }
                }
                if model.sessions.isEmpty {
                    Text("nessuna sessione attiva").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.horizontal, 10).padding(.vertical, 6)
        }
        .background(.bar)
    }
}

private struct SessionTab: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    @ObservedObject var session: ModuleSession
    let active: Bool

    var body: some View {
        HStack(spacing: 6) {
            StateDot(state: session.state)
            Image(systemName: session.containment.symbol).font(.caption2).foregroundStyle(.secondary)
            Text(session.title).font(.caption).lineLimit(1)
            Button { model.closeSession(session) } label: { Image(systemName: "xmark") }
                .buttonStyle(.plain).font(.caption2).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10).padding(.vertical, 5)
        .glassCapsule(tint: active ? session.module.category.tint : nil)
        .overlay(
            Capsule().strokeBorder(active ? session.module.category.tint.opacity(0.6) : .clear)
        )
    }
}

private struct StateDot: View {
    let state: SessionState
    var body: some View {
        Circle().fill(color).frame(width: 7, height: 7)
    }
    private var color: Color {
        switch state {
        case .idle:        return .secondary
        case .running:     return .green
        case .finished(let c): return c == 0 ? .blue : .orange
        case .failed:      return .red
        }
    }
}

/// La sessione attiva: barra di controllo (contenitore, esegui, interrompi) + terminale.
private struct SessionView: View {
    @EnvironmentObject private var model: ForensicsToolboxModel
    @ObservedObject var session: ModuleSession

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Label(session.containment.label, systemImage: session.containment.symbol)
                    .font(.caption).padding(.horizontal, 8).padding(.vertical, 3)
                    .glassCapsule(tint: session.containment.isRestricted ? .teal : nil)
                    .help(session.containment.explanation)
                Text(session.commandLine)
                    .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                Spacer()
                Button { session.runCommand() } label: { Image(systemName: "play.fill") }
                    .help("Esegui ora").disabled(session.state.isRunning)
                Button { session.interrupt() } label: { Image(systemName: "stop.circle") }
                    .help("Interrompi (Ctrl-C)")
                Button { model.closeSession(session) } label: { Image(systemName: "xmark.circle") }
                    .help("Chiudi la sessione")
            }
            .buttonStyle(.borderless)
            .padding(.horizontal, 10).padding(.vertical, 6)
            SessionTerminalView(session: session)
                .id(session.id)
        }
    }
}

private struct EmptyDock: View {
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "square.stack.3d.up.slash").font(.largeTitle).foregroundStyle(.secondary)
            Text("Nessuna sessione").foregroundStyle(.secondary)
            Text("Scegli un modulo, componi una ricetta e premi «Prepara e lancia».")
                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(20)
    }
}
