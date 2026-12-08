import AppKit
import SwiftUI
import TPPCore

/// L'albero dei pannelli, disegnato in modo ricorsivo con divisori trascinabili.
struct PaneTreeView: View {
    @ObservedObject var tab: TerminalTab
    let tree: PaneTree<UUID>

    var body: some View {
        switch tree {
        case .leaf(let id):
            if let session = tab.sessions[id] {
                PaneView(tab: tab, session: session)
            }
        case .split(let axis, let first, let second):
            if axis == .horizontal {
                HSplitView {
                    PaneTreeView(tab: tab, tree: first).frame(minWidth: 220)
                    PaneTreeView(tab: tab, tree: second).frame(minWidth: 220)
                }
            } else {
                VSplitView {
                    PaneTreeView(tab: tab, tree: first).frame(minHeight: 120)
                    PaneTreeView(tab: tab, tree: second).frame(minHeight: 120)
                }
            }
        }
    }
}

/// Un pannello: terminale, eventuale barra di input, avvisi e schermata "sessione terminata".
struct PaneView: View {
    @ObservedObject var tab: TerminalTab
    @ObservedObject var session: Session
    @EnvironmentObject private var settings: AppSettings
    @EnvironmentObject private var model: AppModel

    private var theme: TerminalTheme { settings.theme }
    private var background: Color { Color(nsColor: NSColor(hex: theme.background)) }
    private var isFocused: Bool { tab.focusedID == session.id }
    private var showsFocusRing: Bool { isFocused && tab.sessions.count > 1 }

    var body: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .top) {
                TerminalHost(session: session)
                    .padding(.horizontal, 10)
                    .padding(.top, 8)
                    .padding(.bottom, session.showsBar ? 4 : 8)
                VStack(spacing: 8) {
                    notices
                    Spacer(minLength: 0)
                }
                .padding(10)
                if session.state.isClosed {
                    ClosedOverlay(session: session, tab: tab)
                }
            }
            .overlay {
                // Bordo tratteggiato mentre si trascina qualcosa sul terminale. Non intercetta il mouse:
                // il drop deve arrivare alla vista AppKit sotto.
                if session.isDropTarget {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
                        .background(Color.accentColor.opacity(0.06), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .padding(6)
                        .allowsHitTesting(false)
                        .transition(.opacity)
                }
            }
            .animation(.easeOut(duration: 0.12), value: session.isDropTarget)
            .overlay(alignment: .topTrailing) {
                if tab.sessions.count > 1 {
                    Button { model.closePane(tab, id: session.id) } label: {
                        Image(systemName: "xmark").font(.system(size: 10, weight: .bold))
                    }
                    .glassButton()
                    .controlSize(.small)
                    .padding(8)
                    .help("Chiudi questo pannello (⌘W). La scheda e gli altri pannelli restano.")
                }
            }
            if session.showsBar {
                Rectangle().fill(Color.primary.opacity(0.10)).frame(height: 1)
                InputBarView(session: session, isFocused: isFocused, theme: theme)
            }
        }
        .background(background, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(showsFocusRing ? Color.accentColor.opacity(0.85) : Color.primary.opacity(0.08),
                              lineWidth: showsFocusRing ? 2 : 1)
        )
        .padding(8)
    }

    @ViewBuilder
    private var notices: some View {
        if session.highlightMissing, session.inputMode == .inline, session.profile.kind == .local {
            Notice(symbol: "paintbrush", text: "Evidenziazione non attiva: zsh-syntax-highlighting non è installato.") {
                Button("Installa") { model.installHighlightPlugins() }.glassButton(prominent: true)
                Button("Usa la barra") { session.toggleInputMode() }.glassButton()
            }
        }
        if session.needsRestartForHighlight {
            Notice(symbol: "arrow.clockwise", text: "Riavvia la sessione per attivare l'evidenziazione.") {
                Button("Riavvia") { session.reconnect() }.glassButton(prominent: true)
            }
        }
    }
}

/// Avviso a vetro in cima al pannello.
private struct Notice<Actions: View>: View {
    let symbol: String
    let text: String
    @ViewBuilder var actions: () -> Actions

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: symbol)
            Text(text).lineLimit(2)
            Spacer(minLength: 8)
            actions()
        }
        .font(.callout)
        .controlSize(.small)
        .padding(.horizontal, 12).padding(.vertical, 8)
        .glassPanel(cornerRadius: 14)
    }
}

/// Mostrato quando la sessione finisce: si può riconnettere o chiudere il pannello.
private struct ClosedOverlay: View {
    @EnvironmentObject private var model: AppModel
    @ObservedObject var session: Session
    @ObservedObject var tab: TerminalTab

    var body: some View {
        VStack(spacing: 12) {
            Image(systemName: "powerplug").font(.system(size: 30)).foregroundStyle(.secondary)
            Text("Sessione terminata").font(.headline)
            if case .closed(let reason?) = session.state {
                Text(reason).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            HStack(spacing: 10) {
                Button { session.reconnect() } label: { Label("Riconnetti", systemImage: "arrow.clockwise") }
                    .glassButton(prominent: true)
                    .keyboardShortcut(.defaultAction)
                Button { model.closePane(tab, id: session.id) } label: { Label("Chiudi", systemImage: "xmark") }
                    .glassButton()
            }
        }
        .padding(22)
        .frame(maxWidth: 380)
        .glassPanel(cornerRadius: 22)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// La barra di input con il prompt a sinistra. Sfondo del tema: si fonde con il terminale.
struct InputBarView: View {
    @ObservedObject var session: Session
    @EnvironmentObject private var settings: AppSettings
    let isFocused: Bool
    let theme: TerminalTheme
    @State private var height: CGFloat = 30

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: session.barHandedOff ? "ellipsis" : "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Color(nsColor: NSColor(hex: theme.ansi[2])))
                .frame(width: 14, height: 28)
            HighlightedInput(session: session, theme: theme, fontSize: CGFloat(settings.fontSize),
                             history: settings.history, isFocused: isFocused, height: $height)
                .frame(height: height)
                .overlay(alignment: .leading) {
                    if session.barHandedOff {
                        Text("completamento in corso — premi Invio per tornare alla barra")
                            .font(.system(size: max(11, CGFloat(settings.fontSize) - 2)))
                            .foregroundStyle(Color(nsColor: NSColor(hex: theme.ansi[8])))
                            .allowsHitTesting(false)
                    }
                }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .help("Invio: esegui · ⌥Invio: nuova riga · Tab: completa sul sistema remoto · ↑↓: cronologia · Esc: svuota · ⌃C: interrompi")
    }
}
