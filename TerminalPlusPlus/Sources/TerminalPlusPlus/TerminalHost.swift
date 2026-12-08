import SwiftTerm
import SwiftUI

// Questo file importa SwiftTerm E SwiftUI: qui non si usa `Color`, che esiste in entrambi.

/// Ponte SwiftUI ⇄ AppKit: mostra la vista di terminale della sessione.
/// La vista è creata una volta sola dalla sessione, così spostarla non perde lo schermo.
struct TerminalHost: NSViewRepresentable {
    let session: Session

    func makeNSView(context: Context) -> TerminalView {
        let session = session
        // Si avvia dopo il primo layout: il processo nasce già con le dimensioni vere (niente 80×24 → reale).
        DispatchQueue.main.async { session.startIfNeeded() }
        return session.view
    }

    func updateNSView(_ nsView: TerminalView, context: Context) {}
}
