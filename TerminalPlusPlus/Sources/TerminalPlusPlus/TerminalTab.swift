import Combine
import Foundation
import TPPCore

/// Una scheda: un albero di pannelli, ciascuno con la sua sessione.
final class TerminalTab: ObservableObject, Identifiable {
    let id = UUID()
    @Published private(set) var tree: PaneTree<UUID>
    @Published var focusedID: UUID
    /// Quando è attivo, ciò che si digita nel pannello in primo piano va anche a tutti gli altri.
    @Published var broadcast = false
    private(set) var sessions: [UUID: Session]

    init(session: Session) {
        sessions = [session.id: session]
        tree = .leaf(session.id)
        focusedID = session.id
        wire(session)
    }

    /// Oltre questo numero i pannelli diventano troppo piccoli per leggere qualcosa (una griglia 3×2).
    static let maxPanes = 6
    var canSplit: Bool { sessions.count < Self.maxPanes }

    var focused: Session? { sessions[focusedID] }
    var orderedSessions: [Session] { tree.ids.compactMap { sessions[$0] } }

    /// Divide il pannello in primo piano e dà il fuoco a quello nuovo.
    func split(axis: SplitAxis, with session: Session) {
        sessions[session.id] = session
        tree = tree.splitting(focusedID, axis: axis, inserting: session.id)
        wire(session)
        focusedID = session.id
    }

    /// Chiude un pannello. Restituisce true se la scheda è rimasta senza pannelli.
    func close(_ id: UUID) -> Bool {
        sessions[id]?.shutdown()
        sessions[id] = nil
        guard let rest = tree.removing(id), let first = rest.ids.first else { return true }
        tree = rest
        if focusedID == id { focusedID = first }
        return false
    }

    /// Chiude tutti i pannelli tranne quello in primo piano: si torna a un terminale solo.
    func closeOthers() {
        for (id, session) in sessions where id != focusedID { session.shutdown() }
        sessions = sessions.filter { $0.key == focusedID }
        tree = .leaf(focusedID)
    }

    func closeAll() {
        sessions.values.forEach { $0.shutdown() }
        sessions = [:]
    }

    func focusNeighbor(forward: Bool) {
        if let next = tree.neighbor(of: focusedID, forward: forward) { focusedID = next }
    }

    private func wire(_ session: Session) {
        session.onActivate = { [weak self, weak session] in
            guard let self, let session, self.sessions[session.id] != nil, self.focusedID != session.id else { return }
            self.focusedID = session.id
        }
        session.onUserInput = { [weak self, weak session] bytes in
            guard let self, let session, self.broadcast else { return }
            for other in self.sessions.values where other.id != session.id { other.receiveBroadcast(bytes) }
        }
    }
}
