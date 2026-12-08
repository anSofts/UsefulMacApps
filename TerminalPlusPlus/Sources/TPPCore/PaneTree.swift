import Foundation

public enum SplitAxis: String, Sendable {
    case horizontal   // pannelli affiancati (divisione verticale della finestra)
    case vertical     // pannelli uno sopra l'altro
}

/// L'albero dei pannelli di una scheda: una foglia è un pannello, un nodo ne divide due.
public indirect enum PaneTree<ID: Hashable>: Hashable {
    case leaf(ID)
    case split(SplitAxis, PaneTree<ID>, PaneTree<ID>)

    /// Gli identificativi in ordine di lettura (sinistra→destra, alto→basso).
    public var ids: [ID] {
        switch self {
        case .leaf(let id): return [id]
        case .split(_, let a, let b): return a.ids + b.ids
        }
    }

    public func contains(_ id: ID) -> Bool { ids.contains(id) }

    /// Sostituisce la foglia `id` con una divisione che contiene `id` e il nuovo pannello.
    public func splitting(_ id: ID, axis: SplitAxis, inserting new: ID) -> PaneTree<ID> {
        switch self {
        case .leaf(let existing):
            return existing == id ? .split(axis, .leaf(existing), .leaf(new)) : self
        case .split(let a, let first, let second):
            return .split(a, first.splitting(id, axis: axis, inserting: new), second.splitting(id, axis: axis, inserting: new))
        }
    }

    /// Toglie un pannello: il fratello prende il suo posto. Nil se l'albero resta vuoto.
    public func removing(_ id: ID) -> PaneTree<ID>? {
        switch self {
        case .leaf(let existing):
            return existing == id ? nil : self
        case .split(let axis, let a, let b):
            switch (a.removing(id), b.removing(id)) {
            case (nil, nil):             return nil
            case (nil, let rest?):       return rest
            case (let rest?, nil):       return rest
            case (let left?, let right?): return .split(axis, left, right)
            }
        }
    }

    /// Il pannello successivo (o precedente) in ordine di lettura, con ritorno a capo.
    public func neighbor(of id: ID, forward: Bool) -> ID? {
        let all = ids
        guard let index = all.firstIndex(of: id), all.count > 1 else { return nil }
        let next = (index + (forward ? 1 : all.count - 1)) % all.count
        return all[next]
    }
}

/// Ricerca "fuzzy" per la tavolozza dei comandi: le lettere devono comparire in ordine,
/// ma non per forza vicine. Più il punteggio è alto, migliore è la corrispondenza.
public enum FuzzyMatcher {
    public static func score(query: String, in text: String) -> Int? {
        let q = Array(query.lowercased().filter { !$0.isWhitespace })
        if q.isEmpty { return 0 }
        let t = Array(text.lowercased())
        var score = 0
        var ti = 0
        var previousMatch = -2
        for qc in q {
            var found = false
            while ti < t.count {
                if t[ti] == qc {
                    score += 10
                    if ti == previousMatch + 1 { score += 8 }                                   // lettere consecutive
                    if ti == 0 { score += 12 } else if !t[ti - 1].isLetter && !t[ti - 1].isNumber { score += 9 }   // inizio parola
                    score -= min(ti - max(previousMatch, -1) - 1, 6)                           // penale per i salti
                    previousMatch = ti
                    ti += 1
                    found = true
                    break
                }
                ti += 1
            }
            if !found { return nil }
        }
        return score
    }
}
