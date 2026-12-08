import Foundation

/// Raccoglitore thread-safe per i risultati di lavori paralleli (concurrentPerform).
final class LockedArray<Element>: @unchecked Sendable {
    private var items: [Element] = []
    private let lock = NSLock()

    func append(_ item: Element) {
        lock.lock(); items.append(item); lock.unlock()
    }

    var all: [Element] {
        lock.lock(); defer { lock.unlock() }
        return items
    }
}

/// Esegue un lavoro bloccante (DNS, socket, processi) fuori dal main thread, in modo asincrono.
func runBlocking<T>(_ work: @escaping () -> T) async -> T {
    await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(returning: work())
        }
    }
}

/// Elimina i duplicati mantenendo l'ordine.
func uniqued(_ values: [String]) -> [String] {
    var seen = Set<String>()
    return values.filter { !$0.isEmpty && seen.insert($0).inserted }
}
