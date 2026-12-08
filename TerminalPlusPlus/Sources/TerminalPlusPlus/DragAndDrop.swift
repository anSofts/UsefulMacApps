import AppKit
import SwiftTerm
import TPPCore

// Questo file importa SwiftTerm ma non SwiftUI: niente ambiguità su `Color`.

/// Ciò che è stato trascinato, già tradotto nel testo da scrivere.
struct DropPayload {
    enum Kind { case files, links, text }
    let kind: Kind
    let text: String

    /// Tipi accettati: file e cartelle dal Finder, link dal browser, testo selezionato da qualunque app.
    static let types: [NSPasteboard.PasteboardType] = [.fileURL, .URL, .string]

    static func canRead(_ pasteboard: NSPasteboard) -> Bool {
        pasteboard.availableType(from: types) != nil
    }

    static func read(_ pasteboard: NSPasteboard) -> DropPayload? {
        let fileOptions: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        if let files = pasteboard.readObjects(forClasses: [NSURL.self], options: fileOptions) as? [URL], !files.isEmpty {
            let text = DropText.forPaths(files.map(\.path))
            return text.isEmpty ? nil : DropPayload(kind: .files, text: text)
        }
        if let links = pasteboard.readObjects(forClasses: [NSURL.self], options: nil) as? [URL], !links.isEmpty {
            let text = DropText.forLinks(links.map(\.absoluteString))
            return text.isEmpty ? nil : DropPayload(kind: .links, text: text)
        }
        if let string = pasteboard.string(forType: .string), !string.isEmpty {
            return DropPayload(kind: .text, text: string)
        }
        return nil
    }

    /// L'operazione da mostrare (il "+" verde) tra quelle che la sorgente permette:
    /// se ne proponiamo una che la sorgente non ammette, il drop non arriva mai.
    static func operation(for sender: NSDraggingInfo) -> NSDragOperation {
        let mask = sender.draggingSourceOperationMask
        if mask.contains(.copy) { return .copy }
        if mask.contains(.link) { return .link }
        if mask.contains(.generic) { return .generic }
        return []
    }
}

/// Il terminale di SwiftTerm, che da solo non accetta trascinamenti, con in più la ricezione dei drop.
/// Cosa fare del contenuto lo decide la sessione (`onDrop`).
final class DropTerminalView: TerminalView {
    var onDrop: ((DropPayload) -> Bool)?
    var onDropHover: ((Bool) -> Void)?

    func enableDrops() { registerForDraggedTypes(DropPayload.types) }

    private func accepts(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard onDrop != nil, DropPayload.canRead(sender.draggingPasteboard) else { return [] }
        return DropPayload.operation(for: sender)
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        let operation = accepts(sender)
        onDropHover?(!operation.isEmpty)
        return operation
    }

    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation { accepts(sender) }

    override func draggingExited(_ sender: NSDraggingInfo?) { onDropHover?(false) }

    override func draggingEnded(_ sender: NSDraggingInfo) { onDropHover?(false) }

    override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool { !accepts(sender).isEmpty }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        onDropHover?(false)
        guard let payload = DropPayload.read(sender.draggingPasteboard) else { return false }
        return onDrop?(payload) ?? false
    }
}
