import AppKit
import SwiftUI
import TPPCore

/// Campo di testo della tavolozza: frecce, Invio ed Esc li gestisce lui, il testo resta nel campo.
struct PaletteField: NSViewRepresentable {
    @Binding var text: String
    let placeholder: String
    let onMove: (Int) -> Void
    let onSubmit: () -> Void
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSTextField {
        let field = NSTextField()
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = NSFont.systemFont(ofSize: 19)
        field.placeholderString = placeholder
        field.delegate = context.coordinator
        DispatchQueue.main.async { field.window?.makeFirstResponder(field) }
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        context.coordinator.parent = self
        if field.stringValue != text { field.stringValue = text }
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: PaletteField
        init(_ parent: PaletteField) { self.parent = parent }

        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSTextField { parent.text = field.stringValue }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
            switch selector {
            case #selector(NSResponder.moveUp(_:)):         parent.onMove(-1); return true
            case #selector(NSResponder.moveDown(_:)):       parent.onMove(+1); return true
            case #selector(NSResponder.insertNewline(_:)):  parent.onSubmit(); return true
            case #selector(NSResponder.cancelOperation(_:)): parent.onCancel(); return true
            default: return false
            }
        }
    }
}

/// ⌘K: tutte le azioni e tutte le connessioni, con ricerca "fuzzy" (le lettere devono comparire in ordine).
struct CommandPalette: View {
    @EnvironmentObject private var model: AppModel
    @State private var query = ""
    @State private var selection = 0
    @State private var items: [PaletteItem] = []

    private var results: [PaletteItem] {
        if query.trimmingCharacters(in: .whitespaces).isEmpty { return Array(items.prefix(60)) }
        return items
            .compactMap { item -> (PaletteItem, Int)? in
                let best = [FuzzyMatcher.score(query: query, in: item.title),
                            FuzzyMatcher.score(query: query, in: item.title + " " + item.subtitle).map { $0 - 6 }]
                    .compactMap { $0 }.max()
                return best.map { (item, $0) }
            }
            .sorted { $0.1 > $1.1 }
            .prefix(60)
            .map { $0.0 }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "command").font(.title3).foregroundStyle(.secondary)
                PaletteField(text: $query, placeholder: "Cerca un'azione o una connessione…",
                             onMove: move, onSubmit: runSelected, onCancel: close)
                    .frame(height: 28)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)

            Divider()

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(Array(results.enumerated()), id: \.element.id) { index, item in
                            PaletteRow(item: item, selected: index == selection)
                                .id(item.id)
                                .onTapGesture { run(item) }
                        }
                        if results.isEmpty {
                            Text("Nessun risultato").foregroundStyle(.secondary).padding(30)
                        }
                    }
                    .padding(8)
                }
                .onChange(of: selection) { newValue in
                    let list = results
                    if list.indices.contains(newValue) { proxy.scrollTo(list[newValue].id) }
                }
            }
        }
        .frame(width: 580, height: 440)
        .onAppear { items = model.paletteItems() }
        .onChange(of: query) { _ in selection = 0 }
    }

    private func move(_ delta: Int) {
        let count = results.count
        guard count > 0 else { return }
        selection = min(max(selection + delta, 0), count - 1)
    }

    private func runSelected() {
        let list = results
        if list.indices.contains(selection) { run(list[selection]) }
    }

    private func run(_ item: PaletteItem) {
        close()
        // Dopo la chiusura del foglio, così l'azione trova la finestra principale libera.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { item.action() }
    }

    private func close() { model.showPalette = false }
}

private struct PaletteRow: View {
    let item: PaletteItem
    let selected: Bool

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: item.symbol)
                .frame(width: 24)
                .foregroundStyle(selected ? Color.white : Color.accentColor)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title).lineLimit(1)
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .font(.caption)
                        .foregroundStyle(selected ? Color.white.opacity(0.8) : Color.secondary)
                        .lineLimit(1)
                }
            }
            Spacer()
        }
        .foregroundStyle(selected ? Color.white : Color.primary)
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(selected ? Color.accentColor : Color.clear, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .contentShape(Rectangle())
    }
}
