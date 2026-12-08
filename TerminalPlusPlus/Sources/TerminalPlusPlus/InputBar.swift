import AppKit
import SwiftUI
import TPPCore

/// Colori della barra di input, ricavati dal tema del terminale: l'evidenziazione sulla barra
/// ha lo stesso aspetto di quella che la shell fa dentro il terminale.
struct BarPalette {
    let background: NSColor
    let argument: NSColor
    let command: NSColor
    let option: NSColor
    let path: NSColor
    let string: NSColor
    let variable: NSColor
    let number: NSColor
    let op: NSColor
    let redirect: NSColor
    let comment: NSColor

    init(theme: TerminalTheme) {
        let a = theme.ansi.map { NSColor(hex: $0) }
        background = NSColor(hex: theme.background)
        argument = NSColor(hex: theme.foreground)
        command = a[2]
        option = a[3]
        path = a[6]
        string = a[5]
        variable = a[4]
        number = a[14]
        op = a[7]
        redirect = a[4]
        comment = a[8]
    }
}

/// NSTextView che intercetta i tasti di controllo tipici del terminale (Ctrl-C, Ctrl-D, Ctrl-Z, Ctrl-L).
final class BarTextView: NSTextView {
    var sessionID: UUID?
    var onControl: ((UInt8) -> Void)?
    /// File e link trascinati sulla barra: li gestisce la sessione (percorsi protetti, al cursore).
    var onDrop: ((DropPayload) -> Bool)?

    // MARK: Trascinamento
    // Il testo semplice lo gestisce NSTextView da sola (lo inserisce dove lo lasci).
    // File e link invece diventerebbero un percorso senza apici: li prendiamo noi.

    private static let ownTypes: [NSPasteboard.PasteboardType] = [.fileURL, .URL]

    override var acceptableDragTypes: [NSPasteboard.PasteboardType] {
        var types = super.acceptableDragTypes
        for type in Self.ownTypes where !types.contains(type) { types.append(type) }
        return types
    }

    private func isOwnDrop(_ sender: NSDraggingInfo) -> Bool {
        onDrop != nil && sender.draggingPasteboard.availableType(from: Self.ownTypes) != nil
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        isOwnDrop(sender) ? DropPayload.operation(for: sender) : super.draggingEntered(sender)
    }

    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        isOwnDrop(sender) ? DropPayload.operation(for: sender) : super.draggingUpdated(sender)
    }

    override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool {
        isOwnDrop(sender) ? true : super.prepareForDragOperation(sender)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        guard isOwnDrop(sender) else { return super.performDragOperation(sender) }
        guard let payload = DropPayload.read(sender.draggingPasteboard) else { return false }
        return onDrop?(payload) ?? false
    }

    /// Inserisce al cursore, con uno spazio davanti se il cursore è attaccato a una parola.
    /// Passa da insertText: annulla (⌘Z) ed evidenziazione funzionano come per il testo digitato.
    func insertDropped(_ text: String) {
        guard isEditable, !text.isEmpty else { return }
        let range = selectedRange()
        let content = string as NSString
        var previous: Character?
        if range.location > 0, range.location <= content.length {
            let charRange = content.rangeOfComposedCharacterSequence(at: range.location - 1)
            previous = Character(content.substring(with: charRange))
        }
        let insert = (DropText.needsLeadingSpace(before: previous) ? " " : "") + text
        insertText(insert, replacementRange: range)
        window?.makeFirstResponder(self)
    }

    override func keyDown(with event: NSEvent) {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        if flags == .control, let key = event.charactersIgnoringModifiers?.lowercased() {
            switch key {
            case "c": onControl?(0x03); return
            case "z": onControl?(0x1A); return
            case "l": onControl?(0x0C); return
            case "d" where string.isEmpty: onControl?(0x04); return
            default: break
            }
        }
        super.keyDown(with: event)
    }
}

/// La barra di input: una riga (o più) con evidenziazione in tempo reale di comandi, opzioni e argomenti.
/// Invio spedisce, Opzione-Invio va a capo, Tab chiede il completamento alla shell remota,
/// Freccia su/giù scorrono la cronologia, Esc svuota.
struct HighlightedInput: NSViewRepresentable {
    let session: Session
    let theme: TerminalTheme
    let fontSize: CGFloat
    let history: [String]
    let isFocused: Bool
    @Binding var height: CGFloat

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.drawsBackground = false
        scroll.hasVerticalScroller = false
        scroll.hasHorizontalScroller = false
        scroll.borderType = .noBorder

        let textView = BarTextView()
        textView.sessionID = session.id
        textView.isRichText = false
        textView.allowsUndo = true
        textView.drawsBackground = false
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isAutomaticLinkDetectionEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.smartInsertDeleteEnabled = false
        textView.textContainerInset = NSSize(width: 0, height: 4)
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.autoresizingMask = [.width]
        textView.textContainer?.widthTracksTextView = true
        textView.delegate = context.coordinator
        let coordinator = context.coordinator
        textView.onDrop = { [weak session] payload in session?.acceptDrop(payload) ?? false }
        textView.onControl = { [weak session, weak coordinator] byte in
            guard let session else { return }
            session.sendControl(byte)
            if byte == 0x03 { coordinator?.clear() }
        }
        scroll.documentView = textView

        context.coordinator.textView = textView
        context.coordinator.lastInsertionID = session.barInsertion?.id   // una vista ricreata non reinserisce il vecchio drop
        context.coordinator.refreshAppearance()
        if isFocused {
            DispatchQueue.main.async { textView.window?.makeFirstResponder(textView) }
        }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let coordinator = context.coordinator
        coordinator.parent = self
        coordinator.refreshAppearance()
        guard let textView = coordinator.textView else { return }
        textView.isEditable = !session.barHandedOff
        if let insertion = session.barInsertion, insertion.id != coordinator.lastInsertionID {
            coordinator.lastInsertionID = insertion.id
            DispatchQueue.main.async { [weak textView] in textView?.insertDropped(insertion.text) }
        }
        if coordinator.lastFocusToken != session.focusBarToken {
            let firstTime = coordinator.lastFocusToken == nil
            coordinator.lastFocusToken = session.focusBarToken
            if !firstTime {
                DispatchQueue.main.async { textView.window?.makeFirstResponder(textView) }
            }
        }
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: HighlightedInput
        weak var textView: BarTextView?
        var lastFocusToken: UUID?
        var lastInsertionID: UUID?
        private var historyIndex: Int?
        private var draft = ""
        private var appliedTheme: String?
        private var appliedSize: CGFloat = 0
        private var palette: BarPalette

        init(_ parent: HighlightedInput) {
            self.parent = parent
            self.palette = BarPalette(theme: parent.theme)
        }

        // MARK: Aspetto

        private var font: NSFont { NSFont.monospacedSystemFont(ofSize: parent.fontSize, weight: .regular) }
        private var boldFont: NSFont { NSFont.monospacedSystemFont(ofSize: parent.fontSize, weight: .semibold) }

        func refreshAppearance() {
            guard let textView else { return }
            if appliedTheme != parent.theme.id || appliedSize != parent.fontSize {
                appliedTheme = parent.theme.id
                appliedSize = parent.fontSize
                palette = BarPalette(theme: parent.theme)
                textView.font = font
                textView.insertionPointColor = palette.argument
                textView.typingAttributes = [.font: font, .foregroundColor: palette.argument]
                rehighlight()
                updateHeight()
            }
        }

        private func attributes(for role: TokenRole) -> [NSAttributedString.Key: Any] {
            switch role {
            case .command:  return [.foregroundColor: palette.command, .font: boldFont]
            case .option:   return [.foregroundColor: palette.option]
            case .argument: return [.foregroundColor: palette.argument]
            case .path:     return [.foregroundColor: palette.path, .underlineStyle: NSUnderlineStyle.single.rawValue]
            case .string:   return [.foregroundColor: palette.string]
            case .variable: return [.foregroundColor: palette.variable]
            case .number:   return [.foregroundColor: palette.number]
            case .op:       return [.foregroundColor: palette.op]
            case .redirect: return [.foregroundColor: palette.redirect, .font: boldFont]
            case .comment:  return [.foregroundColor: palette.comment]
            }
        }

        func rehighlight() {
            guard let textView, let storage = textView.textStorage, !textView.hasMarkedText() else { return }
            let full = NSRange(location: 0, length: storage.length)
            storage.beginEditing()
            storage.setAttributes([.font: font, .foregroundColor: palette.argument], range: full)
            for span in ShellLexer.tokenize(storage.string) {
                let range = NSRange(location: span.start, length: span.length)
                guard NSMaxRange(range) <= storage.length else { continue }
                storage.addAttributes(attributes(for: span.role), range: range)
            }
            storage.endEditing()
        }

        func updateHeight() {
            guard let textView, let layout = textView.layoutManager, let container = textView.textContainer else { return }
            layout.ensureLayout(for: container)
            let needed = layout.usedRect(for: container).height + textView.textContainerInset.height * 2
            let clamped = min(max(needed, 28), 120)
            if abs(parent.height - clamped) > 0.5 {
                let binding = parent.$height
                DispatchQueue.main.async { binding.wrappedValue = clamped }
            }
        }

        // MARK: Testo e comandi

        func textDidChange(_ notification: Notification) {
            rehighlight()
            updateHeight()
        }

        func clear() { setText("") ; historyIndex = nil }

        private func setText(_ text: String) {
            guard let textView else { return }
            textView.string = text
            textView.setSelectedRange(NSRange(location: (text as NSString).length, length: 0))
            rehighlight()
            updateHeight()
        }

        func textView(_ textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            switch commandSelector {
            case #selector(NSResponder.insertNewline(_:)):
                if NSApp.currentEvent?.modifierFlags.contains(.option) == true {
                    textView.insertNewlineIgnoringFieldEditor(nil)
                } else {
                    parent.session.sendLine(textView.string)
                    clear()
                }
                return true
            case #selector(NSResponder.insertTab(_:)):
                parent.session.completeWithTab(textView.string)
                clear()
                return true
            case #selector(NSResponder.moveUp(_:)):
                return stepHistory(-1, in: textView)
            case #selector(NSResponder.moveDown(_:)):
                return stepHistory(+1, in: textView)
            case #selector(NSResponder.cancelOperation(_:)):
                clear()
                return true
            default:
                return false
            }
        }

        /// La cronologia si scorre solo quando il cursore è sulla prima (o ultima) riga.
        private func stepHistory(_ direction: Int, in textView: NSTextView) -> Bool {
            let text = textView.string as NSString
            let caret = textView.selectedRange().location
            if direction < 0, text.substring(to: caret).contains("\n") { return false }
            if direction > 0, text.substring(from: caret).contains("\n") { return false }
            let history = parent.history
            guard !history.isEmpty else { return true }

            if direction < 0 {
                if let index = historyIndex {
                    historyIndex = max(0, index - 1)
                } else {
                    draft = textView.string
                    historyIndex = history.count - 1
                }
            } else {
                guard let index = historyIndex else { return true }
                if index + 1 >= history.count {
                    historyIndex = nil
                    setText(draft)
                    return true
                }
                historyIndex = index + 1
            }
            if let index = historyIndex { setText(history[index]) }
            return true
        }
    }
}
