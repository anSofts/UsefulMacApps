import AppKit
import Combine
import SwiftTerm
import TPPCore

enum SessionState: Equatable {
    case starting
    case connected
    case closed(String?)

    var isClosed: Bool { if case .closed = self { return true }; return false }
    var isConnected: Bool { if case .connected = self { return true }; return false }
}

/// Un pannello: un terminale (SwiftTerm) collegato a un trasporto (shell, ssh, telnet, seriale…).
/// Qui vive tutto ciò che è comune a ogni protocollo: eco locale, a capo, registro con orari,
/// barra di input con evidenziazione, copia dei tasti agli altri pannelli (broadcast).
///
/// Tutto gira sul main thread: i trasporti consegnano i dati lì.
final class Session: ObservableObject, Identifiable, TerminalViewDelegate {
    let id = UUID()
    let profile: ConnectionProfile
    let view: DropTerminalView
    private let settings: AppSettings

    @Published private(set) var title: String
    @Published private(set) var state: SessionState = .starting
    @Published private(set) var altScreen = false
    @Published private(set) var inputMode: InputMode
    @Published private(set) var barHandedOff = false
    @Published private(set) var focusBarToken = UUID()
    @Published private(set) var isLogging = false
    @Published private(set) var highlightMissing = false
    @Published private(set) var needsRestartForHighlight = false
    @Published private(set) var logURL: URL?
    /// Qualcosa viene trascinato sopra il terminale: il pannello lo mostra con un bordo.
    @Published private(set) var isDropTarget = false
    /// Testo da inserire nella barra (un file trascinato): la barra lo prende al cursore.
    @Published private(set) var barInsertion: BarInsertion?

    struct BarInsertion: Equatable {
        let id = UUID()
        let text: String
    }

    /// Impostato dalla scheda: riceve i tasti digitati per inoltrarli agli altri pannelli.
    var onUserInput: (([UInt8]) -> Void)?
    /// Impostato dalla scheda: rende questo il pannello attivo (per esempio dopo un drop).
    var onActivate: (() -> Void)?

    private var transport: Transport?
    private var logger: LineLogger?
    private var logHandle: FileHandle?
    private var injectedHighlight = false

    init(profile: ConnectionProfile, settings: AppSettings) {
        self.profile = profile
        self.settings = settings
        self.title = profile.displayName
        self.inputMode = Session.resolveInputMode(profile, settings)
        self.view = DropTerminalView(frame: NSRect(x: 0, y: 0, width: 820, height: 520))
        view.terminalDelegate = self
        view.enableDrops()
        view.onDrop = { [weak self] payload in self?.acceptDrop(payload) ?? false }
        view.onDropHover = { [weak self] hovering in
            guard let self, self.isDropTarget != hovering else { return }
            self.isDropTarget = hovering
        }
        applyTheme(settings.theme)
        applyFont(CGFloat(settings.fontSize))
        applyOptionAsMeta(settings.optionAsMeta)
    }

    deinit {
        transport?.close()
        try? logHandle?.close()
    }

    // MARK: Modalità di input

    private static var userShell: String {
        let shell = ProcessInfo.processInfo.environment["SHELL"] ?? ""
        return shell.isEmpty ? "/bin/zsh" : shell
    }

    private static var userShellIsZsh: Bool { (userShell as NSString).lastPathComponent == "zsh" }

    static func resolveInputMode(_ profile: ConnectionProfile, _ settings: AppSettings) -> InputMode {
        if let mode = profile.inputMode { return mode }
        if profile.kind == .local {
            return (settings.localInlineHighlight && userShellIsZsh) ? .inline : .bar
        }
        return settings.remoteInputMode
    }

    /// La barra si vede solo se è attiva, la sessione è viva e non gira un'app a schermo intero (vim, top…).
    var showsBar: Bool { inputMode == .bar && !altScreen && !state.isClosed }

    func toggleInputMode() {
        inputMode = (inputMode == .bar) ? .inline : .bar
        barHandedOff = false
        // La zsh locale riceve l'evidenziazione solo all'avvio: se è partita senza, serve riavviarla.
        needsRestartForHighlight = profile.kind == .local && inputMode == .inline
            && !injectedHighlight && Session.userShellIsZsh && state.isConnected
        focusPreferred()
    }

    // MARK: Avvio e chiusura

    func startIfNeeded() {
        guard transport == nil, state == .starting else { return }
        launch()
    }

    func reconnect() {
        transport?.close()
        transport = nil
        state = .starting
        needsRestartForHighlight = false
        view.feed(text: "\r\n")
        launch()
        focusPreferred()
    }

    func shutdown() {
        transport?.close()
        transport = nil
        stopLogging()
    }

    private func launch() {
        let t = makeTransport()
        transport = t
        t.onData = { [weak self] slice in self?.received(slice) }
        t.onClose = { [weak self] reason in self?.transportClosed(reason) }
        state = .connected
        if settings.loggingEnabled { startLogging() }
        let terminal = view.getTerminal()
        t.start(cols: terminal.cols, rows: terminal.rows)

        if !profile.startupCommand.isEmpty {
            let command = profile.startupCommand
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                guard let self, self.state.isConnected else { return }
                self.transmit(Array(command.utf8) + [13])
            }
        }
    }

    private func makeTransport() -> Transport {
        let home = NSHomeDirectory()
        switch profile.kind {
        case .local:
            let shell = Session.userShell
            let name = (shell as NSString).lastPathComponent
            var extra: [String: String] = [:]
            injectedHighlight = false
            if inputMode == .inline, name == "zsh", let dir = ZshSupport.install() {
                extra["ZDOTDIR"] = dir.path
                extra["TPP_USER_ZDOTDIR"] = ProcessInfo.processInfo.environment["ZDOTDIR"] ?? home
                injectedHighlight = true
                highlightMissing = !ZshIntegration.isHighlightInstalled(fileExists: FileManager.default.fileExists(atPath:))
            } else {
                highlightMissing = false
            }
            return PTYTransport(executable: shell, args: ["-l"], environment: SessionEnvironment.make(extra: extra),
                                execName: "-\(name)", directory: home)
        case .ssh:
            return PTYTransport(executable: "/usr/bin/ssh", args: profile.sshArguments(),
                                environment: SessionEnvironment.make(), directory: home)
        case .mosh:
            return PTYTransport(executable: "/bin/zsh", args: ["-l", "-c", profile.moshScript()],
                                environment: SessionEnvironment.make(), directory: home)
        case .telnet:
            return NetworkTransport(host: profile.host, port: profile.effectivePort ?? 23, tls: false,
                                    verifyCertificate: true, telnet: TelnetSession(terminalType: "xterm-256color"))
        case .tcp:
            return NetworkTransport(host: profile.host, port: profile.effectivePort ?? 0, tls: false,
                                    verifyCertificate: true, telnet: nil)
        case .tls:
            return NetworkTransport(host: profile.host, port: profile.effectivePort ?? 443, tls: true,
                                    verifyCertificate: profile.tlsVerify, telnet: nil)
        case .serial:
            return SerialTransport(settings: profile.serial)
        }
    }

    // MARK: Flusso in ingresso

    private func received(_ slice: ArraySlice<UInt8>) {
        view.feed(byteArray: slice)
        if let logger {
            for line in logger.append(slice, at: Date()) { writeLog(line) }
        }
        let alternate = view.getTerminal().isCurrentBufferAlternate
        if alternate != altScreen { altScreen = alternate }
    }

    private func transportClosed(_ reason: String?) {
        guard !state.isClosed else { return }
        state = .closed(reason)
        barHandedOff = false
        let text = reason.map { "Sessione terminata: \($0)" } ?? "Sessione terminata"
        view.feed(text: "\r\n\u{1B}[2m[\(text)]\u{1B}[0m\r\n")
        flushLog()
    }

    // MARK: Flusso in uscita

    var localEchoEnabled: Bool {
        if let forced = profile.localEcho { return forced }
        return profile.kind == .telnet && !(transport?.remoteEchoes ?? false)
    }

    /// Spedisce i byte al trasporto applicando a capo ed eco locale.
    func transmit(_ bytes: [UInt8]) {
        guard state.isConnected, let transport, !bytes.isEmpty else { return }
        if localEchoEnabled {
            let echo = LocalEcho.render(bytes[...])
            if !echo.isEmpty { view.feed(byteArray: echo[...]) }
        }
        transport.write(profile.effectiveLineEnding.translate(bytes[...]))
    }

    /// Le risposte automatiche del terminale (posizione del cursore, tipo di terminale…) passano dallo
    /// stesso canale dei tasti, ma NON vanno copiate agli altri pannelli: sporcherebbero le loro righe.
    static func looksLikeTerminalReply(_ b: [UInt8]) -> Bool {
        guard b.count >= 3, b[0] == 0x1B else { return false }
        if b[1] == 0x5D || b[1] == 0x50 { return true }                         // risposte OSC e DCS
        guard b[1] == 0x5B else { return false }
        if b[2] == 0x3F || b[2] == 0x3E || b[2] == 0x3D { return true }          // ESC [ ? > =  (attributi del dispositivo)
        if b == [0x1B, 0x5B, 0x49] || b == [0x1B, 0x5B, 0x4F] { return true }    // focus dentro/fuori
        if let last = b.last, last == 0x52 || last == 0x6E, b.count > 3 {        // ESC [ r ; c R   ESC [ 0 n
            return b.dropFirst(2).dropLast().allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x3B }
        }
        return false
    }

    // MARK: Barra di input

    /// Riga confermata dalla barra: va al trasporto come se fosse stata digitata, seguita da Invio.
    func sendLine(_ text: String) {
        var bytes = Array(text.utf8).map { $0 == 10 ? UInt8(13) : $0 }
        bytes.append(13)
        transmit(bytes)
        onUserInput?(bytes)
        settings.addHistory(text)
    }

    func sendControl(_ byte: UInt8) {
        transmit([byte])
        onUserInput?([byte])
    }

    /// Tab nella barra: la shell remota completa lei. Il testo passa al terminale, che resta in primo piano
    /// finché non si preme Invio (o Ctrl-C); poi la barra riprende il controllo.
    func completeWithTab(_ text: String) {
        var bytes = Array(text.utf8).filter { $0 != 10 }
        bytes.append(9)
        transmit(bytes)
        barHandedOff = true
        focusTerminal()
    }

    func receiveBroadcast(_ bytes: [UInt8]) { transmit(bytes) }

    func sendBreak() {
        guard profile.kind == .serial else { return }
        transport?.sendBreak()
        view.feed(text: "\r\n\u{1B}[2m[BREAK inviato]\u{1B}[0m\r\n")
    }

    // MARK: Trascinamento (drag and drop)

    /// File, link o testo lasciati sul pannello. Con la barra attiva finiscono nella barra, al cursore,
    /// così si vede il comando completo prima di premere Invio; altrimenti vanno al terminale come un incolla.
    @discardableResult
    func acceptDrop(_ payload: DropPayload) -> Bool {
        guard !state.isClosed else { return false }
        onActivate?()
        if showsBar && !barHandedOff {
            barInsertion = BarInsertion(text: payload.text)
            requestBarFocus()
        } else {
            guard state.isConnected else { return false }
            pasteIntoTerminal(payload.text)
            focusTerminal()
        }
        return true
    }

    /// Come ⌘V: se il programma ha chiesto il bracketed paste (zsh, vim, …) il testo arriva racchiuso,
    /// così un testo con più righe non esegue nulla da solo. Passa dalla stessa strada dei tasti:
    /// eco locale, a capo del profilo e copia agli altri pannelli in broadcast.
    private func pasteIntoTerminal(_ text: String) {
        let body = DropText.terminalBytes(text)
        guard !body.isEmpty else { return }
        var bytes: [UInt8] = []
        if view.getTerminal().bracketedPasteMode {
            bytes = [0x1B, 0x5B, 0x32, 0x30, 0x30, 0x7E] + body + [0x1B, 0x5B, 0x32, 0x30, 0x31, 0x7E]   // ESC[200~ … ESC[201~
        } else {
            bytes = body
        }
        send(source: view, data: bytes[...])
    }

    func requestBarFocus() { focusBarToken = UUID() }
    func focusTerminal() { view.window?.makeFirstResponder(view) }
    func focusPreferred() {
        if showsBar && !barHandedOff { requestBarFocus() } else { focusTerminal() }
    }

    func showFindBar() {
        let item = NSMenuItem()
        item.tag = Int(NSFindPanelAction.showFindPanel.rawValue)
        focusTerminal()
        view.performFindPanelAction(item)
    }

    // MARK: Aspetto

    func applyTheme(_ theme: TerminalTheme) {
        let palette = theme.ansi.map { hex -> SwiftTerm.Color in
            let c = TerminalTheme.components(hex)
            return SwiftTerm.Color(red8: UInt16(c.r), green8: UInt16(c.g), blue8: UInt16(c.b))
        }
        view.installColors(palette)
        view.nativeBackgroundColor = NSColor(hex: theme.background)
        view.nativeForegroundColor = NSColor(hex: theme.foreground)
    }

    /// Spento: Option compone i caratteri della tastiera (@ # [ ] { } su layout italiano).
    /// Acceso: Option manda ESC+tasto, come Meta/Alt per readline ed Emacs.
    func applyOptionAsMeta(_ enabled: Bool) {
        view.optionAsMetaKey = enabled
    }

    func applyFont(_ size: CGFloat) {
        view.font = NSFont.monospacedSystemFont(ofSize: size, weight: .regular)
    }

    // MARK: Registro con orari

    func toggleLogging() {
        if isLogging { stopLogging() } else { startLogging() }
    }

    private func startLogging() {
        guard logHandle == nil else { return }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let safeName = String(profile.displayName.map { $0.isLetter || $0.isNumber ? $0 : "-" })
        let url = AppPaths.logsDir.appendingPathComponent("\(safeName)-\(formatter.string(from: Date())).log")
        guard FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              let handle = try? FileHandle(forWritingTo: url) else { return }
        logHandle = handle
        logger = LineLogger()
        logURL = url
        isLogging = true
        writeLog("# Terminal++ — \(profile.displayName) (\(profile.summary)) — registro iniziato \(LineLogger.stamp(Date()))")
    }

    func stopLogging() {
        guard logHandle != nil else { return }
        flushLog()
        try? logHandle?.close()
        logHandle = nil
        logger = nil
        isLogging = false
    }

    private func flushLog() {
        if let line = logger?.flush(at: Date()) { writeLog(line) }
    }

    private func writeLog(_ line: String) {
        logHandle?.write(Data((line + "\n").utf8))
    }

    // MARK: TerminalViewDelegate

    func sizeChanged(source: TerminalView, newCols: Int, newRows: Int) {
        transport?.resize(cols: newCols, rows: newRows)
    }

    func setTerminalTitle(source: TerminalView, title: String) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.title = title.isEmpty ? self.profile.displayName : title
        }
    }

    func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}

    func send(source: TerminalView, data: ArraySlice<UInt8>) {
        let bytes = Array(data)
        let reply = Session.looksLikeTerminalReply(bytes)
        if !reply, barHandedOff, bytes.contains(13) || bytes.contains(3) {
            barHandedOff = false
            requestBarFocus()
        }
        transmit(bytes)
        if !reply { onUserInput?(bytes) }
    }

    func scrolled(source: TerminalView, position: Double) {}

    func requestOpenLink(source: TerminalView, link: String, params: [String: String]) {
        // Solo pagine web: un terminale non deve poter aprire file o app a comando di un programma remoto.
        guard let url = URL(string: link), let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else { return }
        NSWorkspace.shared.open(url)
    }

    func bell(source: TerminalView) { NSSound.beep() }

    func clipboardCopy(source: TerminalView, content: Data) {
        if let text = String(data: content, encoding: .utf8) { Clipboard.copy(text) }
    }

    func clipboardRead(source: TerminalView) -> Data? { nil }      // mai: un programma remoto non legge gli appunti

    func iTermContent(source: TerminalView, content: ArraySlice<UInt8>) {}

    func rangeChanged(source: TerminalView, startY: Int, endY: Int) {}
}
