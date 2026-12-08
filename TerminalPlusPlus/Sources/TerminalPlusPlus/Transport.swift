import Foundation
import SwiftTerm
import TPPCore

/// Un "trasporto" è il modo in cui i byte arrivano al terminale e ne ripartono: un processo su
/// pseudo-terminale (shell, ssh, mosh), un socket (Telnet, TCP, TLS) o una porta seriale.
/// Aggiungere un protocollo vuol dire scrivere un nuovo trasporto: la sessione non cambia.
///
/// Tutte le callback arrivano sul main thread.
protocol Transport: AnyObject {
    var onData: ((ArraySlice<UInt8>) -> Void)? { get set }
    /// Chiamata una sola volta, quando il collegamento finisce. `reason` è nil per una chiusura normale.
    var onClose: ((String?) -> Void)? { get set }
    /// Il lato remoto si occupa dell'eco dei caratteri digitati.
    var remoteEchoes: Bool { get }
    var supportsBreak: Bool { get }

    func start(cols: Int, rows: Int)
    func write(_ bytes: [UInt8])
    func resize(cols: Int, rows: Int)
    func sendBreak()
    func close()
}

extension Transport {
    var remoteEchoes: Bool { false }
    var supportsBreak: Bool { false }
    func sendBreak() {}

    /// Una riga informativa, in grigio, dentro il terminale (es. "Connesso a host:porta").
    func notice(_ text: String) {
        onData?(Array("\r\n\u{1B}[2m[\(text)]\u{1B}[0m\r\n".utf8)[...])
    }
}

/// Processo locale su pseudo-terminale: shell di login, ssh, mosh.
final class PTYTransport: Transport, LocalProcessDelegate {
    var onData: ((ArraySlice<UInt8>) -> Void)?
    var onClose: ((String?) -> Void)?

    private let executable: String
    private let args: [String]
    private let environment: [String]
    private let execName: String?
    private let directory: String?
    private var process: LocalProcess?
    private var cols = 80
    private var rows = 24
    private var finished = false

    init(executable: String, args: [String], environment: [String], execName: String? = nil, directory: String? = nil) {
        self.executable = executable
        self.args = args
        self.environment = environment
        self.execName = execName
        self.directory = directory
    }

    func start(cols: Int, rows: Int) {
        self.cols = cols
        self.rows = rows
        let p = LocalProcess(delegate: self)
        process = p
        p.startProcess(executable: executable, args: args, environment: environment,
                       execName: execName, currentDirectory: directory)
    }

    func write(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        process?.send(data: bytes[...])
    }

    func resize(cols: Int, rows: Int) {
        self.cols = cols
        self.rows = rows
        guard let p = process, p.childfd >= 0 else { return }
        var size = winsize(ws_row: UInt16(clamping: rows), ws_col: UInt16(clamping: cols), ws_xpixel: 0, ws_ypixel: 0)
        _ = PseudoTerminalHelpers.setWinSize(masterPtyDescriptor: p.childfd, windowSize: &size)
    }

    func close() {
        finished = true
        process?.terminate()
    }

    // MARK: LocalProcessDelegate

    func processTerminated(_ source: LocalProcess, exitCode: Int32?) {
        guard !finished else { return }
        finished = true
        if let code = exitCode, code != 0 {
            onClose?("codice di uscita \(code)")
        } else {
            onClose?(nil)
        }
    }

    func dataReceived(slice: ArraySlice<UInt8>) {
        onData?(slice)
    }

    func getWindowSize() -> winsize {
        winsize(ws_row: UInt16(clamping: rows), ws_col: UInt16(clamping: cols), ws_xpixel: 0, ws_ypixel: 0)
    }
}
