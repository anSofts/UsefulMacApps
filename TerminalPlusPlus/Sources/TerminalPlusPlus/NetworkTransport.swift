import Foundation
import Network
import Security
import TPPCore

/// Socket TCP, con TLS facoltativo e, se richiesto, il protocollo Telnet (negoziazione delle opzioni).
final class NetworkTransport: Transport {
    var onData: ((ArraySlice<UInt8>) -> Void)?
    var onClose: ((String?) -> Void)?

    private let host: String
    private let port: Int
    private let useTLS: Bool
    private let verifyCertificate: Bool
    private let telnet: TelnetSession?

    private var connection: NWConnection?
    private var ready = false
    private var closed = false
    private var timeout: DispatchWorkItem?
    private var announcedWaiting = false

    var remoteEchoes: Bool { telnet?.remoteEchoes ?? false }

    init(host: String, port: Int, tls: Bool, verifyCertificate: Bool, telnet: TelnetSession?) {
        self.host = host
        self.port = port
        self.useTLS = tls
        self.verifyCertificate = verifyCertificate
        self.telnet = telnet
    }

    func start(cols: Int, rows: Int) {
        telnet?.cols = cols
        telnet?.rows = rows
        guard (1...65535).contains(port), let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            finish("Porta non valida: \(port)")
            return
        }

        let parameters: NWParameters
        if useTLS {
            let tls = NWProtocolTLS.Options()
            let options = tls.securityProtocolOptions
            sec_protocol_options_set_tls_server_name(options, host)
            if !verifyCertificate {
                sec_protocol_options_set_verify_block(options, { _, _, complete in complete(true) }, DispatchQueue.main)
            }
            parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            parameters = .tcp
        }

        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
        connection = conn
        notice("Connessione a \(host):\(port)\(useTLS ? " (TLS)" : "")…")
        conn.stateUpdateHandler = { [weak self] state in self?.stateChanged(state) }
        conn.start(queue: .main)

        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.ready else { return }
            self.finish("Nessuna risposta da \(self.host):\(self.port) entro 20 secondi")
        }
        timeout = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 20, execute: work)
    }

    private func stateChanged(_ state: NWConnection.State) {
        guard !closed else { return }
        switch state {
        case .ready:
            ready = true
            timeout?.cancel()
            var text = "Connesso a \(host):\(port)"
            if useTLS, !verifyCertificate { text += " — certificato NON verificato" }
            notice(text)
            receiveLoop()
        case .waiting(let error):
            if !announcedWaiting {
                announcedWaiting = true
                notice("In attesa della rete: \(error.localizedDescription)")
            }
        case .failed(let error):
            finish("Connessione fallita: \(error.localizedDescription)")
        default:
            break
        }
    }

    private func receiveLoop() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty { self.deliver([UInt8](data)) }
            if let error {
                self.finish("Errore di rete: \(error.localizedDescription)")
                return
            }
            if isComplete {
                self.finish("Connessione chiusa dal server")
                return
            }
            self.receiveLoop()
        }
    }

    private func deliver(_ bytes: [UInt8]) {
        guard let telnet else {
            onData?(bytes[...])
            return
        }
        let result = telnet.receive(bytes)
        if !result.data.isEmpty { onData?(result.data[...]) }
        if !result.reply.isEmpty { rawSend(result.reply) }
    }

    func write(_ bytes: [UInt8]) {
        guard !bytes.isEmpty, ready else { return }
        rawSend(telnet != nil ? TelnetSession.escape(bytes) : bytes)
    }

    private func rawSend(_ bytes: [UInt8]) {
        connection?.send(content: Data(bytes), completion: .contentProcessed({ _ in }))
    }

    func resize(cols: Int, rows: Int) {
        guard let telnet else { return }
        telnet.cols = cols
        telnet.rows = rows
        let message = telnet.windowSizeMessage()
        if ready, !message.isEmpty { rawSend(message) }
    }

    func close() {
        closed = true
        timeout?.cancel()
        connection?.cancel()
        connection = nil
    }

    private func finish(_ reason: String?) {
        guard !closed else { return }
        closed = true
        timeout?.cancel()
        connection?.cancel()
        connection = nil
        onClose?(reason)
    }
}
