import Darwin
import Foundation
import TPPCore

/// Elenco delle porte seriali presenti. Si usano i nodi /dev/cu.* ("callout"), quelli giusti per
/// avviare una connessione; i /dev/tty.* aspettano un segnale di portante che le console non danno.
enum SerialPorts {
    static func available() -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []
        return names.filter { $0.hasPrefix("cu.") }.sorted().map { "/dev/" + $0 }
    }
}

/// Porta seriale via termios: 5–8 bit, parità, 1–2 bit di stop, controllo di flusso e qualsiasi velocità.
/// Le velocità non standard usano l'ioctl IOSSIOSPEED di macOS, da applicare DOPO tcsetattr
/// (un tcsetattr successivo la azzererebbe). Se l'adattatore la rifiuta, la sessione lo dice.
final class SerialTransport: Transport {
    var onData: ((ArraySlice<UInt8>) -> Void)?
    var onClose: ((String?) -> Void)?

    private let settings: SerialSettings
    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private let writeQueue = DispatchQueue(label: "terminalplusplus.serial.write")
    private var closed = false

    var supportsBreak: Bool { true }

    init(settings: SerialSettings) {
        self.settings = settings
    }

    // Le macro _IO/_IOW di <sys/ioccom.h> non si importano in Swift: si ricostruiscono qui.
    private static func ioc(_ direction: UInt, _ group: Character, _ number: UInt, _ length: Int) -> UInt {
        direction | ((UInt(length) & 0x1FFF) << 16) | (UInt(group.asciiValue ?? 0) << 8) | number
    }
    private static let ioVoid: UInt = 0x2000_0000
    private static let ioIn: UInt = 0x8000_0000
    private static var exclusiveRequest: UInt { ioc(ioVoid, "t", 13, 0) }                                      // TIOCEXCL
    private static var setSpeedRequest: UInt { ioc(ioIn, "T", 2, MemoryLayout<speed_t>.size) }                 // IOSSIOSPEED
    private static let hardwareFlowControl: tcflag_t = 0x0003_0000                                              // CRTSCTS

    func start(cols: Int, rows: Int) {
        let path = settings.device
        let handle = Darwin.open(path, O_RDWR | O_NOCTTY | O_NONBLOCK)
        guard handle >= 0 else {
            finish("Impossibile aprire \(path): \(String(cString: strerror(errno)))")
            return
        }
        fd = handle
        _ = ioctl(handle, Self.exclusiveRequest)       // uso esclusivo: nessun altro programma può aprirla
        let problem = configure(handle)

        let source = DispatchSource.makeReadSource(fileDescriptor: handle, queue: .main)
        source.setEventHandler { [weak self] in self?.readAvailable() }
        source.setCancelHandler { Darwin.close(handle) }
        source.resume()
        readSource = source

        notice("Aperta \(path) a \(settings.shortDescription)")
        if let problem { notice(problem) }
    }

    /// Restituisce un avviso se qualcosa non è stato possibile; nil se tutto è a posto.
    private func configure(_ handle: Int32) -> String? {
        var t = termios()
        guard tcgetattr(handle, &t) == 0 else { return "Impossibile leggere la configurazione: \(String(cString: strerror(errno)))" }
        cfmakeraw(&t)
        t.c_cflag |= tcflag_t(CLOCAL | CREAD)
        t.c_cflag &= ~tcflag_t(CSIZE)
        switch settings.dataBits {
        case 5:  t.c_cflag |= tcflag_t(CS5)
        case 6:  t.c_cflag |= tcflag_t(CS6)
        case 7:  t.c_cflag |= tcflag_t(CS7)
        default: t.c_cflag |= tcflag_t(CS8)
        }
        switch settings.parity {
        case .none:
            t.c_cflag &= ~tcflag_t(PARENB | PARODD)
        case .even:
            t.c_cflag |= tcflag_t(PARENB)
            t.c_cflag &= ~tcflag_t(PARODD)
        case .odd:
            t.c_cflag |= tcflag_t(PARENB | PARODD)
        }
        if settings.stopBits == 2 { t.c_cflag |= tcflag_t(CSTOPB) } else { t.c_cflag &= ~tcflag_t(CSTOPB) }

        t.c_cflag &= ~Self.hardwareFlowControl
        t.c_iflag &= ~tcflag_t(IXON | IXOFF | IXANY)
        switch settings.flow {
        case .hardware: t.c_cflag |= Self.hardwareFlowControl
        case .software: t.c_iflag |= tcflag_t(IXON | IXOFF)
        case .none:     break
        }

        let standard = settings.isStandardBaud
        _ = cfsetspeed(&t, standard ? speed_t(settings.baud) : speed_t(9600))
        guard tcsetattr(handle, TCSANOW, &t) == 0 else {
            return "Impossibile applicare i parametri: \(String(cString: strerror(errno)))"
        }
        if !standard {
            var speed = speed_t(settings.baud)
            if ioctl(handle, Self.setSpeedRequest, &speed) == -1 {
                return "Velocità \(settings.baud) non accettata da questo adattatore (\(String(cString: strerror(errno)))): resta a 9600."
            }
        }
        tcflush(handle, TCIOFLUSH)
        return nil
    }

    private func readAvailable() {
        guard fd >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let count = Darwin.read(fd, &buffer, buffer.count)
        if count > 0 {
            onData?(buffer[0..<count])
        } else if count == 0 {
            finish("Porta chiusa")
        } else if errno != EAGAIN && errno != EINTR {
            finish("Dispositivo scollegato (\(String(cString: strerror(errno))))")
        }
    }

    func write(_ bytes: [UInt8]) {
        let handle = fd
        guard handle >= 0, !bytes.isEmpty else { return }
        writeQueue.async {
            var offset = 0
            var stalls = 0
            while offset < bytes.count, stalls < 200 {
                let written = bytes.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.write(handle, base + offset, bytes.count - offset)
                }
                if written > 0 {
                    offset += written
                    stalls = 0
                } else if written < 0, errno == EAGAIN || errno == EINTR {
                    stalls += 1
                    var wait = pollfd(fd: handle, events: Int16(POLLOUT), revents: 0)
                    _ = poll(&wait, 1, 50)
                } else {
                    break
                }
            }
        }
    }

    func resize(cols: Int, rows: Int) {}      // una seriale non conosce le dimensioni della finestra

    /// Segnale di BREAK (circa 0,4 s): serve per entrare in ROMMON o nel menu di boot di molti apparati.
    func sendBreak() {
        guard fd >= 0 else { return }
        tcsendbreak(fd, 0)
    }

    func close() {
        closed = true
        readSource?.cancel()
        readSource = nil
        fd = -1
    }

    private func finish(_ reason: String?) {
        guard !closed else { return }
        closed = true
        readSource?.cancel()
        readSource = nil
        fd = -1
        onClose?(reason)
    }
}
