import Foundation

/// Motore di scansione. `run` è bloccante: va chiamato da un thread in background.
///
/// Fase 1 — per ogni indirizzo, in parallelo: ping ICMP + connect TCP sulle porte comuni.
///          Un host è "vivo" se risponde al ping OPPURE a una qualunque porta (anche con RST),
///          così troviamo anche i PC Windows con il firewall che blocca il ping.
/// Fase 2 — lettura della tabella ARP: aggiunge i MAC e gli host che hanno risposto
///          solo all'ARP (dispositivi molto chiusi), poi risolve i nomi di questi ultimi.
public final class NetworkScanner: @unchecked Sendable {
    public struct Options: Sendable {
        public var ports: [UInt16] = KnownPorts.defaults
        public var pingTimeoutMs = 700
        public var tcpTimeout: TimeInterval = 0.7
        public var nameTimeout: TimeInterval = 0.6
        public var concurrency = 48
        public var resolveNames = true
        public init() {}
    }

    private let queue = OperationQueue()
    private let stateLock = NSLock()
    private var cancelled = false

    public init() {
        queue.name = "netScanner.scan"
        queue.qualityOfService = .userInitiated
    }

    public var isCancelled: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return cancelled
    }

    public func cancel() {
        stateLock.lock(); cancelled = true; stateLock.unlock()
        queue.cancelAllOperations()
    }

    @discardableResult
    public func run(targets: [IPv4],
                    localInterfaces: [NetworkInterface],
                    options: Options = Options(),
                    onHost: @escaping (HostResult) -> Void,
                    onProgress: @escaping (_ done: Int, _ total: Int) -> Void) -> [HostResult] {
        ResourceLimits.raiseOpenFiles()
        queue.maxConcurrentOperationCount = max(1, options.concurrency)

        let resultsLock = NSLock()
        var results: [UInt32: HostResult] = [:]
        var completed = 0
        let total = targets.count
        let local = Dictionary(localInterfaces.map { ($0.address.raw, $0) }, uniquingKeysWith: { first, _ in first })

        func store(_ host: HostResult) {
            resultsLock.lock(); results[host.ip.raw] = host; resultsLock.unlock()
            onHost(host)
        }

        // Fase 1
        for ip in targets {
            queue.addOperation { [weak self] in
                guard let self, !self.isCancelled else { return }
                var host = HostResult(ip: ip)
                var alive = false

                if let iface = local[ip.raw] {
                    host.isSelf = true
                    host.mac = iface.mac
                    host.latencyMs = 0
                    host.mdnsName = Host.current().localizedName
                    alive = true
                } else if let latency = Ping.once(ip, timeoutMs: options.pingTimeoutMs) {
                    host.latencyMs = latency
                    host.respondedToPing = true
                    alive = true
                }

                if !self.isCancelled {
                    let tcp = TCPProbe.probe(ip, ports: options.ports, timeout: options.tcpTimeout)
                    host.openPorts = tcp.openPorts
                    alive = alive || tcp.hostResponded
                }

                resultsLock.lock(); completed += 1; let done = completed; resultsLock.unlock()
                onProgress(done, total)

                guard alive, !self.isCancelled else { return }
                if options.resolveNames { Self.resolveNames(&host, options: options) }
                Self.applyVendor(&host)
                store(host)
            }
        }
        queue.waitUntilAllOperationsAreFinished()

        // Fase 2
        if !isCancelled {
            let wanted = Set(targets.map(\.raw))
            for entry in ARPTable.read() where wanted.contains(entry.ip.raw) {
                resultsLock.lock(); let existing = results[entry.ip.raw]; resultsLock.unlock()
                if var host = existing {
                    host.mac = entry.mac          // il MAC da ARP è più affidabile di quello NetBIOS
                    host.seenInARP = true
                    Self.applyVendor(&host)
                    store(host)
                } else {
                    queue.addOperation { [weak self] in
                        guard let self, !self.isCancelled else { return }
                        var host = HostResult(ip: entry.ip)
                        host.mac = entry.mac
                        host.seenInARP = true
                        if options.resolveNames { Self.resolveNames(&host, options: options) }
                        Self.applyVendor(&host)
                        store(host)
                    }
                }
            }
            queue.waitUntilAllOperationsAreFinished()
        }

        resultsLock.lock(); defer { resultsLock.unlock() }
        return results.values.sorted { $0.ip < $1.ip }
    }

    static func resolveNames(_ host: inout HostResult, options: Options) {
        if !host.isSelf, let netbios = NetBIOS.query(host.ip, timeout: options.nameTimeout) {
            host.netbiosName = netbios.name
            host.workgroup = netbios.workgroup
            if host.mac == nil { host.mac = netbios.mac }
        }
        if host.mdnsName == nil {
            host.mdnsName = MDNS.reverseLookup(host.ip, timeout: options.nameTimeout)
        }
        host.dnsName = ReverseDNS.lookup(host.ip)
    }

    static func applyVendor(_ host: inout HostResult) {
        host.vendor = OUIDatabase.shared.label(for: host.mac)
    }
}
