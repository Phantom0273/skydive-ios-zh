#if canImport(Network)
import Darwin
import Foundation
import Network
import Security

public enum TrojanBridgeError: Error, LocalizedError, Sendable, Equatable {
    case emptyNodePool
    case listenerFailed(String)
    case handshakeTimedOut
    case connectionFailed(String)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .emptyNodePool:
            "No valid Trojan node is configured."
        case .listenerFailed(let detail):
            "Local SOCKS5 listener failed: \(detail)"
        case .handshakeTimedOut:
            "Connection to the Trojan server timed out."
        case .connectionFailed(let detail):
            "Trojan connection failed: \(detail)"
        case .invalidResponse:
            "The Trojan server closed or rejected the connection."
        }
    }
}

/// Local loopback SOCKS5 (CONNECT + UDP ASSOCIATE) server bridging to a pool of pure-TLS Trojan nodes
/// with automatic health tracking, connection-level failover, and zero-downtime manual node switching.
public final class TrojanSocks5Bridge: @unchecked Sendable {
    private struct NodeHealth {
        var consecutiveFailures: Int = 0
        var cooldownUntil: ContinuousClock.Instant?
    }

    fileprivate let queue = DispatchQueue(label: "dev.celluse.trojan-socks5-bridge")
    fileprivate let tlsVerifyQueue = DispatchQueue(label: "dev.celluse.trojan-tls-verify")

    private var pool: TrojanPoolConfiguration
    private var nodes: [TrojanConfiguration]
    private var health: [String: NodeHealth] = [:]
    fileprivate var resolvedHosts: [String: String]
    private var activeIndex: Int = 0
    private var failoverCount: Int = 0

    private var listener: NWListener?
    fileprivate var sessions: [UUID: Socks5ClientSession] = [:]
    fileprivate var stopped = false

    fileprivate let handshakeTimeoutSeconds: Double
    fileprivate let firstByteTimeoutSeconds: Double
    private let cooldownDuration: Duration

    public init(
        pool: TrojanPoolConfiguration,
        resolvedHosts: [String: String] = [:],
        handshakeTimeoutSeconds: Double = 4.5,
        firstByteTimeoutSeconds: Double = 6.0,
        cooldownSeconds: Double = 30.0
    ) {
        self.pool = pool
        self.nodes = pool.orderedNodes
        self.resolvedHosts = resolvedHosts
        self.handshakeTimeoutSeconds = handshakeTimeoutSeconds
        self.firstByteTimeoutSeconds = firstByteTimeoutSeconds
        self.cooldownDuration = .milliseconds(Int64(cooldownSeconds * 1000))
    }

    // MARK: - Pre-Tunnel DNS Resolution (Anti-Loop)

    /// Resolves all unique node hosts to IPv4 literals using system DNS before TUN default route takes effect.
    public static func resolveIPv4Hosts(_ nodes: [TrojanConfiguration]) -> [String: String] {
        var map: [String: String] = [:]
        for node in nodes {
            let host = node.host.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty, map[host] == nil else { continue }
            if let ip = resolveSingleIPv4(host) {
                map[host] = ip
            }
        }
        return map
    }

    public static func resolveSingleIPv4(_ host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if TunnelConfiguration.octets(trimmed) != nil {
            return trimmed
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(trimmed, nil, &hints, &res) == 0, let first = res else {
            return nil
        }
        defer { freeaddrinfo(res) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            if info.pointee.ai_family == AF_INET, let addrPtr = info.pointee.ai_addr {
                let sin = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var inAddr = sin.sin_addr
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &inAddr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    return String(decoding: bytes, as: UTF8.self)
                }
            }
            cur = info.pointee.ai_next
        }
        return nil
    }

    // MARK: - Lifecycle

    public func start(completion: @escaping @Sendable (Result<UInt16, Error>) -> Void) {
        queue.async {
            guard !self.nodes.isEmpty else {
                completion(.failure(TrojanBridgeError.emptyNodePool))
                return
            }
            do {
                let tcp = NWProtocolTCP.Options()
                tcp.noDelay = true
                let params = NWParameters(tls: nil, tcp: tcp)
                params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
                let listener = try NWListener(using: params)
                self.listener = listener
                let gate = ListenerStartGate(listener: listener, completion: completion)

                listener.stateUpdateHandler = { state in
                    gate.handle(state)
                }
                listener.newConnectionHandler = { [weak self] connection in
                    self?.acceptClientOnQueue(connection)
                }
                listener.start(queue: self.queue)
            } catch {
                completion(.failure(error))
            }
        }
    }

    public func start() async throws -> UInt16 {
        try await withCheckedThrowingContinuation { continuation in
            start { result in
                continuation.resume(with: result)
            }
        }
    }

    public func stop() {
        queue.async {
            guard !self.stopped else { return }
            self.stopped = true
            self.listener?.cancel()
            self.listener = nil
            let active = Array(self.sessions.values)
            self.sessions.removeAll()
            for session in active {
                session.close()
            }
        }
    }

    // MARK: - Live Status & Hot Node Switching

    public func handleCommand(_ data: Data, completion: @escaping @Sendable (Data?) -> Void) {
        queue.async {
            guard let command = try? JSONDecoder().decode(TrojanTunnelCommand.self, from: data) else {
                completion(nil)
                return
            }
            switch command.action {
            case .status:
                break
            case .selectNode:
                if let nodeID = command.nodeID,
                   let idx = self.nodes.firstIndex(where: { $0.id == nodeID }) {
                    self.activeIndex = idx
                    self.pool.defaultNodeID = nodeID
                    self.health.removeAll()
                }
            case .updatePool:
                if let newPool = command.pool {
                    let valid = newPool.orderedNodes
                    if !valid.isEmpty {
                        for node in valid where self.resolvedHosts[node.host] == nil {
                            if let ip = Self.resolveSingleIPv4(node.host) {
                                self.resolvedHosts[node.host] = ip
                            }
                        }
                        self.pool = newPool
                        self.nodes = valid
                        self.activeIndex = 0
                        self.health.removeAll()
                    }
                }
            }
            let status = self.currentStatusOnQueue()
            completion(try? JSONEncoder().encode(status))
        }
    }

    public func currentStatus() async -> TrojanTunnelStatus {
        await withCheckedContinuation { continuation in
            queue.async {
                continuation.resume(returning: self.currentStatusOnQueue())
            }
        }
    }

    private func currentStatusOnQueue() -> TrojanTunnelStatus {
        let active = nodes.indices.contains(activeIndex) ? nodes[activeIndex] : nodes.first
        let defaultID = pool.defaultNodeID ?? nodes.first?.id
        return TrojanTunnelStatus(
            activeNodeID: active?.id,
            activeNodeName: active?.displayName,
            defaultNodeID: defaultID,
            failoverCount: failoverCount,
            autoSwitched: active?.id != nil && defaultID != nil && active?.id != defaultID
        )
    }

    // MARK: - Candidate Ordering & Health Feedback (Confined to `queue`)

    fileprivate func candidateNodeOrderOnQueue() -> [TrojanConfiguration] {
        guard !nodes.isEmpty else { return [] }
        if !nodes.indices.contains(activeIndex) { activeIndex = 0 }
        guard pool.autoFailover, nodes.count > 1 else {
            return [nodes[activeIndex]]
        }

        let now = ContinuousClock.now
        var healthy: [TrojanConfiguration] = []
        var cooling: [TrojanConfiguration] = []
        for offset in 0..<nodes.count {
            let idx = (activeIndex + offset) % nodes.count
            let node = nodes[idx]
            if let until = health[node.id]?.cooldownUntil, now < until {
                cooling.append(node)
            } else {
                healthy.append(node)
            }
        }
        return healthy + cooling
    }

    fileprivate func recordHandshakeSuccessOnQueue(chosenNode: TrojanConfiguration, failedBeforeSuccess: Bool) {
        health[chosenNode.id] = NodeHealth()
        if let idx = nodes.firstIndex(where: { $0.id == chosenNode.id }),
           idx != activeIndex,
           failedBeforeSuccess,
           pool.autoFailover {
            activeIndex = idx
            failoverCount += 1
        }
    }

    fileprivate func recordHandshakeFailureOnQueue(node: TrojanConfiguration) {
        var entry = health[node.id] ?? NodeHealth()
        entry.consecutiveFailures += 1
        entry.cooldownUntil = ContinuousClock.now.advanced(by: cooldownDuration)
        health[node.id] = entry
        advanceActiveIfFailedOnQueue(failedNodeID: node.id, threshold: 1)
    }

    fileprivate func recordTrafficSuccessOnQueue(node: TrojanConfiguration) {
        health[node.id] = NodeHealth()
    }

    fileprivate func recordTrafficFailureOnQueue(node: TrojanConfiguration) {
        var entry = health[node.id] ?? NodeHealth()
        entry.consecutiveFailures += 1
        if entry.consecutiveFailures >= 2 {
            entry.cooldownUntil = ContinuousClock.now.advanced(by: cooldownDuration)
        }
        health[node.id] = entry
        advanceActiveIfFailedOnQueue(failedNodeID: node.id, threshold: 2)
    }

    private func advanceActiveIfFailedOnQueue(failedNodeID: String, threshold: Int) {
        guard pool.autoFailover, nodes.count > 1 else { return }
        guard nodes.indices.contains(activeIndex),
              nodes[activeIndex].id == failedNodeID,
              (health[failedNodeID]?.consecutiveFailures ?? 0) >= threshold else {
            return
        }
        let now = ContinuousClock.now
        for offset in 1..<nodes.count {
            let candidateIdx = (activeIndex + offset) % nodes.count
            let candidateID = nodes[candidateIdx].id
            if let until = health[candidateID]?.cooldownUntil, now < until {
                continue
            }
            activeIndex = candidateIdx
            failoverCount += 1
            return
        }
        activeIndex = (activeIndex + 1) % nodes.count
        failoverCount += 1
    }

    fileprivate func makeTLSParameters(for node: TrojanConfiguration) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        node.effectiveSNI.withCString { cStr in
            sec_protocol_options_set_tls_server_name(sec, cStr)
        }
        if node.skipCertVerify {
            sec_protocol_options_set_verify_block(
                sec,
                { _, _, complete in complete(true) },
                tlsVerifyQueue
            )
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 15
        return NWParameters(tls: tls, tcp: tcp)
    }

    private func acceptClientOnQueue(_ client: NWConnection) {
        guard !stopped else {
            client.cancel()
            return
        }
        let session = Socks5ClientSession(bridge: self, client: client)
        sessions[session.id] = session
        session.start()
    }

    // MARK: - One-Shot Node Latency Probe (App Settings Connectivity Check)

    /// Measures real end-to-end Trojan round-trip latency (ms) by sending an HTTP `generate_204` probe through the node.
    public static func probe(
        _ node: TrojanConfiguration,
        targetHost: String = "cp.cloudflare.com",
        targetPort: UInt16 = 80,
        timeoutSeconds: Double = 6.0
    ) async -> Result<Int, Error> {
        guard node.isValid, let port = NWEndpoint.Port(rawValue: node.port) else {
            return .failure(TrojanBridgeError.emptyNodePool)
        }
        let resolvedHost = await Task.detached(priority: .userInitiated) {
            resolveSingleIPv4(node.host) ?? node.host
        }.value

        return await withCheckedContinuation { continuation in
            let runner = ProbeRunner(
                node: node,
                resolvedHost: resolvedHost,
                port: port,
                targetHost: targetHost,
                targetPort: targetPort,
                timeoutSeconds: timeoutSeconds,
                completion: { continuation.resume(returning: $0) }
            )
            runner.start()
        }
    }
}

// MARK: - Queue-Confined Helpers (Swift 6 Strict Concurrency Safe)

private final class ListenerStartGate: @unchecked Sendable {
    private weak var listener: NWListener?
    private let completion: @Sendable (Result<UInt16, Error>) -> Void
    private var completed = false

    init(listener: NWListener, completion: @escaping @Sendable (Result<UInt16, Error>) -> Void) {
        self.listener = listener
        self.completion = completion
    }

    func handle(_ state: NWListener.State) {
        guard !completed else { return }
        switch state {
        case .ready:
            completed = true
            if let port = listener?.port?.rawValue, port > 0 {
                completion(.success(port))
            } else {
                completion(.failure(TrojanBridgeError.listenerFailed("Missing bound port")))
            }
        case .failed(let error):
            completed = true
            completion(.failure(TrojanBridgeError.listenerFailed(error.localizedDescription)))
        case .cancelled:
            completed = true
            completion(.failure(TrojanBridgeError.listenerFailed("Cancelled")))
        default:
            break
        }
    }
}

private final class DialerAttempt: @unchecked Sendable {
    private weak var bridge: TrojanSocks5Bridge?
    private weak var session: Socks5ClientSession?
    private let candidates: [TrojanConfiguration]
    private let completion: (Result<(NWConnection, TrojanConfiguration), Error>) -> Void
    private var currentConn: NWConnection?
    private var attemptGeneration: Int = 0

    init(
        bridge: TrojanSocks5Bridge,
        session: Socks5ClientSession,
        candidates: [TrojanConfiguration],
        completion: @escaping (Result<(NWConnection, TrojanConfiguration), Error>) -> Void
    ) {
        self.bridge = bridge
        self.session = session
        self.candidates = candidates
        self.completion = completion
    }

    func start() {
        attempt(index: 0, sawFailure: false)
    }

    func cancel() {
        attemptGeneration += 1
        currentConn?.stateUpdateHandler = nil
        currentConn?.cancel()
        currentConn = nil
    }

    private func attempt(index: Int, sawFailure: Bool) {
        guard let bridge, let session, !session.closed, !bridge.stopped else {
            completion(.failure(TrojanBridgeError.connectionFailed("Cancelled")))
            return
        }
        guard index < candidates.count else {
            completion(.failure(TrojanBridgeError.handshakeTimedOut))
            return
        }
        let node = candidates[index]
        guard let port = NWEndpoint.Port(rawValue: node.port) else {
            bridge.recordHandshakeFailureOnQueue(node: node)
            attempt(index: index + 1, sawFailure: true)
            return
        }

        let connectHost = bridge.resolvedHosts[node.host]
            ?? TrojanSocks5Bridge.resolveSingleIPv4(node.host)
            ?? node.host
        if bridge.resolvedHosts[node.host] == nil, TunnelConfiguration.octets(connectHost) != nil {
            bridge.resolvedHosts[node.host] = connectHost
        }

        let conn = NWConnection(
            host: NWEndpoint.Host(connectHost),
            port: port,
            using: bridge.makeTLSParameters(for: node)
        )
        currentConn = conn
        attemptGeneration += 1
        let gen = attemptGeneration

        bridge.queue.asyncAfter(deadline: .now() + bridge.handshakeTimeoutSeconds) { [weak self] in
            guard let self, self.attemptGeneration == gen else { return }
            self.attemptGeneration += 1
            conn.stateUpdateHandler = nil
            conn.cancel()
            self.currentConn = nil
            self.bridge?.recordHandshakeFailureOnQueue(node: node)
            self.attempt(index: index + 1, sawFailure: true)
        }

        conn.stateUpdateHandler = { [weak self] state in
            guard let self, self.attemptGeneration == gen else { return }
            switch state {
            case .ready:
                self.attemptGeneration += 1
                conn.stateUpdateHandler = nil
                self.currentConn = nil
                guard let bridge = self.bridge,
                      let session = self.session,
                      !session.closed,
                      !bridge.stopped else {
                    conn.cancel()
                    self.completion(.failure(TrojanBridgeError.connectionFailed("Cancelled")))
                    return
                }
                bridge.recordHandshakeSuccessOnQueue(chosenNode: node, failedBeforeSuccess: sawFailure)
                self.completion(.success((conn, node)))
            case .failed:
                self.attemptGeneration += 1
                conn.stateUpdateHandler = nil
                conn.cancel()
                self.currentConn = nil
                self.bridge?.recordHandshakeFailureOnQueue(node: node)
                self.attempt(index: index + 1, sawFailure: true)
            case .waiting(let err):
                if case .posix(let code) = err,
                   [.ECONNREFUSED, .ENETUNREACH, .EHOSTUNREACH, .ECONNRESET].contains(code) {
                    self.attemptGeneration += 1
                    conn.stateUpdateHandler = nil
                    conn.cancel()
                    self.currentConn = nil
                    self.bridge?.recordHandshakeFailureOnQueue(node: node)
                    self.attempt(index: index + 1, sawFailure: true)
                }
            case .cancelled:
                self.attemptGeneration += 1
                self.currentConn = nil
                self.completion(.failure(TrojanBridgeError.connectionFailed("Cancelled")))
            default:
                break
            }
        }
        conn.start(queue: bridge.queue)
    }
}

private final class Socks5ClientSession: @unchecked Sendable {
    let id = UUID()
    private weak var bridge: TrojanSocks5Bridge?
    private let client: NWConnection
    private var buffer = Data()
    private var dialer: DialerAttempt?
    private var remote: NWConnection?
    private var udpReadSource: DispatchSourceRead?
    private(set) var closed = false

    // Traffic watchdog state
    private var activeNode: TrojanConfiguration?
    private var clientSentPayload = false
    private var remoteReceivedBytes = false
    private var clientClosedFirst = false
    private var watchdogArmed = false

    // UDP relay state
    private var clientPeerAddr: sockaddr_in?
    private var udpStreamBuf = Data()
    private var udpRecvScratch = [UInt8](repeating: 0, count: 65536)

    init(bridge: TrojanSocks5Bridge, client: NWConnection) {
        self.bridge = bridge
        self.client = client
    }

    func start() {
        guard let bridge else { close(); return }
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.close()
            default:
                break
            }
        }
        client.start(queue: bridge.queue)

        // Step 1: SOCKS5 Greeting [0x05, NMETHODS, METHODS...]
        readAtLeast(2) { [weak self] in
            guard let self, !self.closed else { return }
            guard self.buffer[self.buffer.startIndex] == 0x05 else { self.close(); return }
            let nMethods = Int(self.buffer[self.buffer.startIndex + 1])
            self.readAtLeast(2 + nMethods) { [weak self] in
                guard let self, !self.closed else { return }
                self.buffer.removeFirst(2 + nMethods)
                self.client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] err in
                    guard let self, !self.closed, err == nil else { self?.close(); return }
                    self.readRequestHeader()
                })
            }
        }
    }

    func close() {
        guard !closed else { return }
        closed = true
        bridge?.sessions.removeValue(forKey: id)
        dialer?.cancel()
        dialer = nil
        udpReadSource?.cancel()
        udpReadSource = nil
        remote?.stateUpdateHandler = nil
        remote?.cancel()
        remote = nil
        client.stateUpdateHandler = nil
        client.cancel()
    }

    private func readAtLeast(_ needed: Int, then next: @escaping @Sendable () -> Void) {
        if buffer.count >= needed {
            next()
            return
        }
        client.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
            }
            if self.buffer.count >= needed {
                next()
            } else if isComplete || error != nil {
                self.close()
            } else {
                self.readAtLeast(needed, then: next)
            }
        }
    }

    private func readRequestHeader() {
        readAtLeast(5) { [weak self] in
            guard let self, !self.closed else { return }
            guard self.buffer[self.buffer.startIndex] == 0x05 else { self.close(); return }
            let cmd = self.buffer[self.buffer.startIndex + 1]
            let atyp = self.buffer[self.buffer.startIndex + 3]
            let totalLen: Int
            switch atyp {
            case 0x01:
                totalLen = 10
            case 0x03:
                totalLen = 7 + Int(self.buffer[self.buffer.startIndex + 4])
            case 0x04:
                totalLen = 22
            default:
                self.sendErrorAndClose(0x08)
                return
            }

            self.readAtLeast(totalLen) { [weak self] in
                guard let self, !self.closed else { return }
                let s0 = self.buffer.startIndex
                let targetAddrBytes = Data(self.buffer[self.buffer.index(s0, offsetBy: 3)..<self.buffer.index(s0, offsetBy: totalLen)])
                self.buffer.removeFirst(totalLen)
                let initialPayload = self.buffer
                self.buffer.removeAll(keepingCapacity: false)

                switch cmd {
                case 0x01:
                    self.startTCPConnect(targetAddrBytes: targetAddrBytes, initialPayload: initialPayload)
                case 0x03:
                    self.startUDPAssociate(targetAddrBytes: targetAddrBytes)
                default:
                    self.sendErrorAndClose(0x07)
                }
            }
        }
    }

    private func sendErrorAndClose(_ rep: UInt8) {
        client.send(
            content: Data([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
            completion: .contentProcessed { [weak self] _ in self?.close() }
        )
    }

    private func dialTrojan(_ completion: @escaping (Result<(NWConnection, TrojanConfiguration), Error>) -> Void) {
        guard let bridge else {
            completion(.failure(TrojanBridgeError.connectionFailed("Stopped")))
            return
        }
        let candidates = bridge.candidateNodeOrderOnQueue()
        guard !candidates.isEmpty else {
            completion(.failure(TrojanBridgeError.emptyNodePool))
            return
        }
        let attempt = DialerAttempt(bridge: bridge, session: self, candidates: candidates, completion: completion)
        dialer = attempt
        attempt.start()
    }

    private func armFirstResponseWatchdog(seconds: Double) {
        guard clientSentPayload, !remoteReceivedBytes, !watchdogArmed, let bridge else { return }
        watchdogArmed = true
        bridge.queue.asyncAfter(deadline: .now() + seconds) { [weak self] in
            guard let self, !self.closed, !self.remoteReceivedBytes, !self.clientClosedFirst else { return }
            if let node = self.activeNode {
                self.bridge?.recordTrafficFailureOnQueue(node: node)
            }
            self.close()
        }
    }

    // MARK: TCP CONNECT

    private func startTCPConnect(targetAddrBytes: Data, initialPayload: Data) {
        dialTrojan { [weak self] result in
            guard let self, !self.closed else {
                if case .success(let pair) = result { pair.0.cancel() }
                return
            }
            self.dialer = nil
            switch result {
            case .failure:
                self.sendErrorAndClose(0x04)
            case .success(let (remote, node)):
                self.remote = remote
                self.activeNode = node
                self.clientSentPayload = !initialPayload.isEmpty

                remote.stateUpdateHandler = { [weak self] state in
                    guard let self, !self.closed else { return }
                    switch state {
                    case .failed:
                        if self.clientSentPayload && !self.remoteReceivedBytes && !self.clientClosedFirst {
                            self.bridge?.recordTrafficFailureOnQueue(node: node)
                        }
                        self.close()
                    case .cancelled:
                        self.close()
                    default:
                        break
                    }
                }

                var header = Data()
                header.reserveCapacity(56 + 2 + 1 + targetAddrBytes.count + 2 + initialPayload.count)
                header.append(contentsOf: node.passwordHash.utf8)
                header.append(contentsOf: [0x0D, 0x0A, 0x01])
                header.append(targetAddrBytes)
                header.append(contentsOf: [0x0D, 0x0A])
                header.append(initialPayload)

                remote.send(content: header, completion: .contentProcessed { [weak self] sendErr in
                    guard let self, !self.closed else { return }
                    if sendErr != nil {
                        self.bridge?.recordHandshakeFailureOnQueue(node: node)
                        self.close()
                        return
                    }
                    if self.clientSentPayload {
                        self.armFirstResponseWatchdog(seconds: self.bridge?.firstByteTimeoutSeconds ?? 6.0)
                    }
                    self.client.send(
                        content: Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
                        completion: .contentProcessed { [weak self] replyErr in
                            guard let self, !self.closed, replyErr == nil else {
                                self?.close()
                                return
                            }
                            self.pumpClientToRemote()
                            self.pumpRemoteToClient()
                        }
                    )
                })
            }
        }
    }

    private func pumpClientToRemote() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed, let remote = self.remote else { return }
            if let data, !data.isEmpty {
                if !self.clientSentPayload {
                    self.clientSentPayload = true
                    self.armFirstResponseWatchdog(seconds: self.bridge?.firstByteTimeoutSeconds ?? 6.0)
                }
                remote.send(content: data, completion: .contentProcessed { [weak self] err in
                    guard let self, !self.closed else { return }
                    if err != nil || isComplete {
                        self.clientClosedFirst = true
                        self.close()
                    } else {
                        self.pumpClientToRemote()
                    }
                })
            } else if isComplete || error != nil {
                self.clientClosedFirst = true
                self.close()
            } else {
                self.pumpClientToRemote()
            }
        }
    }

    private func pumpRemoteToClient() {
        guard let remote else { return }
        remote.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                if !self.remoteReceivedBytes {
                    self.remoteReceivedBytes = true
                    if let node = self.activeNode {
                        self.bridge?.recordTrafficSuccessOnQueue(node: node)
                    }
                }
                self.client.send(content: data, completion: .contentProcessed { [weak self] err in
                    guard let self, !self.closed else { return }
                    if err != nil || isComplete {
                        self.close()
                    } else {
                        self.pumpRemoteToClient()
                    }
                })
            } else if isComplete || error != nil {
                if self.clientSentPayload && !self.remoteReceivedBytes && !self.clientClosedFirst,
                   let node = self.activeNode {
                    self.bridge?.recordTrafficFailureOnQueue(node: node)
                }
                self.close()
            } else {
                self.pumpRemoteToClient()
            }
        }
    }

    // MARK: UDP ASSOCIATE

    private func startUDPAssociate(targetAddrBytes: Data) {
        guard bridge != nil else { close(); return }
        let udpFD = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard udpFD >= 0 else {
            sendErrorAndClose(0x01)
            return
        }
        let flags = fcntl(udpFD, F_GETFL, 0)
        _ = fcntl(udpFD, F_SETFL, flags | O_NONBLOCK)

        var bindAddr = sockaddr_in()
        bindAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = 0
        bindAddr.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian

        let bindResult = withUnsafePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(udpFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        var localAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &localAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(udpFD, $0, &addrLen)
            }
        }
        guard bindResult == 0, nameResult == 0 else {
            Darwin.close(udpFD)
            sendErrorAndClose(0x01)
            return
        }
        let boundUDPPort = UInt16(bigEndian: localAddr.sin_port)

        dialTrojan { [weak self] result in
            guard let self, let bridge = self.bridge, !self.closed else {
                if case .success(let pair) = result { pair.0.cancel() }
                Darwin.close(udpFD)
                return
            }
            self.dialer = nil
            switch result {
            case .failure:
                Darwin.close(udpFD)
                self.sendErrorAndClose(0x04)
            case .success(let (remote, node)):
                self.remote = remote
                self.activeNode = node

                remote.stateUpdateHandler = { [weak self] state in
                    guard let self, !self.closed else { return }
                    switch state {
                    case .failed:
                        if self.clientSentPayload && !self.remoteReceivedBytes {
                            self.bridge?.recordTrafficFailureOnQueue(node: node)
                        }
                        self.close()
                    case .cancelled:
                        self.close()
                    default:
                        break
                    }
                }

                var handshake = Data()
                handshake.reserveCapacity(56 + 2 + 1 + targetAddrBytes.count + 2)
                handshake.append(contentsOf: node.passwordHash.utf8)
                handshake.append(contentsOf: [0x0D, 0x0A, 0x03])
                handshake.append(targetAddrBytes)
                handshake.append(contentsOf: [0x0D, 0x0A])

                remote.send(content: handshake, completion: .contentProcessed { [weak self] err in
                    guard let self, !self.closed, err == nil else {
                        Darwin.close(udpFD)
                        self?.close()
                        return
                    }

                    let readSource = DispatchSource.makeReadSource(fileDescriptor: udpFD, queue: bridge.queue)
                    readSource.setCancelHandler {
                        Darwin.close(udpFD)
                    }
                    readSource.setEventHandler { [weak self] in
                        self?.drainLocalUDP(udpFD: udpFD)
                    }
                    self.udpReadSource = readSource
                    readSource.resume()
                    self.receiveTrojanUDP(udpFD: udpFD)

                    let reply = Data([
                        0x05, 0x00, 0x00, 0x01,
                        127, 0, 0, 1,
                        UInt8((boundUDPPort >> 8) & 0xff),
                        UInt8(boundUDPPort & 0xff)
                    ])
                    self.client.send(content: reply, completion: .contentProcessed { [weak self] replyErr in
                        guard let self, !self.closed, replyErr == nil else {
                            self?.close()
                            return
                        }
                        self.watchUDPControlSocket()
                    })
                })
            }
        }
    }

    private func drainLocalUDP(udpFD: Int32) {
        guard !closed, let remote else { return }
        while true {
            var sender = sockaddr_in()
            var senderLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = udpRecvScratch.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return -1 }
                return withUnsafeMutablePointer(to: &sender) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(udpFD, base, rawBuf.count, 0, $0, &senderLen)
                    }
                }
            }
            if n <= 0 { break }
            guard n > 4,
                  UInt32(bigEndian: sender.sin_addr.s_addr) == UInt32(INADDR_LOOPBACK) else {
                continue
            }
            clientPeerAddr = sender

            guard udpRecvScratch[2] == 0x00 else { continue }
            let atyp = udpRecvScratch[3]
            let addrEnd: Int
            switch atyp {
            case 0x01:
                addrEnd = 10
            case 0x03:
                guard n >= 5 else { continue }
                addrEnd = 7 + Int(udpRecvScratch[4])
            case 0x04:
                addrEnd = 22
            default:
                continue
            }
            guard n >= addrEnd else { continue }
            let payloadLen = n - addrEnd
            guard payloadLen <= 65535 else { continue }

            var trojanFrame = Data()
            trojanFrame.reserveCapacity((addrEnd - 3) + 4 + payloadLen)
            trojanFrame.append(contentsOf: udpRecvScratch[3..<addrEnd])
            trojanFrame.append(UInt8((payloadLen >> 8) & 0xff))
            trojanFrame.append(UInt8(payloadLen & 0xff))
            trojanFrame.append(contentsOf: [0x0D, 0x0A])
            trojanFrame.append(contentsOf: udpRecvScratch[addrEnd..<n])

            if !clientSentPayload {
                clientSentPayload = true
                armFirstResponseWatchdog(seconds: 5.0)
            }
            remote.send(content: trojanFrame, completion: .contentProcessed { [weak self] sendErr in
                if sendErr != nil { self?.close() }
            })
        }
    }

    private func receiveTrojanUDP(udpFD: Int32) {
        guard !closed, let remote else { return }
        remote.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.udpStreamBuf.append(data)
                while self.udpStreamBuf.count >= 4 {
                    let s0 = self.udpStreamBuf.startIndex
                    let atyp = self.udpStreamBuf[s0]
                    let addrLen: Int
                    switch atyp {
                    case 0x01:
                        addrLen = 7
                    case 0x03:
                        addrLen = 4 + Int(self.udpStreamBuf[s0 + 1])
                    case 0x04:
                        addrLen = 19
                    default:
                        self.close()
                        return
                    }
                    guard self.udpStreamBuf.count >= addrLen + 4 else { break }
                    let payloadLen = (Int(self.udpStreamBuf[s0 + addrLen]) << 8)
                        | Int(self.udpStreamBuf[s0 + addrLen + 1])
                    guard self.udpStreamBuf[s0 + addrLen + 2] == 0x0D,
                          self.udpStreamBuf[s0 + addrLen + 3] == 0x0A else {
                        self.close()
                        return
                    }
                    let frameLen = addrLen + 4 + payloadLen
                    guard self.udpStreamBuf.count >= frameLen else { break }

                    if !self.remoteReceivedBytes {
                        self.remoteReceivedBytes = true
                        if let node = self.activeNode {
                            self.bridge?.recordTrafficSuccessOnQueue(node: node)
                        }
                    }

                    if var dest = self.clientPeerAddr {
                        var socksDGRAM = Data([0x00, 0x00, 0x00])
                        socksDGRAM.reserveCapacity(3 + addrLen + payloadLen)
                        socksDGRAM.append(self.udpStreamBuf[s0..<(s0 + addrLen)])
                        socksDGRAM.append(self.udpStreamBuf[(s0 + addrLen + 4)..<(s0 + frameLen)])
                        socksDGRAM.withUnsafeBytes { rawPtr in
                            guard let base = rawPtr.baseAddress else { return }
                            _ = withUnsafePointer(to: &dest) {
                                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                                    sendto(udpFD, base, rawPtr.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                                }
                            }
                        }
                    }
                    self.udpStreamBuf.removeFirst(frameLen)
                }
            }
            if isComplete || error != nil {
                if self.clientSentPayload && !self.remoteReceivedBytes,
                   let node = self.activeNode {
                    self.bridge?.recordTrafficFailureOnQueue(node: node)
                }
                self.close()
            } else {
                self.receiveTrojanUDP(udpFD: udpFD)
            }
        }
    }

    private func watchUDPControlSocket() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 256) { [weak self] _, _, isComplete, err in
            guard let self, !self.closed else { return }
            if isComplete || err != nil {
                self.clientClosedFirst = true
                self.close()
            } else {
                self.watchUDPControlSocket()
            }
        }
    }
}

private final class ProbeRunner: @unchecked Sendable {
    private let probeQueue = DispatchQueue(label: "dev.celluse.trojan-probe")
    private let verifyQueue = DispatchQueue(label: "dev.celluse.trojan-probe-verify")
    private let node: TrojanConfiguration
    private let targetHost: String
    private let targetPort: UInt16
    private let timeoutSeconds: Double
    private let completion: (Result<Int, Error>) -> Void
    private let conn: NWConnection
    private let startInstant = ContinuousClock.now
    private var finished = false
    private var selfRetain: ProbeRunner?

    init(
        node: TrojanConfiguration,
        resolvedHost: String,
        port: NWEndpoint.Port,
        targetHost: String,
        targetPort: UInt16,
        timeoutSeconds: Double,
        completion: @escaping (Result<Int, Error>) -> Void
    ) {
        self.node = node
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.timeoutSeconds = timeoutSeconds
        self.completion = completion

        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        node.effectiveSNI.withCString { cStr in
            sec_protocol_options_set_tls_server_name(sec, cStr)
        }
        if node.skipCertVerify {
            let vQueue = verifyQueue
            sec_protocol_options_set_verify_block(
                sec,
                { _, _, complete in complete(true) },
                vQueue
            )
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: tls, tcp: tcp)
        self.conn = NWConnection(host: NWEndpoint.Host(resolvedHost), port: port, using: params)
    }

    func start() {
        selfRetain = self
        probeQueue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
            self?.finish(.failure(TrojanBridgeError.handshakeTimedOut))
        }

        conn.stateUpdateHandler = { [weak self] state in
            self?.handleState(state)
        }
        conn.start(queue: probeQueue)
    }

    private func handleState(_ state: NWConnection.State) {
        guard !finished else { return }
        switch state {
        case .ready:
            let hostBytes = Array(targetHost.utf8)
            var payload = Data()
            payload.append(contentsOf: node.passwordHash.utf8)
            payload.append(contentsOf: [0x0D, 0x0A, 0x01, 0x03, UInt8(hostBytes.count)])
            payload.append(contentsOf: hostBytes)
            payload.append(UInt8((targetPort >> 8) & 0xff))
            payload.append(UInt8(targetPort & 0xff))
            payload.append(contentsOf: [0x0D, 0x0A])
            let httpReq = "HEAD /generate_204 HTTP/1.1\r\nHost: \(targetHost)\r\nConnection: close\r\n\r\n"
            payload.append(contentsOf: httpReq.utf8)

            conn.send(content: payload, completion: .contentProcessed { [weak self] sendErr in
                guard let self, !self.finished else { return }
                if let sendErr {
                    self.finish(.failure(TrojanBridgeError.connectionFailed(sendErr.localizedDescription)))
                    return
                }
                self.conn.receive(minimumIncompleteLength: 5, maximumLength: 1024) { [weak self] data, _, _, recvErr in
                    guard let self, !self.finished else { return }
                    if let data, data.starts(with: Data("HTTP/".utf8)) {
                        let elapsed = ContinuousClock.now - self.startInstant
                        let ms = max(
                            1,
                            Int(elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000)
                        )
                        self.finish(.success(ms))
                    } else if let recvErr {
                        self.finish(.failure(TrojanBridgeError.connectionFailed(recvErr.localizedDescription)))
                    } else {
                        self.finish(.failure(TrojanBridgeError.invalidResponse))
                    }
                }
            })
        case .failed(let err):
            finish(.failure(TrojanBridgeError.connectionFailed(err.localizedDescription)))
        case .waiting(let err):
            if case .posix(let code) = err,
               [.ECONNREFUSED, .ENETUNREACH, .EHOSTUNREACH, .ECONNRESET].contains(code) {
                finish(.failure(TrojanBridgeError.connectionFailed(err.localizedDescription)))
            }
        case .cancelled:
            finish(.failure(TrojanBridgeError.connectionFailed("Cancelled")))
        default:
            break
        }
    }

    private func finish(_ result: Result<Int, Error>) {
        guard !finished else { return }
        finished = true
        conn.stateUpdateHandler = nil
        conn.cancel()
        completion(result)
        selfRetain = nil
    }
}
#endif
