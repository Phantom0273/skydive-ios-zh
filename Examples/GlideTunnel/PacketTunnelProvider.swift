import CellUseTunnel
import Darwin
import Foundation
@preconcurrency import NetworkExtension
import Tun2SocksKit

@_silgen_name("hev_socks5_tunnel_main_from_str")
private func hevSocks5TunnelMainFromStr(
    _ configStr: UnsafePointer<CChar>,
    _ configLen: UInt32,
    _ tunFd: Int32
) -> Int32

final class PacketTunnelProvider: CellUsePacketTunnelProvider, @unchecked Sendable {
    private let proxyQueue = DispatchQueue(label: "dev.celluse.glide-tunnel-proxy")
    private var proxyGeneration: UUID?
    private var usingSuperTunnel = false
    private var localRoute: LocalPacketRoute?
    private var trojanBridge: TrojanSocks5Bridge?
    private var hostSocketFD: Int32 = -1
    private var hostReadSource: DispatchSourceRead?
    private var readScratch = [UInt8](repeating: 0, count: 4096)
    private var hevRunning = false
    private let hevExitGroup = DispatchGroup()

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol,
              let configuration = try? TunnelConfiguration(providerValues: tunnelProtocol.providerConfiguration) else {
            super.startTunnel(options: options, completionHandler: completionHandler)
            return
        }

        guard let pool = configuration.trojanPool, !pool.orderedNodes.isEmpty else {
            proxyQueue.async { self.usingSuperTunnel = true }
            super.startTunnel(options: options, completionHandler: completionHandler)
            return
        }

        let completion = BoxedStartCompletion(completionHandler)
        proxyQueue.async {
            self.usingSuperTunnel = false
            self.startTrojanTunnelOnQueue(configuration: configuration, pool: pool, completion: completion)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        let completion = BoxedStopCompletion(completionHandler)
        proxyQueue.async {
            if self.usingSuperTunnel {
                self.usingSuperTunnel = false
                super.stopTunnel(with: reason) {
                    completion.call()
                }
                return
            }
            self.teardownProxyOnQueue {
                completion.call()
            }
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)? = nil
    ) {
        let reply = BoxedMessageCompletion(completionHandler)
        proxyQueue.async {
            guard let bridge = self.trojanBridge else {
                reply.call?(nil)
                return
            }
            bridge.handleCommand(messageData) { response in
                reply.call?(response)
            }
        }
    }

    // MARK: - Hybrid Loopback + Trojan TUN Startup

    private func startTrojanTunnelOnQueue(
        configuration: TunnelConfiguration,
        pool: TrojanPoolConfiguration,
        completion: BoxedStartCompletion
    ) {
        let gen = UUID()
        self.proxyGeneration = gen
        self.localRoute = LocalPacketRoute(configuration: configuration)

        // Resolve all node hosts BEFORE installing the TUN default route so outbound sockets never loop.
        let nodes = pool.orderedNodes
        let resolvedHosts = TrojanSocks5Bridge.resolveIPv4Hosts(nodes)
        let serverIPs = Array(Set(resolvedHosts.values)).sorted()
        guard !serverIPs.isEmpty else {
            self.proxyGeneration = nil
            self.localRoute = nil
            completion.call(TunnelError.invalidConfiguration)
            return
        }

        let bridge = TrojanSocks5Bridge(pool: pool, resolvedHosts: resolvedHosts)
        self.trojanBridge = bridge

        bridge.start { [weak self] result in
            guard let self else {
                completion.call(TunnelError.connectionStopped)
                return
            }
            self.proxyQueue.async {
                guard self.proxyGeneration == gen else {
                    bridge.stop()
                    completion.call(TunnelError.connectionStopped)
                    return
                }
                switch result {
                case .failure(let error):
                    self.teardownProxyOnQueue {
                        completion.call(error)
                    }
                case .success(let socksPort):
                    self.applyNetworkSettingsAndStartHevOnQueue(
                        gen: gen,
                        configuration: configuration,
                        serverIPs: serverIPs,
                        socksPort: socksPort,
                        completion: completion
                    )
                }
            }
        }
    }

    private func applyNetworkSettingsAndStartHevOnQueue(
        gen: UUID,
        configuration: TunnelConfiguration,
        serverIPs: [String],
        socksPort: UInt16,
        completion: BoxedStartCompletion
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverIPs[0])
        let ipv4 = NEIPv4Settings(
            addresses: [configuration.interfaceAddress],
            subnetMasks: ["255.255.255.255"]
        )
        // Route both internet traffic (0.0.0.0/0) and the explicit /32 on-device control address (10.7.0.1/32).
        ipv4.includedRoutes = [
            .default(),
            NEIPv4Route(destinationAddress: configuration.deviceAddress, subnetMask: "255.255.255.255")
        ]

        var excluded: [NEIPv4Route] = serverIPs.map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        let lanBlocks: [(String, String)] = [
            ("10.0.0.0", "255.0.0.0"),
            ("172.16.0.0", "255.240.0.0"),
            ("192.168.0.0", "255.255.0.0"),
            ("169.254.0.0", "255.255.0.0"),
            ("100.64.0.0", "255.192.0.0"),
            ("224.0.0.0", "240.0.0.0"),
            ("127.0.0.0", "255.0.0.0")
        ]
        for (dest, mask) in lanBlocks {
            excluded.append(NEIPv4Route(destinationAddress: dest, subnetMask: mask))
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = 1400

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else {
                completion.call(TunnelError.connectionStopped)
                return
            }
            self.proxyQueue.async {
                guard self.proxyGeneration == gen else {
                    completion.call(TunnelError.connectionStopped)
                    return
                }
                if let error {
                    self.teardownProxyOnQueue {
                        completion.call(error)
                    }
                    return
                }
                do {
                    try self.startHevEngineOnQueue(
                        gen: gen,
                        interfaceAddress: configuration.interfaceAddress,
                        socksPort: socksPort
                    )
                    self.readOutboundPacketsOnQueue(gen: gen)
                    completion.call(nil)
                } catch {
                    self.teardownProxyOnQueue {
                        completion.call(error)
                    }
                }
            }
        }
    }

    private func startHevEngineOnQueue(
        gen: UUID,
        interfaceAddress: String,
        socksPort: UInt16
    ) throws {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            throw TunnelError.packetWriteFailed
        }
        let hostFD = fds[0]
        let hevFD = fds[1]

        var bufSize: Int32 = 262_144
        var noSigPipe: Int32 = 1
        for fd in [hostFD, hevFD] {
            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        }

        self.hostSocketFD = hostFD
        let readSource = DispatchSource.makeReadSource(fileDescriptor: hostFD, queue: proxyQueue)
        readSource.setEventHandler { [weak self] in
            guard let self, self.proxyGeneration == gen else { return }
            var packets: [Data] = []
            var protocols: [NSNumber] = []
            while true {
                let n = self.readScratch.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(hostFD, base, rawBuf.count)
                }
                if n <= 4 { break }
                let family = (Int32(self.readScratch[0]) << 24)
                    | (Int32(self.readScratch[1]) << 16)
                    | (Int32(self.readScratch[2]) << 8)
                    | Int32(self.readScratch[3])
                packets.append(Data(self.readScratch[4..<n]))
                protocols.append(NSNumber(value: family))
                if packets.count >= 64 { break }
            }
            if !packets.isEmpty {
                _ = self.packetFlow.writePackets(packets, withProtocols: protocols)
            }
        }
        readSource.setCancelHandler {
            Darwin.close(hostFD)
        }
        self.hostReadSource = readSource
        readSource.resume()

        let yaml = """
        tunnel:
          mtu: 1400
          ipv4: \(interfaceAddress)
        socks5:
          port: \(socksPort)
          address: 127.0.0.1
          udp: 'udp'
        misc:
          task-stack-size: 24576
          tcp-buffer-size: 65536
          connect-timeout: 10000
          tcp-read-write-timeout: 300000
          udp-read-write-timeout: 60000
          log-level: error
        """

        self.hevRunning = true
        let exitGroup = self.hevExitGroup
        exitGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let utf8Count = UInt32(yaml.utf8.count)
            yaml.withCString { cStr in
                _ = hevSocks5TunnelMainFromStr(cStr, utf8Count, hevFD)
            }
            Darwin.close(hevFD)
            exitGroup.leave()
        }
    }

    private func readOutboundPacketsOnQueue(gen: UUID) {
        guard proxyGeneration == gen else { return }
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.proxyQueue.async {
                guard self.proxyGeneration == gen, let route = self.localRoute else { return }
                let hostFD = self.hostSocketFD
                var reflected: [Data] = []
                var afHeader: UInt32 = UInt32(AF_INET).bigEndian

                for (packet, family) in zip(packets, families) where family.int32Value == AF_INET {
                    if let loopbackPacket = route.reflect(packet) {
                        reflected.append(loopbackPacket)
                    } else if hostFD >= 0 {
                        packet.withUnsafeBytes { rawBuf in
                            guard let payloadBase = rawBuf.baseAddress, !rawBuf.isEmpty else { return }
                            withUnsafeMutableBytes(of: &afHeader) { hdrBuf in
                                guard let hdrBase = hdrBuf.baseAddress else { return }
                                var iov = (
                                    iovec(iov_base: hdrBase, iov_len: 4),
                                    iovec(
                                        iov_base: UnsafeMutableRawPointer(mutating: payloadBase),
                                        iov_len: rawBuf.count
                                    )
                                )
                                _ = withUnsafePointer(to: &iov) { ptr in
                                    ptr.withMemoryRebound(to: iovec.self, capacity: 2) { iovPtr in
                                        Darwin.writev(hostFD, iovPtr, 2)
                                    }
                                }
                            }
                        }
                    }
                }

                if !reflected.isEmpty {
                    let families = Array(repeating: NSNumber(value: AF_INET), count: reflected.count)
                    if !self.packetFlow.writePackets(reflected, withProtocols: families) {
                        self.teardownProxyOnQueue { [weak self] in
                            self?.cancelTunnelWithError(TunnelError.packetWriteFailed)
                        }
                        return
                    }
                }
                self.readOutboundPacketsOnQueue(gen: gen)
            }
        }
    }

    private func teardownProxyOnQueue(completion: @escaping @Sendable () -> Void) {
        proxyGeneration = nil
        localRoute = nil

        let wasHevRunning = hevRunning
        hevRunning = false
        if wasHevRunning {
            Socks5Tunnel.quit()
        }

        hostSocketFD = -1
        if let source = hostReadSource {
            hostReadSource = nil
            source.cancel()
        }

        if let bridge = trojanBridge {
            trojanBridge = nil
            bridge.stop()
        }

        if wasHevRunning {
            hevExitGroup.notify(queue: proxyQueue) {
                completion()
            }
        } else {
            completion()
        }
    }
}

private final class BoxedStartCompletion: @unchecked Sendable {
    let call: (Error?) -> Void
    init(_ call: @escaping (Error?) -> Void) { self.call = call }
}

private final class BoxedStopCompletion: @unchecked Sendable {
    let call: () -> Void
    init(_ call: @escaping () -> Void) { self.call = call }
}

private final class BoxedMessageCompletion: @unchecked Sendable {
    let call: ((Data?) -> Void)?
    init(_ call: ((Data?) -> Void)?) { self.call = call }
}
