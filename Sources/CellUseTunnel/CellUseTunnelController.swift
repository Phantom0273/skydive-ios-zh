#if os(iOS)
import Foundation
@preconcurrency import NetworkExtension

/// Host-app controller. Retain one instance per embedded provider identifier.
/// Starting the VPN does not establish pairing or a developer-service session.
@MainActor
public final class CellUseTunnelController {
    public let providerBundleIdentifier: String
    private var manager: NETunnelProviderManager?
    private var busy = false
    private var cancelled = false

    public init(providerBundleIdentifier: String) {
        self.providerBundleIdentifier = providerBundleIdentifier
    }

    public var status: NEVPNStatus { manager?.connection.status ?? .invalid }

    /// Saves the profile (iOS can ask for consent), starts it, and waits for connected.
    /// The timeout covers tunnel startup, not time spent in the system consent dialog.
    public func connect(configuration: TunnelConfiguration = .standard,
                        displayName: String = "cell-use local connection") async throws {
        guard !busy else { throw TunnelError.operationInProgress }
        guard !providerBundleIdentifier.isEmpty else { throw TunnelError.invalidConfiguration }
        busy = true
        cancelled = false
        defer { busy = false }

        let saved = try await NETunnelProviderManager.loadAllFromPreferences()
        try checkCancellation()
        let matches = saved.filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == providerBundleIdentifier
        }
        guard matches.count <= 1 else { throw TunnelError.invalidConfiguration }
        let manager = matches.first ?? NETunnelProviderManager()
        self.manager = manager
        let existing = manager.protocolConfiguration as? NETunnelProviderProtocol
        let existingConfiguration = try? TunnelConfiguration(providerValues: existing?.providerConfiguration)
        // A previous connection can still be stopping when the host retries.
        // Wait for that same profile rather than asking the user to retry again.
        if manager.connection.status == .disconnecting {
            let deadline = ContinuousClock.now.advanced(by: .seconds(15))
            while manager.connection.status == .disconnecting {
                try checkCancellation()
                guard ContinuousClock.now < deadline else { throw TunnelError.connectionTimedOut }
                try await Task.sleep(for: .milliseconds(150))
            }
        }
        let state = manager.connection.status
        if state == .connected || state == .connecting || state == .reasserting {
            if existingConfiguration == configuration {
                try await waitUntilConnected(manager)
                return
            }
            if state == .connected,
               let oldConfig = existingConfiguration,
               Self.canHotUpdate(from: oldConfig, to: configuration) {
                if let pool = configuration.trojanPool {
                    _ = await sendCommand(
                        TrojanTunnelCommand(action: .updatePool, pool: pool),
                        using: manager
                    )
                }
                if let tunnel = manager.protocolConfiguration as? NETunnelProviderProtocol {
                    tunnel.providerConfiguration = configuration.providerValues
                    manager.protocolConfiguration = tunnel
                    try? await manager.saveToPreferences()
                }
                return
            }
            manager.connection.stopVPNTunnel()
            let stopDeadline = ContinuousClock.now.advanced(by: .seconds(15))
            while manager.connection.status != .disconnected && manager.connection.status != .invalid {
                try checkCancellation()
                guard ContinuousClock.now < stopDeadline else { throw TunnelError.connectionTimedOut }
                try await Task.sleep(for: .milliseconds(150))
            }
        }
        guard manager.connection.status != .disconnecting else { throw TunnelError.operationInProgress }

        let tunnel = NETunnelProviderProtocol()
        tunnel.providerBundleIdentifier = providerBundleIdentifier
        tunnel.serverAddress = configuration.deviceAddress
        tunnel.providerConfiguration = configuration.providerValues
        tunnel.disconnectOnSleep = false
        manager.protocolConfiguration = tunnel
        manager.localizedDescription = displayName
        manager.isEnabled = true
        manager.isOnDemandEnabled = false
        try await manager.saveToPreferences()
        try checkCancellation()
        // Reload the saved configuration before requesting its connection.
        try await manager.loadFromPreferences()
        try checkCancellation()
        try manager.connection.startVPNTunnel()
        do {
            try await waitUntilConnected(manager)
        } catch {
            manager.connection.stopVPNTunnel()
            throw error
        }
    }

    /// Stops only the profile selected by this controller, including pending startup.
    public func disconnect() {
        cancelled = true
        manager?.connection.stopVPNTunnel()
    }

    public func queryStatus() async -> TrojanTunnelStatus? {
        await sendCommand(TrojanTunnelCommand(action: .status))
    }

    @discardableResult
    public func sendCommand(_ command: TrojanTunnelCommand) async -> TrojanTunnelStatus? {
        let target: NETunnelProviderManager?
        if let manager {
            target = manager
        } else {
            let saved = try? await NETunnelProviderManager.loadAllFromPreferences()
            let found = saved?.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == providerBundleIdentifier
            }
            self.manager = found
            target = found
        }
        guard let target else { return nil }
        return await sendCommand(command, using: target)
    }

    private func sendCommand(
        _ command: TrojanTunnelCommand,
        using manager: NETunnelProviderManager
    ) async -> TrojanTunnelStatus? {
        guard manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession,
              let payload = try? JSONEncoder().encode(command) else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(payload) { response in
                    guard let response,
                          let status = try? JSONDecoder().decode(TrojanTunnelStatus.self, from: response) else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: status)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    private static func canHotUpdate(from old: TunnelConfiguration, to new: TunnelConfiguration) -> Bool {
        guard old.interfaceAddress == new.interfaceAddress,
              old.deviceAddress == new.deviceAddress,
              let oldPool = old.trojanPool, oldPool.primaryNode != nil,
              let newPool = new.trojanPool, newPool.primaryNode != nil else {
            return false
        }
        let oldHosts = Set(oldPool.orderedNodes.map { $0.host.lowercased() })
        let newHosts = Set(newPool.orderedNodes.map { $0.host.lowercased() })
        return newHosts.isSubset(of: oldHosts)
    }

    private func checkCancellation() throws {
        try Task.checkCancellation()
        if cancelled { throw CancellationError() }
    }

    private func waitUntilConnected(_ manager: NETunnelProviderManager) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: .seconds(15))
        var sawStarting = false
        while clock.now < deadline {
            try checkCancellation()
            switch manager.connection.status {
            case .connected: return
            case .connecting, .reasserting: sawStarting = true
            case .invalid, .disconnecting: throw TunnelError.connectionStopped
            case .disconnected:
                if sawStarting { throw TunnelError.connectionStopped }
            @unknown default: throw TunnelError.connectionStopped
            }
            try await Task.sleep(for: .milliseconds(150))
        }
        throw TunnelError.connectionTimedOut
    }
}
#endif
