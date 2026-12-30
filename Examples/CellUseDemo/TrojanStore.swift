import CellUseTunnel
import Foundation
import NetworkExtension
import Observation
import Security
import SwiftUI
import UIKit

private struct TrojanVault {
    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "Glide") + ".trojan",
            kSecAttrAccount as String: "nodes.v1"
        ]
    }

    func read() -> [TrojanConfiguration] {
        var q = query
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let decoded = try? JSONDecoder().decode([TrojanConfiguration].self, from: data) else {
            return []
        }
        return decoded
    }

    func write(_ nodes: [TrojanConfiguration]) {
        guard let encoded = try? JSONEncoder().encode(nodes) else { return }
        let attributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(attributes) { _, v in v } as CFDictionary, nil)
        }
    }

    func clear() {
        _ = SecItemDelete(query as CFDictionary)
    }
}

@MainActor @Observable
final class TrojanStore {
    enum ProbeBadge: Equatable {
        case testing
        case ok(Int)
        case failed
    }

    static let shared = TrojanStore()

    private static let enabledKey = "tunnel.trojan"
    private static let defaultIDKey = "tunnel.trojan.defaultID"
    private static let autoFailoverKey = "tunnel.trojan.autoFailover"

    private let vault = TrojanVault()

    private(set) var nodes: [TrojanConfiguration]
    var enabled: Bool {
        didSet {
            UserDefaults.standard.set(enabled, forKey: Self.enabledKey)
            if enabled {
                UserDefaults.standard.set(false, forKey: "tunnel.external")
            }
        }
    }
    var defaultNodeID: String? {
        didSet {
            if let defaultNodeID {
                UserDefaults.standard.set(defaultNodeID, forKey: Self.defaultIDKey)
            } else {
                UserDefaults.standard.removeObject(forKey: Self.defaultIDKey)
            }
        }
    }
    var autoFailover: Bool {
        didSet {
            UserDefaults.standard.set(autoFailover, forKey: Self.autoFailoverKey)
        }
    }

    private(set) var liveStatus: TrojanTunnelStatus?
    private(set) var badges: [String: ProbeBadge] = [:]
    private(set) var testingAll = false

    private init() {
        let savedNodes = TrojanVault().read()
        self.nodes = savedNodes
        self.enabled = UserDefaults.standard.bool(forKey: Self.enabledKey)
        if UserDefaults.standard.object(forKey: Self.autoFailoverKey) == nil {
            self.autoFailover = true
        } else {
            self.autoFailover = UserDefaults.standard.bool(forKey: Self.autoFailoverKey)
        }
        let savedDefault = UserDefaults.standard.string(forKey: Self.defaultIDKey)
        if let savedDefault, savedNodes.contains(where: { $0.id == savedDefault }) {
            self.defaultNodeID = savedDefault
        } else {
            self.defaultNodeID = savedNodes.first?.id
        }
    }

    var poolConfiguration: TrojanPoolConfiguration? {
        let pool = TrojanPoolConfiguration(
            nodes: nodes,
            defaultNodeID: defaultNodeID,
            autoFailover: autoFailover
        )
        return pool.primaryNode != nil ? pool : nil
    }

    var shouldUseProxy: Bool {
        enabled && poolConfiguration != nil && !UserDefaults.standard.bool(forKey: "tunnel.external")
    }

    var activeTunnelConfiguration: TunnelConfiguration {
        guard shouldUseProxy, let pool = poolConfiguration,
              let configured = try? TunnelConfiguration.standard.withTrojanPool(pool) else {
            return .standard
        }
        return configured
    }

    var currentDisplayNode: TrojanConfiguration? {
        if let activeID = liveStatus?.activeNodeID,
           let match = nodes.first(where: { $0.id == activeID }) {
            return match
        }
        if let defaultNodeID,
           let match = nodes.first(where: { $0.id == defaultNodeID }) {
            return match
        }
        return nodes.first
    }

    var isAutoSwitchedActive: Bool {
        guard let liveStatus, liveStatus.autoSwitched,
              let activeID = liveStatus.activeNodeID,
              nodes.contains(where: { $0.id == activeID }) else {
            return false
        }
        return activeID != defaultNodeID
    }

    var summaryLabel: String {
        guard !nodes.isEmpty else { return String(localized: "Not configured") }
        let primary = currentDisplayNode?.displayName ?? nodes[0].displayName
        if nodes.count == 1 { return primary }
        return String(localized: "\(primary) (\(nodes.count) nodes)")
    }

    // MARK: - Node CRUD & Clipboard Batch Import

    func importText(_ text: String) -> Int {
        let parsed = TrojanConfiguration.parseAll(text)
        guard !parsed.isEmpty else { return 0 }
        for incoming in parsed {
            if let index = nodes.firstIndex(where: { $0.endpointKey == incoming.endpointKey }) {
                var updated = incoming
                updated.id = nodes[index].id
                nodes[index] = updated
            } else {
                nodes.append(incoming)
            }
        }
        if defaultNodeID == nil || !nodes.contains(where: { $0.id == defaultNodeID }) {
            defaultNodeID = nodes.first?.id
        }
        persistNodes()
        return parsed.count
    }

    func upsert(_ node: TrojanConfiguration) {
        guard node.isValid else { return }
        if let index = nodes.firstIndex(where: { $0.id == node.id }) {
            nodes[index] = node
        } else if let index = nodes.firstIndex(where: { $0.endpointKey == node.endpointKey }) {
            var updated = node
            updated.id = nodes[index].id
            nodes[index] = updated
        } else {
            nodes.append(node)
        }
        if defaultNodeID == nil || !nodes.contains(where: { $0.id == defaultNodeID }) {
            defaultNodeID = nodes.first?.id
        }
        persistNodes()
    }

    func delete(at offsets: IndexSet) {
        for index in offsets.sorted(by: >) where nodes.indices.contains(index) {
            let removed = nodes.remove(at: index)
            badges.removeValue(forKey: removed.id)
        }
        if nodes.isEmpty {
            defaultNodeID = nil
            liveStatus = nil
            vault.clear()
        } else {
            if defaultNodeID == nil || !nodes.contains(where: { $0.id == defaultNodeID }) {
                defaultNodeID = nodes.first?.id
            }
            persistNodes()
        }
    }

    func deleteNode(id: String) {
        if let idx = nodes.firstIndex(where: { $0.id == id }) {
            delete(at: IndexSet(integer: idx))
        }
    }

    private func persistNodes() {
        vault.write(nodes)
    }

    // MARK: - Live Tunnel Sync & Zero-Downtime Switching

    func refreshLiveStatus(_ controller: CellUseTunnelController) async {
        guard shouldUseProxy else {
            liveStatus = nil
            return
        }
        liveStatus = await controller.queryStatus()
    }

    func selectNode(_ id: String, controller: CellUseTunnelController) async {
        guard nodes.contains(where: { $0.id == id }) else { return }
        defaultNodeID = id
        guard shouldUseProxy else { return }
        if let status = await controller.sendCommand(TrojanTunnelCommand(action: .selectNode, nodeID: id)) {
            liveStatus = status
        }
    }

    func syncPoolToRunningTunnel(_ controller: CellUseTunnelController, allowReconnect: Bool) async {
        if !shouldUseProxy {
            liveStatus = nil
            if allowReconnect, controller.status == .connected {
                controller.disconnect()
            }
            return
        }
        guard let pool = poolConfiguration else { return }
        if let status = await controller.sendCommand(TrojanTunnelCommand(action: .updatePool, pool: pool)) {
            liveStatus = status
        } else if allowReconnect, controller.status == .connected {
            if let config = try? TunnelConfiguration.standard.withTrojanPool(pool) {
                try? await controller.connect(configuration: config, displayName: "Skydive")
                liveStatus = await controller.queryStatus()
            }
        }
    }

    // MARK: - Latency & Connectivity Testing

    func testAllNodes() async {
        guard !testingAll, !nodes.isEmpty else { return }
        testingAll = true
        defer { testingAll = false }
        let snapshot = nodes
        for node in snapshot {
            badges[node.id] = .testing
        }
        await withTaskGroup(of: (String, ProbeBadge).self) { group in
            for node in snapshot {
                group.addTask {
                    switch await TrojanSocks5Bridge.probe(node) {
                    case .success(let ms):
                        return (node.id, .ok(ms))
                    case .failure:
                        return (node.id, .failed)
                    }
                }
            }
            for await (id, badge) in group {
                if nodes.contains(where: { $0.id == id }) {
                    badges[id] = badge
                }
            }
        }
    }

    func testAndSelectFastest(controller: CellUseTunnelController) async -> TrojanConfiguration? {
        await testAllNodes()
        var bestNode: TrojanConfiguration?
        var bestMs = Int.max
        for node in nodes {
            if case .ok(let ms) = badges[node.id], ms < bestMs {
                bestMs = ms
                bestNode = node
            }
        }
        if let bestNode {
            await selectNode(bestNode.id, controller: controller)
        }
        return bestNode
    }
}

// MARK: - Home Screen Quick Node Switcher Pill

struct TrojanQuickSwitchMenu: View {
    let model: ProbeModel
    let canOpenSettings: Bool
    let onOpenSettings: () -> Void
    @Bindable private var store = TrojanStore.shared

    var body: some View {
        if store.shouldUseProxy, let current = store.currentDisplayNode {
            Menu {
                ForEach(store.nodes) { node in
                    let isActive = (store.liveStatus?.activeNodeID ?? store.defaultNodeID) == node.id
                    Button {
                        Task { await store.selectNode(node.id, controller: model.localConnection) }
                    } label: {
                        HStack {
                            Text(verbatim: menuTitle(for: node))
                            if isActive {
                                Image(systemName: "checkmark")
                            }
                        }
                    }
                }
                if store.nodes.count > 1 {
                    Divider()
                    Button {
                        Task { _ = await store.testAndSelectFastest(controller: model.localConnection) }
                    } label: {
                        Label("Test & pick fastest node", systemImage: "bolt.horizontal")
                    }
                }
                if canOpenSettings {
                    Divider()
                    Button {
                        onOpenSettings()
                    } label: {
                        Label("Trojan proxy settings", systemImage: "slider.horizontal.3")
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: store.isAutoSwitchedActive ? "arrow.triangle.2.circlepath.circle.fill" : "network")
                        .font(.caption.weight(.semibold))
                    Text(verbatim: store.isAutoSwitchedActive
                         ? "\(current.displayName) · \(String(localized: "Auto-switched"))"
                         : current.displayName)
                        .lineLimit(1)
                        .font(.caption.weight(.semibold))
                    if case .ok(let ms) = store.badges[current.id] {
                        Text(verbatim: "\(ms) ms")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(.white.opacity(0.82), in: Capsule())
                .overlay(Capsule().strokeBorder(.blue.opacity(0.16), lineWidth: 1))
            }
            .buttonStyle(.plain)
        }
    }

    private func menuTitle(for node: TrojanConfiguration) -> String {
        switch store.badges[node.id] {
        case .ok(let ms):
            return "\(node.displayName)  (\(ms) ms)"
        case .failed:
            return "\(node.displayName)  (\(String(localized: "Unavailable")))"
        case .testing:
            return "\(node.displayName)  (…)"
        case nil:
            return node.displayName
        }
    }
}

// MARK: - Settings View & Node Editor

struct TrojanSettingsView: View {
    let model: ProbeModel
    @Bindable private var store = TrojanStore.shared
    @State private var notice = ""
    @State private var noticeIsError = false
    @State private var editingNode: TrojanConfiguration?
    @State private var addingNew = false

    var body: some View {
        Form {
            Section {
                Toggle("Built-in Trojan proxy", isOn: $store.enabled)
                    .onChange(of: store.enabled) { _, _ in
                        Task {
                            await store.syncPoolToRunningTunnel(
                                model.localConnection,
                                allowReconnect: !model.hasSession && !model.connecting
                            )
                        }
                    }
                Toggle("Auto-switch when unstable", isOn: $store.autoFailover)
                    .onChange(of: store.autoFailover) { _, _ in
                        Task {
                            await store.syncPoolToRunningTunnel(model.localConnection, allowReconnect: false)
                        }
                    }
            } footer: {
                Text("Routes ChatGPT sign-in, signaling and voice through Skydive’s own VPN while keeping 10.7.0.1 phone control active. Starts on your default node and automatically switches to backup nodes if it times out or stalls.")
            }

            Section {
                Button {
                    importFromClipboard()
                } label: {
                    Label("Import from clipboard", systemImage: "doc.on.clipboard")
                }
                Button {
                    addingNew = true
                } label: {
                    Label("Add node manually", systemImage: "plus.circle")
                }
                if !store.nodes.isEmpty {
                    Button {
                        Task { await store.testAllNodes() }
                    } label: {
                        HStack {
                            Label("Test all nodes", systemImage: "speedometer")
                            Spacer()
                            if store.testingAll { ProgressView() }
                        }
                    }
                    .disabled(store.testingAll)

                    if store.nodes.count > 1 {
                        Button {
                            Task {
                                if let best = await store.testAndSelectFastest(controller: model.localConnection) {
                                    noticeIsError = false
                                    notice = String(localized: "Switched to \(best.displayName).")
                                } else {
                                    noticeIsError = true
                                    notice = String(localized: "No reachable Trojan node responded.")
                                }
                            }
                        } label: {
                            Label("Test & pick fastest node", systemImage: "bolt.horizontal")
                        }
                        .disabled(store.testingAll)
                    }
                }
                if !notice.isEmpty {
                    Text(notice)
                        .font(.subheadline)
                        .foregroundStyle(noticeIsError ? .red : .secondary)
                }
            } footer: {
                Text("Supports pasting one or multiple Surge trojan lines (for example all 3 US nodes at once) or trojan:// links.")
            }

            if !store.nodes.isEmpty {
                Section {
                    ForEach(store.nodes) { node in
                        nodeRow(node)
                    }
                    .onDelete { offsets in
                        store.delete(at: offsets)
                        Task {
                            await store.syncPoolToRunningTunnel(
                                model.localConnection,
                                allowReconnect: !model.hasSession && !model.connecting
                            )
                        }
                    }
                } header: {
                    Text("Nodes · Tap to select")
                } footer: {
                    if store.isAutoSwitchedActive, let active = store.currentDisplayNode {
                        Text("Currently auto-switched to \(active.displayName). Tap any node to switch manually.")
                    } else {
                        Text("Tap a node to make it the default and switch immediately. Swipe left to edit or delete.")
                    }
                }
            }
        }
        .navigationTitle("Built-in Trojan proxy")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            await store.refreshLiveStatus(model.localConnection)
        }
        .sheet(isPresented: $addingNew) {
            NavigationStack {
                TrojanNodeEditor(initial: nil) { created in
                    let wasEmpty = store.nodes.isEmpty
                    store.upsert(created)
                    if wasEmpty { store.enabled = true }
                    Task {
                        await store.syncPoolToRunningTunnel(
                            model.localConnection,
                            allowReconnect: !model.hasSession && !model.connecting
                        )
                    }
                }
            }
        }
        .sheet(item: $editingNode) { existing in
            NavigationStack {
                TrojanNodeEditor(initial: existing) { updated in
                    store.upsert(updated)
                    Task {
                        await store.syncPoolToRunningTunnel(
                            model.localConnection,
                            allowReconnect: !model.hasSession && !model.connecting
                        )
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func nodeRow(_ node: TrojanConfiguration) -> some View {
        let isDefault = store.defaultNodeID == node.id
        let isLiveActive = (store.liveStatus?.activeNodeID ?? store.defaultNodeID) == node.id
        Button {
            Task {
                await store.selectNode(node.id, controller: model.localConnection)
                noticeIsError = false
                notice = String(localized: "Selected \(node.displayName).")
            }
        } label: {
            HStack(spacing: 12) {
                Image(systemName: isLiveActive ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isLiveActive ? Color.blue : Color.secondary.opacity(0.45))
                    .font(.title3)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(verbatim: node.displayName)
                            .font(.body.weight(isLiveActive ? .semibold : .regular))
                            .foregroundStyle(.primary)
                        if isDefault {
                            Text("Default")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.blue.opacity(0.12), in: Capsule())
                                .foregroundStyle(.blue)
                        }
                        if isLiveActive && !isDefault {
                            Text("Auto-switched")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.15), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                    }
                    Text(verbatim: "\(node.host):\(node.port) · SNI \(node.effectiveSNI)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 6)
                badgeView(for: node.id)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
            Button(role: .destructive) {
                store.deleteNode(id: node.id)
                Task {
                    await store.syncPoolToRunningTunnel(
                        model.localConnection,
                        allowReconnect: !model.hasSession && !model.connecting
                    )
                }
            } label: {
                Label("Delete", systemImage: "trash")
            }
            Button {
                editingNode = node
            } label: {
                Label("Edit", systemImage: "pencil")
            }
            .tint(.blue)
        }
    }

    @ViewBuilder
    private func badgeView(for id: String) -> some View {
        switch store.badges[id] {
        case .testing:
            ProgressView().controlSize(.small)
        case .ok(let ms):
            Text(verbatim: "\(ms) ms")
                .font(.caption.monospacedDigit().weight(.semibold))
                .foregroundStyle(ms < 400 ? .green : .orange)
        case .failed:
            Text("Unavailable")
                .font(.caption.weight(.medium))
                .foregroundStyle(.red)
        case nil:
            EmptyView()
        }
    }

    private func importFromClipboard() {
        guard let text = UIPasteboard.general.string,
              !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            noticeIsError = true
            notice = String(localized: "Clipboard is empty. Copy your Surge trojan lines or trojan:// link first.")
            return
        }
        let count = store.importText(text)
        guard count > 0 else {
            noticeIsError = true
            notice = String(localized: "No valid pure-TLS Trojan node found in the clipboard.")
            return
        }
        store.enabled = true
        noticeIsError = false
        notice = String(localized: "Imported \(count) Trojan node(s).")
        Task {
            await store.syncPoolToRunningTunnel(
                model.localConnection,
                allowReconnect: !model.hasSession && !model.connecting
            )
        }
    }
}

private struct TrojanNodeEditor: View {
    let initial: TrojanConfiguration?
    let onSave: (TrojanConfiguration) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var name: String
    @State private var host: String
    @State private var portText: String
    @State private var password: String
    @State private var sni: String
    @State private var skipCertVerify: Bool

    init(initial: TrojanConfiguration?, onSave: @escaping (TrojanConfiguration) -> Void) {
        self.initial = initial
        self.onSave = onSave
        _name = State(initialValue: initial?.name ?? "")
        _host = State(initialValue: initial?.host ?? "")
        _portText = State(initialValue: initial.map { String($0.port) } ?? "443")
        _password = State(initialValue: initial?.password ?? "")
        _sni = State(initialValue: initial?.sni ?? "")
        _skipCertVerify = State(initialValue: initial?.skipCertVerify ?? false)
    }

    private var parsedNode: TrojanConfiguration? {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHost.isEmpty,
              let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)),
              port > 0,
              !password.isEmpty else {
            return nil
        }
        return TrojanConfiguration(
            id: initial?.id ?? UUID().uuidString,
            name: name,
            host: trimmedHost,
            port: port,
            password: password,
            sni: sni,
            skipCertVerify: skipCertVerify
        )
    }

    var body: some View {
        Form {
            Section {
                TextField("Name (optional, e.g. US 01)", text: $name)
                TextField("Server IP or domain", text: $host)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Port", text: $portText)
                    .keyboardType(.numberPad)
                SecureField("Password", text: $password)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            Section {
                TextField("SNI (optional)", text: $sni)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Toggle("Skip certificate verification", isOn: $skipCertVerify)
            }
        }
        .navigationTitle(initial == nil ? String(localized: "Add Trojan node") : String(localized: "Edit Trojan node"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    if let node = parsedNode {
                        onSave(node)
                        dismiss()
                    }
                }
                .disabled(parsedNode == nil)
            }
        }
    }
}
