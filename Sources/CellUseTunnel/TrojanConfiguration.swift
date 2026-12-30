import Foundation

/// Single Trojan proxy node configuration (pure TLS, TCP + UDP).
public struct TrojanConfiguration: Equatable, Sendable, Codable, Identifiable {
    public var id: String
    public var name: String
    public var host: String
    public var port: UInt16
    public var password: String
    public var sni: String
    public var skipCertVerify: Bool

    public init(
        id: String = UUID().uuidString,
        name: String = "",
        host: String,
        port: UInt16,
        password: String,
        sni: String = "",
        skipCertVerify: Bool = false
    ) {
        self.id = id
        self.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        self.port = port
        self.password = password
        self.sni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
        self.skipCertVerify = skipCertVerify
    }

    public var isValid: Bool {
        !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && port > 0
            && !password.isEmpty
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "\(host):\(port)" : trimmed
    }

    public var effectiveSNI: String {
        let trimmed = sni.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? host : trimmed
    }

    public var endpointKey: String {
        "\(host.lowercased()):\(port)"
    }

    /// Lowercase 56-character ASCII hex SHA-224 digest required by the Trojan wire protocol.
    public var passwordHash: String {
        Self.sha224Hex(password)
    }

    // MARK: - Surge & URI Parsers

    /// Parses either a Surge `trojan` proxy line or a `trojan://` URI.
    public static func parse(_ input: String) -> TrojanConfiguration? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.hasPrefix("#"),
              !trimmed.hasPrefix("//"),
              !trimmed.hasPrefix(";"),
              !(trimmed.hasPrefix("[") && trimmed.hasSuffix("]")) else {
            return nil
        }
        if trimmed.lowercased().hasPrefix("trojan://") {
            return parseURI(trimmed)
        }
        return parseSurgeLine(trimmed)
    }

    /// Parses one or multiple Trojan nodes from clipboard text (Surge config lines and/or `trojan://` URIs).
    public static func parseAll(_ text: String) -> [TrojanConfiguration] {
        let rawLines = text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")

        var logicalLines: [String] = []
        for raw in rawLines {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty,
                  !line.hasPrefix("#"),
                  !line.hasPrefix("//"),
                  !line.hasPrefix(";"),
                  !(line.hasPrefix("[") && line.hasSuffix("]")) else {
                continue
            }
            if isStandaloneEntry(line) || logicalLines.isEmpty {
                logicalLines.append(line)
            } else if let last = logicalLines.last, !last.lowercased().hasPrefix("trojan://") {
                // Re-join soft-wrapped or OCR-broken Surge parameter lines (e.g. "udp-\nrelay=true").
                let separator = last.hasSuffix(",") || last.hasSuffix("-") ? "" : " "
                logicalLines[logicalLines.count - 1] = last + separator + line
            } else {
                logicalLines.append(line)
            }
        }

        var results: [TrojanConfiguration] = []
        var seenEndpoints: [String: Int] = [:]
        for line in logicalLines {
            guard let parsed = parse(line), parsed.isValid else { continue }
            let key = parsed.endpointKey
            if let existingIndex = seenEndpoints[key] {
                var updated = parsed
                updated.id = results[existingIndex].id
                results[existingIndex] = updated
            } else {
                seenEndpoints[key] = results.count
                results.append(parsed)
            }
        }
        return results
    }

    private static func isStandaloneEntry(_ line: String) -> Bool {
        let lower = line.lowercased()
        if lower.hasPrefix("trojan://") { return true }
        if lower.hasPrefix("trojan,") || lower.hasPrefix("trojan ") { return true }
        // Surge proxy definition: "<name> = <type>, <host>, <port>..."
        if let eq = line.firstIndex(of: "="),
           let comma = line[line.index(after: eq)...].firstIndex(of: ",") {
            let rhsType = line[line.index(after: eq)..<comma]
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let knownTypes: Set<String> = [
                "trojan", "ss", "shadowsocks", "vmess", "vless", "http", "https",
                "socks5", "socks5-tls", "snell", "tuic", "hysteria2", "wireguard", "direct", "reject"
            ]
            if knownTypes.contains(rhsType) { return true }
        }
        return false
    }

    private static func parseSurgeLine(_ line: String) -> TrojanConfiguration? {
        var nodeName = ""
        var remainder = line

        // Split "<name> = trojan, ..." only if '=' appears before the first comma.
        let firstComma = line.firstIndex(of: ",")
        if let eq = line.firstIndex(of: "="),
           firstComma == nil || eq < firstComma! {
            nodeName = String(line[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines)
            remainder = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let parts = splitCSVRespectingQuotes(remainder)
        guard parts.count >= 3 else { return nil }
        guard parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "trojan" else {
            return nil
        }

        let host = unquote(parts[1].trimmingCharacters(in: .whitespacesAndNewlines))
        let portString = unquote(parts[2].trimmingCharacters(in: .whitespacesAndNewlines))
        guard !host.isEmpty, let port = UInt16(portString), port > 0 else { return nil }

        var password = ""
        var sni = ""
        var skipCertVerify = false

        for rawPart in parts.dropFirst(3) {
            let item = rawPart.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let eq = item.firstIndex(of: "=") else { continue }
            let key = item[..<eq].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let value = unquote(String(item[item.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines))
            switch key {
            case "password":
                password = value
            case "sni", "server-name", "peer":
                sni = value
            case "skip-cert-verify", "allow-insecure", "insecure":
                skipCertVerify = parseBool(value)
            case "ws", "websocket":
                // Pure-TLS Trojan only; reject WebSocket transport nodes cleanly.
                if parseBool(value) { return nil }
            default:
                break
            }
        }

        guard !password.isEmpty else { return nil }
        return TrojanConfiguration(
            name: nodeName,
            host: host,
            port: port,
            password: password,
            sni: sni,
            skipCertVerify: skipCertVerify
        )
    }

    private static func parseURI(_ uri: String) -> TrojanConfiguration? {
        guard let components = URLComponents(string: uri),
              components.scheme?.lowercased() == "trojan",
              let rawHost = components.host, !rawHost.isEmpty else {
            return nil
        }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let portValue = components.port ?? 443
        guard (1...65535).contains(portValue) else { return nil }

        let password = components.user ?? ""
        guard !password.isEmpty else { return nil }

        var sni = ""
        var skipCertVerify = false
        for item in components.queryItems ?? [] {
            let key = item.name.lowercased()
            let value = item.value ?? ""
            switch key {
            case "sni", "peer", "servername":
                if !value.isEmpty { sni = value }
            case "allowinsecure", "insecure", "skip-cert-verify":
                skipCertVerify = parseBool(value)
            case "type", "security":
                if key == "type", !value.isEmpty, value.lowercased() != "tcp" && value.lowercased() != "original" {
                    return nil
                }
            default:
                break
            }
        }

        let name = (components.percentEncodedFragment.flatMap { $0.removingPercentEncoding } ?? components.fragment ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        return TrojanConfiguration(
            name: name,
            host: host,
            port: UInt16(portValue),
            password: password,
            sni: sni,
            skipCertVerify: skipCertVerify
        )
    }

    private static func splitCSVRespectingQuotes(_ text: String) -> [String] {
        var result: [String] = []
        var current = ""
        var inQuotes = false
        for ch in text {
            if ch == "\"" {
                inQuotes.toggle()
                current.append(ch)
            } else if ch == "," && !inQuotes {
                result.append(current)
                current = ""
            } else {
                current.append(ch)
            }
        }
        result.append(current)
        return result
    }

    private static func unquote(_ value: String) -> String {
        if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") {
            return String(value.dropFirst().dropLast())
        }
        return value
    }

    private static func parseBool(_ value: String) -> Bool {
        switch value.lowercased() {
        case "1", "true", "yes", "on": true
        default: false
        }
    }

    // MARK: - Pure-Swift SHA-224 (RFC 3874 / FIPS 180-4)

    private static let sha224K: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]

    public static func sha224Hex(_ string: String) -> String {
        var bytes = Array(string.utf8)
        let bitLength = UInt64(bytes.count) * 8
        bytes.append(0x80)
        while (bytes.count % 64) != 56 {
            bytes.append(0x00)
        }
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8((bitLength >> UInt64(shift)) & 0xff))
        }

        var h0: UInt32 = 0xc1059ed8
        var h1: UInt32 = 0x367cd507
        var h2: UInt32 = 0x3070dd17
        var h3: UInt32 = 0xf70e5939
        var h4: UInt32 = 0xffc00b31
        var h5: UInt32 = 0x68581511
        var h6: UInt32 = 0x64f98fa7
        var h7: UInt32 = 0xbefa4fa4

        var w = [UInt32](repeating: 0, count: 64)
        for chunkStart in stride(from: 0, to: bytes.count, by: 64) {
            for i in 0..<16 {
                let j = chunkStart + i * 4
                w[i] = (UInt32(bytes[j]) << 24)
                    | (UInt32(bytes[j + 1]) << 16)
                    | (UInt32(bytes[j + 2]) << 8)
                    | UInt32(bytes[j + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var a = h0, b = h1, c = h2, d = h3
            var e = h4, f = h5, g = h6, h = h7

            for i in 0..<64 {
                let S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ ((~e) & g)
                let temp1 = h &+ S1 &+ ch &+ sha224K[i] &+ w[i]
                let S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = S0 &+ maj

                h = g
                g = f
                f = e
                e = d &+ temp1
                d = c
                c = b
                b = a
                a = temp1 &+ temp2
            }

            h0 = h0 &+ a
            h1 = h1 &+ b
            h2 = h2 &+ c
            h3 = h3 &+ d
            h4 = h4 &+ e
            h5 = h5 &+ f
            h6 = h6 &+ g
            h7 = h7 &+ h
        }

        let words = [h0, h1, h2, h3, h4, h5, h6]
        let hexDigits = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(56)
        for word in words {
            for shift in stride(from: 28, through: 0, by: -4) {
                let nibble = Int((word >> UInt32(shift)) & 0x0f)
                out.append(hexDigits[nibble])
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    @inline(__always)
    private static func rotr(_ value: UInt32, _ bits: UInt32) -> UInt32 {
        (value >> bits) | (value << (32 - bits))
    }
}

/// Ordered pool of Trojan nodes with a chosen default node and automatic failover setting.
public struct TrojanPoolConfiguration: Equatable, Sendable, Codable {
    public var nodes: [TrojanConfiguration]
    public var defaultNodeID: String?
    public var autoFailover: Bool

    public init(
        nodes: [TrojanConfiguration],
        defaultNodeID: String? = nil,
        autoFailover: Bool = true
    ) {
        self.nodes = nodes.filter(\.isValid)
        self.defaultNodeID = defaultNodeID
        self.autoFailover = autoFailover
    }

    /// Valid nodes ordered with the user's chosen default node at index 0, followed by backup nodes.
    public var orderedNodes: [TrojanConfiguration] {
        let valid = nodes.filter(\.isValid)
        guard let defaultNodeID,
              let index = valid.firstIndex(where: { $0.id == defaultNodeID }),
              index > 0 else {
            return valid
        }
        var reordered = valid
        let chosen = reordered.remove(at: index)
        reordered.insert(chosen, at: 0)
        return reordered
    }

    public var primaryNode: TrojanConfiguration? {
        orderedNodes.first
    }
}

/// IPC message sent from the host app to the running packet-tunnel extension via `sendProviderMessage`.
public struct TrojanTunnelCommand: Codable, Sendable, Equatable {
    public enum Action: String, Codable, Sendable {
        case status
        case selectNode
        case updatePool
    }

    public var action: Action
    public var nodeID: String?
    public var pool: TrojanPoolConfiguration?

    public init(action: Action, nodeID: String? = nil, pool: TrojanPoolConfiguration? = nil) {
        self.action = action
        self.nodeID = nodeID
        self.pool = pool
    }
}

/// Live status returned by the running packet-tunnel extension.
public struct TrojanTunnelStatus: Codable, Sendable, Equatable {
    public var activeNodeID: String?
    public var activeNodeName: String?
    public var defaultNodeID: String?
    public var failoverCount: Int
    public var autoSwitched: Bool

    public init(
        activeNodeID: String?,
        activeNodeName: String?,
        defaultNodeID: String?,
        failoverCount: Int,
        autoSwitched: Bool
    ) {
        self.activeNodeID = activeNodeID
        self.activeNodeName = activeNodeName
        self.defaultNodeID = defaultNodeID
        self.failoverCount = failoverCount
        self.autoSwitched = autoSwitched
    }
}
