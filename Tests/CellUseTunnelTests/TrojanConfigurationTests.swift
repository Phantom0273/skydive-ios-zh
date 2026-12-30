import Foundation
import Testing
@testable import CellUseTunnel

struct TrojanConfigurationTests {
    @Test func sha224MatchesFIPS180Vectors() {
        #expect(
            TrojanConfiguration.sha224Hex("")
                == "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        )
        #expect(
            TrojanConfiguration.sha224Hex("abc")
                == "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        )
        #expect(
            TrojanConfiguration.sha224Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
                == "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        )
    }

    @Test func parsesMultiLineSurgeNodesAndWrappedLines() throws {
        let clipboard = """
        [Proxy]
        🇺🇸 美国 01 = trojan, 198.51.100.10, 4001, password=00000000-1111-2222-3333-444444444444, sni=example.com, skip-cert-verify=true, udp-relay=true
        🇺🇸 美国 02 = trojan, 198.51.100.10, 4011, password=00000000-1111-2222-3333-444444444444, sni=example.com, skip-cert-verify=true, udp-
        relay=true
        🇺🇸 美国 03 = trojan, 198.51.100.10, 4009, password="00000000-1111-2222-3333-444444444444", sni=example.com, skip-cert-verify=true, udp-relay=true
        HK SS = ss, 203.0.113.5, 8388, encrypt-method=aes-128-gcm, password=test
        WS Node = trojan, 203.0.113.9, 443, password=test, ws=true
        """

        let nodes = TrojanConfiguration.parseAll(clipboard)
        #expect(nodes.count == 3)
        #expect(nodes[0].name == "🇺🇸 美国 01")
        #expect(nodes[0].host == "198.51.100.10")
        #expect(nodes[0].port == 4001)
        #expect(nodes[0].password == "00000000-1111-2222-3333-444444444444")
        #expect(nodes[0].effectiveSNI == "example.com")
        #expect(nodes[0].skipCertVerify == true)
        #expect(nodes[1].port == 4011)
        #expect(nodes[2].port == 4009)
    }

    @Test func parsesTrojanURI() throws {
        let uri = "trojan://test-secret-pw@203.0.113.20:8443?sni=cdn.example.org&allowInsecure=1#%F0%9F%87%BA%F0%9F%87%B8%20US%2001"
        let node = try #require(TrojanConfiguration.parse(uri))
        #expect(node.host == "203.0.113.20")
        #expect(node.port == 8443)
        #expect(node.password == "test-secret-pw")
        #expect(node.effectiveSNI == "cdn.example.org")
        #expect(node.skipCertVerify == true)
        #expect(node.displayName == "🇺🇸 US 01")
    }

    @Test func poolOrderingAndTunnelConfigurationRoundTrip() throws {
        let n1 = TrojanConfiguration(id: "us-1", name: "US 01", host: "198.51.100.10", port: 4001, password: "pw1", sni: "example.com", skipCertVerify: true)
        let n2 = TrojanConfiguration(id: "us-2", name: "US 02", host: "198.51.100.10", port: 4011, password: "pw2", sni: "example.com", skipCertVerify: true)
        let n3 = TrojanConfiguration(id: "us-3", name: "US 03", host: "198.51.100.10", port: 4009, password: "pw3", sni: "example.com", skipCertVerify: true)

        let pool = TrojanPoolConfiguration(nodes: [n1, n2, n3], defaultNodeID: "us-2", autoFailover: true)
        #expect(pool.orderedNodes.map(\.id) == ["us-2", "us-1", "us-3"])

        let config = try TunnelConfiguration.standard.withTrojanPool(pool)
        let decoded = try TunnelConfiguration(providerValues: config.providerValues)
        #expect(decoded == config)
        #expect(decoded.trojanPool?.orderedNodes.first?.id == "us-2")
    }
}
