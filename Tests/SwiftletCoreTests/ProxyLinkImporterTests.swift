import Foundation
import Testing
@testable import SwiftletCore

@Suite("Proxy Link Importer")
struct ProxyLinkImporterTests {
    @Test func importsShareLinkIntoProxySection() {
        let credential = Data("aes-256-gcm:secret".utf8).base64EncodedString()
        let result = ProxyLinkImporter.import(
            "ss://\(credential)@edge.example.com:443#Edge%20One"
        )

        #expect(result.rejectedCount == 0)
        #expect(result.proxyLines == [
            "Edge One = ss, edge.example.com, 443, aes-256-gcm, secret"
        ])

        let config = ProxyLinkImporter.appending(result.proxyLines, to: """
        [Proxy]
        Direct = direct

        [Rule]
        FINAL, PROXY
        """)
        let parsed = UnifiedConfigurationParser.parse(config)
        #expect(parsed.nodes.count == 1)
        #expect(parsed.nodes.first?.host == "edge.example.com")
    }

    @Test func importsBase64SubscriptionAndSkipsInvalidEntries() {
        let credential = Data("aes-128-gcm:password".utf8).base64EncodedString()
        let subscription = [
            "ss://\(credential)@one.example.com:8388#One",
            "not-a-link",
            "trojan://hunter2@two.example.com:443?sni=cdn.example.com#Two",
        ].joined(separator: "\n")
        let encoded = Data(subscription.utf8).base64EncodedString()

        let result = ProxyLinkImporter.import(encoded)
        #expect(result.proxyLines.count == 2)
        #expect(result.rejectedCount == 0)

        let config = ProxyLinkImporter.appending(result.proxyLines, to: "")
        let parsed = UnifiedConfigurationParser.parse(config)
        #expect(parsed.nodes.count == 2)
        #expect(parsed.nodes.map(\.host) == ["one.example.com", "two.example.com"])
    }
}
