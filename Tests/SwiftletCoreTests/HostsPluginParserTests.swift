//===----------------------------------------------------------------------===//
//
//  HostsPluginParserTests.swift
//  SwiftletCoreTests — Plugin Parsing, Hosts Mapping & Merging Tests
//
//  Validates Loon plugin parsing, [Host] block extraction, script
//  configuration detection, manifest merging, and DNS hosts wildcard
//  short‑circuit interception.
//
//  Test Coverage
//  -------------
//  ┌──────────────────────────────────────────┬──────────────────────────────┐
//  │ Test                                     │ What it verifies             │
//  ├──────────────────────────────────────────┼──────────────────────────────┤
//  │ testHostsBlockExactMatch                 │ [Host] exact domain → IP     │
//  │ testHostsBlockWildcard                   │ [Host] wildcard pattern      │
//  │ testHostsBlockMultipleEntries            │ Multiple host entries         │
//  │ testParsePluginMethod                    │ parsePlugin(_:) mini‑config  │
//  │ testParsePluginScriptBlock               │ [Script] within plugin text  │
//  │ testManifestMerging                      │ merging() aggregates all     │
//  │ testMergingPreservesExisting             │ merging() keeps originals    │
//  │ testScriptConfigsParsing                 │ [Script] metadata dicts      │
//  │ testScriptConfigsWithCronExpr            │ Script cron attributes       │
//  │ testDNSHostsExactShortCircuit            │ hosts exact match → skip     │
//  │ testDNSHostsWildcardShortCircuit         │ hosts wildcard → skip        │
//  │ testDNSHostsNoMatchFallsThrough          │ No match → network racing    │
//  │ testDNSHostsIPv6ShortCircuit             │ IPv6 hosts short‑circuit    │
//  │ testDNSHostsSetHostsConvenience          │ setHosts() setter            │
//  │ testParsedManifestTypealias              │ ParsedConfigurationManifest  │
//  └──────────────────────────────────────────┴──────────────────────────────┘
//
//===----------------------------------------------------------------------===//

import XCTest
@testable import SwiftletCore
import Foundation

// MARK: - Hosts Block Parsing Tests

final class HostsBlockParsingTests: XCTestCase {

    /// Verifies exact host‑name → IP mappings from [Host].
    func testHostsBlockExactMatch() {
        let config = """
        [Host]
        google.com = 8.8.8.8
        apple.com = 17.0.0.1
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.hosts["google.com"], "8.8.8.8")
        XCTAssertEqual(result.hosts["apple.com"], "17.0.0.1")
        XCTAssertEqual(result.hosts.count, 2)
    }

    /// Verifies wildcard patterns in [Host].
    func testHostsBlockWildcard() {
        let config = """
        [Host]
        *.test.com = 10.0.0.1
        *.example.org = 192.168.1.1
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.hosts["*.test.com"], "10.0.0.1")
        XCTAssertEqual(result.hosts["*.example.org"], "192.168.1.1")
    }

    /// Verifies multiple host entries including mixed exact and wildcard.
    func testHostsBlockMultipleEntries() {
        let config = """
        [Host]
        exact.com = 1.2.3.4
        *.wild.com = 5.6.7.8
        another.com = 9.9.9.9
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.hosts.count, 3)
    }
}

// MARK: - Plugin Parsing Tests

final class PluginParsingTests: XCTestCase {

    /// Verifies that `parsePlugin()` processes plugin text as a mini‑config.
    func testParsePluginMethod() {
        let pluginText = """
        [MITM]
        hostname = *.plugin.com

        [Host]
        plugin-host.com = 10.10.10.10
        """
        let result = UnifiedConfigurationParser.parsePlugin(pluginText)
        XCTAssertEqual(result.mitmHostnames, ["*.plugin.com"])
        XCTAssertEqual(result.hosts["plugin-host.com"], "10.10.10.10")
    }

    /// Verifies that [Script] blocks within plugin text produce metadata
    /// dictionaries.
    func testParsePluginScriptBlock() {
        let pluginText = """
        [Script]
        MyScript.js, type=cron, cronexpr="0 8 * * *"
        Another.js, type=network-changed, tag=refresh
        """
        let result = UnifiedConfigurationParser.parsePlugin(pluginText)
        XCTAssertEqual(result.scriptConfigs.count, 2)

        let first = result.scriptConfigs[0]
        XCTAssertEqual(first["path"], "MyScript.js")
        XCTAssertEqual(first["type"], "cron")
        XCTAssertEqual(first["cronexpr"], "0 8 * * *")

        let second = result.scriptConfigs[1]
        XCTAssertEqual(second["path"], "Another.js")
        XCTAssertEqual(second["type"], "network-changed")
        XCTAssertEqual(second["tag"], "refresh")
    }
}

// MARK: - Script Configs Tests

final class ScriptConfigsParsingTests: XCTestCase {

    /// Verifies script config entries with cron expression.
    func testScriptConfigsWithCronExpr() {
        let config = """
        [Script]
        health-check.js, type=cron, cronexpr="*/5 * * * *", timeout=10
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.scriptConfigs.count, 1)
        XCTAssertEqual(result.scriptConfigs[0]["path"], "health-check.js")
        XCTAssertEqual(result.scriptConfigs[0]["timeout"], "10")
        XCTAssertEqual(result.scriptConfigs[0]["cronexpr"], "*/5 * * * *")
    }

    /// Verifies multiple script entries.
    func testScriptConfigsMultiple() {
        let config = """
        [Script]
        a.js, type=generic
        b.js, type=cron, cronexpr="0 0 * * *"
        c.js, type=network-changed, tag=update
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.scriptConfigs.count, 3)
    }
}

// MARK: - Manifest Merging Tests

final class ManifestMergingTests: XCTestCase {

    /// Verifies that merging two manifests aggregates all collections.
    func testManifestMerging() {
        let a = UnifiedConfigurationParser.parse("""
        [Proxy]
        NodeA = ss, a.com, 1000, aes-128-gcm, pwd
        [Host]
        host-a.com = 1.1.1.1
        """)

        let b = UnifiedConfigurationParser.parse("""
        [Proxy]
        NodeB = ss, b.com, 2000, chacha20-poly1305, pwd2
        [Host]
        host-b.com = 2.2.2.2
        """)

        let merged = a.merging(b)
        XCTAssertEqual(merged.nodes.count, 2)
        XCTAssertEqual(merged.hosts.count, 2)
        XCTAssertEqual(merged.hosts["host-a.com"], "1.1.1.1")
        XCTAssertEqual(merged.hosts["host-b.com"], "2.2.2.2")
    }

    /// Verifies that merging does not lose the caller's original data.
    func testMergingPreservesExisting() {
        let base = UnifiedConfigurationParser.parse("""
        [Proxy]
        BaseNode = ss, base.com, 1000, aes-128-gcm, basePwd
        [Host]
        base.com = 10.0.0.1
        [MITM]
        hostname = *.base.com
        [Script]
        base.js, type=cron, cronexpr="0 0 * * *"
        """)

        let plugin = UnifiedConfigurationParser.parsePlugin("""
        [Host]
        plugin.com = 10.0.0.2
        [Script]
        plugin.js, type=network-changed
        """)

        let merged = base.merging(plugin)
        XCTAssertEqual(merged.nodes.count, 1)
        XCTAssertEqual(merged.nodes[0].host, "base.com")
        XCTAssertEqual(merged.hosts.count, 2)
        XCTAssertEqual(merged.mitmHostnames.count, 1)
        XCTAssertEqual(merged.scriptConfigs.count, 2)
    }
}

// MARK: - DNS Hosts Short‑Circuit Tests

final class DNSHostsShortCircuitTests: XCTestCase {

    /// Verifies that an exact host match short‑circuits DNS racing.
    func testDNSHostsExactShortCircuit() async throws {
        let client = SecureDNSRacingClient(
            servers: [], // no upstream servers
            hosts: ["example.com": "93.184.216.34"]
        )

        let ip = try await client.resolveA(domain: "example.com")
        // 93.184.216.34 in host byte order: (93 << 24) | (184 << 16) | (216 << 8) | 34
        let expected = (UInt32(93) << 24) | (UInt32(184) << 16) | (UInt32(216) << 8) | UInt32(34)
        XCTAssertEqual(ip, expected)
    }

    /// Verifies that a wildcard host match short‑circuits DNS racing.
    func testDNSHostsWildcardShortCircuit() async throws {
        let client = SecureDNSRacingClient(
            servers: [],
            hosts: ["*.example.com": "10.0.0.99"]
        )

        let ip = try await client.resolveA(domain: "sub.example.com")
        let expected = (UInt32(10) << 24) | (UInt32(0) << 16) | (UInt32(0) << 8) | UInt32(99)
        XCTAssertEqual(ip, expected)
    }

    /// Verifies that a non‑matching host falls through to network racing
    /// (which fails because there are no servers configured).
    func testDNSHostsNoMatchFallsThrough() async {
        let client = SecureDNSRacingClient(
            servers: [],
            hosts: ["other.com": "1.2.3.4"]
        )

        do {
            _ = try await client.resolveA(domain: "unknown.com")
            XCTFail("Should have thrown (no servers configured)")
        } catch {
            // Expected — no servers to fall through to.
        }
    }

    /// Verifies IPv6 hosts short‑circuit.
    func testDNSHostsIPv6ShortCircuit() async throws {
        let client = SecureDNSRacingClient(
            servers: [],
            hosts: ["ipv6.example.com": "2001:0db8:0000:0000:0000:0000:0000:0001"]
        )

        let addr = try await client.resolveAAAA(domain: "ipv6.example.com")
        XCTAssertEqual(addr.upper, UInt64(0x2001_0db8_0000_0000))
        XCTAssertEqual(addr.lower, UInt64(0x0000_0000_0000_0001))
    }

    /// Verifies setHosts convenience setter.
    func testDNSHostsSetHostsConvenience() async throws {
        let client = SecureDNSRacingClient(servers: [])
        await client.setHosts(["newhost.com": "5.5.5.5"])

        let ip = try await client.resolveA(domain: "newhost.com")
        let expected = (UInt32(5) << 24) | (UInt32(5) << 16) | (UInt32(5) << 8) | UInt32(5)
        XCTAssertEqual(ip, expected)
    }

    /// Verifies that the hosts short‑circuit is case‑insensitive.
    func testDNSHostsCaseInsensitive() async throws {
        let client = SecureDNSRacingClient(
            servers: [],
            hosts: ["example.com": "4.4.4.4"]
        )

        let ip = try await client.resolveA(domain: "EXAMPLE.COM")
        let expected = (UInt32(4) << 24) | (UInt32(4) << 16) | (UInt32(4) << 8) | UInt32(4)
        XCTAssertEqual(ip, expected)
    }

    /// Verifies that hosts short‑circuit increments the resolution counter.
    func testDNSHostsIncrementsCounter() async throws {
        let client = SecureDNSRacingClient(
            servers: [],
            hosts: ["counter.com": "1.1.1.1"]
        )
        _ = try await client.resolveA(domain: "counter.com")
        let count = await client.resolutionCount
        XCTAssertEqual(count, 1)
    }
}

// MARK: - Typealias Test

final class ParsedConfigurationManifestTests: XCTestCase {

    /// Verifies the ParsedConfigurationManifest typealias.
    func testParsedManifestTypealias() {
        let manifest: ParsedConfigurationManifest = UnifiedConfigurationParser.parse(
            "[Proxy]\nNS = ss, h, 1, c, p"
        )
        XCTAssertEqual(manifest.nodes.count, 1)
    }
}
