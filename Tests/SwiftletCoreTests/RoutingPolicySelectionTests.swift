//===----------------------------------------------------------------------===//
//
//  RoutingPolicySelectionTests.swift
//  SwiftletCoreTests — Rule-Driven Node Selection & Real Latency Probing
//
//  Verifies the stage-③ gaps that previously made policy groups decorative:
//
//  • `[Proxy]` declarations keep their names so groups can address nodes.
//  • `[Rule]` targets that name a policy group survive parsing as bindings
//    (and `FINAL,DIRECT` is no longer misread as the default PROXY).
//  • Bindings resolve to the *specific* node a rule selected.
//  • url-test decisions come from an injected real probe, never from a
//    random number, and unmeasurable candidates are marked unreachable.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
import NIOCore
import NIOPosix
@testable import SwiftletCore

// MARK: - Configuration Parsing

@Suite("Configuration policy parsing")
struct ConfigurationPolicyParsingTests {

    @Test func nodeNamesAreRetained() {
        let result = UnifiedConfigurationParser.parse("""
        [Proxy]
        NodeA = ss, a.example.com, 8388, aes-128-gcm, pw1
        NodeB = ss, b.example.com, 8389, aes-256-gcm, pw2
        """)

        #expect(result.nodes.count == 2)
        #expect(result.namedNodes["NodeA"] != nil)
        #expect(result.namedNodes["NodeB"] != nil)
        #expect(result.namedNodes["NodeA"]?.port == 8388)
        #expect(result.namedNodes["NodeB"]?.port == 8389)
    }

    @Test func ruleTargetsBecomePolicyBindings() {
        let result = UnifiedConfigurationParser.parse("""
        [Proxy Group]
        Auto = url-test, N1, N2, url=http://www.gstatic.com/generate_204
        Manual = select, N2, N1
        [Rule]
        DOMAIN-SUFFIX, google.com, Auto
        DOMAIN-KEYWORD, ads, Manual
        FINAL, Manual
        """)

        #expect(result.rules.count == 3)
        #expect(result.rules.allSatisfy { $0.decision == .proxy })
        #expect(result.policyBindings.count == 3)
        #expect(result.policyBindings[0].kind == .domainSuffix)
        #expect(result.policyBindings[0].pattern == "google.com")
        #expect(result.policyBindings[0].groupName == "Auto")
        #expect(result.policyBindings[1].kind == .domainKeyword)
        #expect(result.policyBindings[1].pattern == "ads")
        #expect(result.policyBindings[2].kind == .final)
        #expect(result.policyBindings[2].groupName == "Manual")
        #expect(result.defaultGroupName == "Auto")
    }

    @Test func finalDirectIsHonoured() {
        let result = UnifiedConfigurationParser.parse("""
        [Rule]
        FINAL, DIRECT
        """)

        #expect(result.rules.count == 1)
        if case .domainSuffix(_, let decision) = result.rules[0] {
            #expect(decision == .direct)
        } else {
            Issue.record("Expected a catch-all domainSuffix rule")
        }
        #expect(result.policyBindings.isEmpty)
    }

    @Test func finalGroupTargetProducesFinalBinding() {
        let result = UnifiedConfigurationParser.parse("""
        [Rule]
        FINAL, AutoGroup
        """)

        #expect(result.rules.count == 1)
        #expect(result.policyBindings.count == 1)
        #expect(result.policyBindings[0].kind == .final)
        #expect(result.policyBindings[0].groupName == "AutoGroup")
        #expect(result.rules[0].decision == .proxy)
    }

    @Test func materialisedGroupsKeepURLTestParameters() async {
        let result = UnifiedConfigurationParser.parse("""
        [Proxy Group]
        Auto = url-test, N1, N2, url=http://www.gstatic.com/generate_204, interval=60, tolerance=25
        Manual = select, N2, N1
        """)

        let groups = result.makeProxyGroups()
        #expect(groups.count == 2)

        let autoType = await groups[0].type
        if case .urlTest(let url, let interval, let tolerance) = autoType {
            #expect(url.host == "www.gstatic.com")
            #expect(interval == 60)
            #expect(tolerance == 25)
        } else {
            Issue.record("Expected a urlTest group")
        }

        let manualType = await groups[1].type
        if case .select = manualType {
            // expected
        } else {
            Issue.record("Expected a select group")
        }
    }

    @Test func urlTestWithoutURLDegradesToSelect() async {
        let result = UnifiedConfigurationParser.parse("""
        [Proxy Group]
        Auto = url-test, N1, N2
        """)

        let groups = result.makeProxyGroups()
        #expect(groups.count == 1)
        let type = await groups[0].type
        if case .select = type {
            // No usable test URL → deterministic manual selection,
            // never fabricated latency.
        } else {
            Issue.record("A url-test group without a URL must degrade to select")
        }
    }

    @Test func mergingPreservesPolicyMetadata() {
        let base = UnifiedConfigurationParser.parse("""
        [Proxy]
        N1 = ss, a.example.com, 8388, aes-128-gcm, pw
        [Proxy Group]
        G1 = select, N1
        """)
        let plugin = UnifiedConfigurationParser.parse("""
        [Proxy]
        N2 = ss, b.example.com, 8389, aes-128-gcm, pw
        [Rule]
        DOMAIN-SUFFIX, x.example.com, G1
        """)

        let merged = base.merging(plugin)
        #expect(merged.nodes.count == 2)
        #expect(merged.namedNodes.count == 2)
        #expect(merged.proxyGroups.count == 1)
        #expect(merged.policyBindings.count == 1)
        #expect(merged.defaultGroupName == "G1")
    }
}

// MARK: - Binding Matching

@Suite("Rule policy binding matching")
struct RoutingPolicyBindingTests {

    private let bindings: [RoutingPolicyBinding] = [
        .init(kind: .domainSuffix, pattern: "example.com", groupName: "Generic"),
        .init(kind: .domainSuffix, pattern: "mail.example.com", groupName: "Mail"),
        .init(kind: .domainKeyword, pattern: "cdn", groupName: "CDN"),
        .init(kind: .final, groupName: "Fallback"),
    ]

    @Test func longestSuffixWins() {
        #expect(bindings.matchingPolicy(forDomain: "mail.example.com") == "Mail")
        #expect(bindings.matchingPolicy(forDomain: "www.example.com") == "Generic")
    }

    @Test func keywordAndFinalFallbacks() {
        #expect(bindings.matchingPolicy(forDomain: "cdn.other.org") == "CDN")
        #expect(bindings.matchingPolicy(forDomain: "unrelated.org") == "Fallback")
        #expect(bindings.matchingPolicy(forDomain: nil) == "Fallback")
    }

    @Test func engineRegistryUsesSameMatchingRules() async {
        let engine = RoutingEngine()
        for binding in bindings { await engine.registerPolicy(binding) }
        let resolved = await engine.policyGroup(forDomain: "mail.example.com")
        #expect(resolved == "Mail")

        await engine.reset()
        let afterReset = await engine.policyGroup(forDomain: "mail.example.com")
        #expect(afterReset == nil)
    }
}

// MARK: - Outbound Selection

@Suite("Outbound node selection")
struct OutboundNodeSelectionTests {

    private func node(_ host: String) -> ProxyNodeConfiguration {
        .shadowsocks(
            host: host, port: 8388,
            cipher: "aes-128-gcm", password: "pw",
            obfsMode: nil, obfsHost: nil
        )
    }

    @Test func ruleBindingSelectsItsOwnGroupNode() async {
        let a = node("a.example.com")
        let b = node("b.example.com")

        let engine = RoutingEngine()
        await engine.add(rule: .domainSuffix("mail.example.com", decision: .proxy))
        await engine.registerGroup(
            ProxyGroup(name: "Mail", type: .select, options: ["NodeB"])
        )
        await engine.registerPolicy(
            RoutingPolicyBinding(
                kind: .domainSuffix,
                pattern: "mail.example.com",
                groupName: "Mail"
            )
        )

        let factory = OutboundPipelineFactory(
            nodes: [a],
            namedNodes: ["NodeA": a, "NodeB": b],
            routingEngine: engine,
            defaultGroupName: "Fallback"
        )

        let selection = await factory.select(
            for: ProxyTarget(host: "mail.example.com", port: 443)
        )
        #expect(selection == .proxy(b))
    }

    @Test func defaultGroupUsedWhenNoRuleBindsOne() async {
        let a = node("a.example.com")
        let b = node("b.example.com")

        let engine = RoutingEngine()
        await engine.registerGroup(
            ProxyGroup(name: "Fallback", type: .select, options: ["NodeB"])
        )
        let factory = OutboundPipelineFactory(
            nodes: [a],
            namedNodes: ["NodeA": a, "NodeB": b],
            routingEngine: engine,
            defaultGroupName: "Fallback"
        )

        let selection = await factory.select(
            for: ProxyTarget(host: "unrelated.example.org", port: 443)
        )
        #expect(selection == .proxy(b))
    }

    @Test func unresolvedGroupFallsBackToFirstNode() async {
        let a = node("a.example.com")
        let b = node("b.example.com")

        let factory = OutboundPipelineFactory(
            nodes: [a],
            namedNodes: ["NodeA": a, "NodeB": b],
            routingEngine: RoutingEngine(),
            defaultGroupName: "NotRegistered"
        )

        let selection = await factory.select(
            for: ProxyTarget(host: "unrelated.example.org", port: 443)
        )
        #expect(selection == .proxy(a))
    }

    @Test func bindingsSuppliedDirectlyAvoidActorHop() async {
        let a = node("a.example.com")
        let b = node("b.example.com")

        // NetworkExtension supplies bindings synchronously via the factory.
        let factory = OutboundPipelineFactory(
            nodes: [a],
            namedNodes: ["NodeA": a, "NodeB": b],
            defaultGroupName: "Default",
            policyBindings: [
                .init(kind: .domainSuffix, pattern: "cdn.example.org", groupName: "NodeB")
            ]
        )

        let selection = await factory.select(
            for: ProxyTarget(host: "cdn.example.org", port: 443)
        )
        #expect(selection == .proxy(b))
    }

    @Test func blockAndDirectRulesAreHonoured() async {
        let a = node("a.example.com")
        let engine = RoutingEngine()
        await engine.add(rule: .domainSuffix("blocked.example.com", decision: .block))
        await engine.add(rule: .domainSuffix("local.example.com", decision: .direct))

        let factory = OutboundPipelineFactory(nodes: [a], routingEngine: engine)

        let blocked = await factory.select(
            for: ProxyTarget(host: "blocked.example.com", port: 80)
        )
        #expect(blocked == .blocked("blocked.example.com"))

        let direct = await factory.select(
            for: ProxyTarget(host: "local.example.com", port: 80)
        )
        #expect(direct == .direct)
    }
}

// MARK: - Real Latency Probing

@Suite("Real latency probing")
struct RealLatencyProbeTests {

    private func urlTestGroup() -> ProxyGroup {
        ProxyGroup(
            name: "Auto",
            type: .urlTest(
                url: URL(string: "http://www.gstatic.com/generate_204")!,
                interval: 300,
                tolerance: 10
            ),
            options: ["Slow", "Fast", "Dead"]
        )
    }

    @Test func injectedProbeSelectsFastestCandidate() async {
        let group = urlTestGroup()
        await group.setProbe { candidate, _ in
            switch candidate {
            case "Slow": return 150
            case "Fast": return 20
            default:     return Int.max
            }
        }

        await group.probeNow()

        let cache = await group.latencyCache
        #expect(cache["Slow"] == 150)
        #expect(cache["Fast"] == 20)
        #expect(cache["Dead"] == Int.max)

        let selected = await group.selectedOption
        #expect(selected == "Fast")
    }

    @Test func withoutProbeEveryCandidateIsUnreachable() async {
        let group = urlTestGroup()
        await group.probeNow()

        let cache = await group.latencyCache
        #expect(cache["Slow"] == Int.max)
        #expect(cache["Fast"] == Int.max)
        #expect(cache["Dead"] == Int.max)

        // No synthetic latency, so no failover and no bogus switch.
        let selected = await group.selectedOption
        #expect(selected == "Slow")
    }

    @Test func tolerancePreventsFlapping() async {
        let group = urlTestGroup()
        await group.setProbe { candidate, _ in
            candidate == "Fast" ? 145 : 150
        }
        await group.probeNow()

        // 145 ms is not > 10 ms better than the selected 150 ms.
        let selected = await group.selectedOption
        #expect(selected == "Slow")
    }

    @Test func unknownCandidateIsUnreachableWithoutNetworkIO() async throws {
        let loopGroup = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let probe = ProxyNodeLatencyProbe.make(
            group: loopGroup,
            namedNodes: [:],
            timeoutSeconds: 1
        )
        let rtt = await probe(
            "MissingNode",
            URL(string: "http://example.com/generate_204")!
        )
        try? await loopGroup.shutdownGracefully()
        #expect(rtt == Int.max)
    }
}
