//===----------------------------------------------------------------------===//
//
//  ProxyGroupDynamicTests.swift
//  SwiftletCoreTests — Dynamic Proxy Group (url‑test & select) Unit Tests
//
//  Validates ProxyGroup actor lifecycle, select/url‑test semantics,
//  nested group resolution, configuration parsing for [Proxy Group],
//  and RoutingEngine integration.
//
//  Test Coverage
//  -------------
//  ┌──────────────────────────────────────────┬──────────────────────────────┐
//  │ Test                                     │ What it verifies             │
//  ├──────────────────────────────────────────┼──────────────────────────────┤
//  │ testSelectGroup                          │ Manual select operation      │
//  │ testSelectInvalidOption                  │ Invalid select rejection     │
//  │ testSelectDefaultOption                  │ Default = first option       │
//  │ testSelectSetOptions                     │ setOptions preserves selection│
//  │ testSelectSetOptionsRemovesCurrent       │ Falls back when option removed│
//  │ testURLTestGroupType                     │ URL‑test type fields          │
//  │ testURLTestProbingUpdatesSelection       │ Background probe loop        │
//  │ testURLTestStopProbing                   │ Cancel probe task            │
//  │ testResolveGroupOption_nested            │ Nested group resolution      │
//  │ testResolveGroupOption_circular          │ Circular reference guard      │
//  │ testResolveGroupOption_leafNode          │ Non‑group passes through     │
//  │ testParseProxyGroupBlock_select          │ [Proxy Group] select parse   │
//  │ testParseProxyGroupBlock_urlTest         │ [Proxy Group] url‑test parse │
//  │ testParseProxyGroupBlock_missingOptions  │ Malformed group skip         │
//  │ testRoutingEngineGroupRegistry           │ Register & resolve group     │
//  └──────────────────────────────────────────┴──────────────────────────────┘
//
//===----------------------------------------------------------------------===//

import XCTest
@testable import SwiftletCore
import Foundation

// MARK: - Select Group Tests

final class ProxyGroupSelectTests: XCTestCase {

    /// Verifies that a select group's default option is the first in the list.
    func testSelectDefaultOption() async {
        let group = ProxyGroup(
            name: "TestSelect",
            type: .select,
            options: ["NodeA", "NodeB", "NodeC"]
        )

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "NodeA")
    }

    /// Verifies that manually selecting an existing option works.
    func testSelectGroup() async {
        let group = ProxyGroup(
            name: "ManualGroup",
            type: .select,
            options: ["Primary", "Secondary", "Tertiary"]
        )

        let ok = await group.select(option: "Secondary")
        XCTAssertTrue(ok)

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "Secondary")
    }

    /// Verifies that selecting an unknown option returns false.
    func testSelectInvalidOption() async {
        let group = ProxyGroup(
            name: "Strict",
            type: .select,
            options: ["Only"]
        )

        let ok = await group.select(option: "NonExistent")
        XCTAssertFalse(ok)

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "Only")  // unchanged
    }

    /// Verifies that setOptions preserves the current selection.
    func testSelectSetOptions() async {
        let group = ProxyGroup(
            name: "Update",
            type: .select,
            options: ["A", "B", "C"]
        )
        await group.select(option: "B")
        await group.setOptions(["A", "B", "C", "D"])

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "B")
    }

    /// Verifies that setOptions falls back to the first option when
    /// the current selection is removed.
    func testSelectSetOptionsRemovesCurrent() async {
        let group = ProxyGroup(
            name: "Remove",
            type: .select,
            options: ["X", "Y", "Z"]
        )
        await group.select(option: "Z")
        await group.setOptions(["A", "B"])

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "A")
    }
}

// MARK: - URL‑Test Group Tests

final class ProxyGroupURLTestTests: XCTestCase {

    /// Verifies that a url‑test group has the correct type fields.
    func testURLTestGroupType() async {
        let group = ProxyGroup(
            name: "SpeedTest",
            type: .urlTest(
                url: URL(string: "http://cp.cloudflare.com/")!,
                interval: 120,
                tolerance: 30
            ),
            options: ["Fast", "Medium", "Slow"]
        )

        let selected = await group.selectedOption
        XCTAssertEqual(selected, "Fast")  // default = first option

        if case .urlTest(let url, let interval, let tolerance) = await group.type {
            XCTAssertEqual(url.absoluteString, "http://cp.cloudflare.com/")
            XCTAssertEqual(interval, 120)
            XCTAssertEqual(tolerance, 30)
        } else {
            XCTFail("Expected urlTest type")
        }
    }

    /// Verifies that the background probing loop starts and can be
    /// stopped cleanly.
    func testURLTestProbingUpdatesSelection() async {
        let group = ProxyGroup(
            name: "ProbeGroup",
            type: .urlTest(
                url: URL(string: "http://www.gstatic.com/generate_204")!,
                interval: 0.001,  // ultra‑fast for testing
                tolerance: 0       // zero tolerance → always switch
            ),
            options: ["NodeX", "NodeY", "NodeZ"]
        )

        await group.startProbing()
        // Give the probe loop a moment to fire.
        try? await Task.sleep(nanoseconds: 50_000_000)  // 50ms

        let probing = await group.isProbing
        XCTAssertTrue(probing)

        let selected = await group.selectedOption
        XCTAssertFalse(selected.isEmpty)

        let cache = await group.latencyCache
        XCTAssertFalse(cache.isEmpty, "Latency cache should be populated after probe")

        await group.stopProbing()
        let stopped = await group.isProbing
        XCTAssertFalse(stopped)
    }

    /// Verifies that stopProbing cancels cleanly even if not started.
    func testURLTestStopProbing() async {
        let group = ProxyGroup(
            name: "StopTest",
            type: .urlTest(
                url: URL(string: "http://example.com/")!,
                interval: 300,
                tolerance: 100
            ),
            options: ["A", "B"]
        )

        await group.stopProbing()
        let probing = await group.isProbing
        XCTAssertFalse(probing)
    }

    /// Verifies that latency cache entries are set after probing.
    func testURLLatencyCachePopulated() async {
        let group = ProxyGroup(
            name: "CacheGroup",
            type: .urlTest(
                url: URL(string: "http://localhost/")!,
                interval: 0.001,
                tolerance: 0
            ),
            options: ["N1", "N2"]
        )

        await group.startProbing()
        try? await Task.sleep(nanoseconds: 50_000_000)

        let cache = await group.latencyCache
        XCTAssertTrue(cache.keys.contains("N1"))
        XCTAssertTrue(cache.keys.contains("N2"))

        await group.stopProbing()
    }
}

// MARK: - Recursive Group Resolution Tests

final class ProxyGroupResolutionTests: XCTestCase {

    /// Verifies that a nested group chain resolves to the leaf node.
    func testResolveGroupOption_nested() async {
        let leafA = ProxyGroup(name: "NodeA", type: .select, options: ["FinalNode"])
        let groupB = ProxyGroup(name: "GroupB", type: .select, options: ["NodeA"])

        let groups: [String: ProxyGroup] = [
            "NodeA": leafA,
            "GroupB": groupB,
        ]

        let resolved = await resolveGroupOption("GroupB", in: groups)
        XCTAssertEqual(resolved, "FinalNode")
    }

    /// Verifies that circular references are detected and
    /// return nil rather than looping infinitely.
    func testResolveGroupOption_circular() async {
        let circleA = ProxyGroup(name: "CircleA", type: .select, options: ["CircleB"])
        let circleB = ProxyGroup(name: "CircleB", type: .select, options: ["CircleA"])

        let groups: [String: ProxyGroup] = [
            "CircleA": circleA,
            "CircleB": circleB,
        ]

        let resolved = await resolveGroupOption("CircleA", in: groups)
        XCTAssertNil(resolved, "Circular reference must return nil")
    }

    /// Verifies that a leaf node name (not a group) passes through
    /// unchanged.
    func testResolveGroupOption_leafNode() async {
        let groups: [String: ProxyGroup] = [:]
        let resolved = await resolveGroupOption("DirectNode", in: groups)
        XCTAssertEqual(resolved, "DirectNode")
    }

    /// Verifies deep nesting (3 levels) resolves correctly.
    func testResolveGroupOption_deepNesting() async {
        let leaf = ProxyGroup(name: "Leaf", type: .select, options: ["ActualNode"])
        let mid  = ProxyGroup(name: "Mid",  type: .select, options: ["Leaf"])
        let top  = ProxyGroup(name: "Top",  type: .select, options: ["Mid"])

        let groups: [String: ProxyGroup] = [
            "Leaf": leaf, "Mid": mid, "Top": top,
        ]

        let resolved = await resolveGroupOption("Top", in: groups)
        XCTAssertEqual(resolved, "ActualNode")
    }
}

// MARK: - UnifiedConfigurationParser Group Tests

final class ProxyGroupParserTests: XCTestCase {

    /// Verifies parsing a select group from [Proxy Group].
    func testParseProxyGroupBlock_select() {
        let config = """
        [Proxy Group]
        Manual = select, NodeA, NodeB, NodeC
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.proxyGroups.count, 1)

        let group = result.proxyGroups[0]
        XCTAssertEqual(group.name, "Manual")
        XCTAssertEqual(group.type, "select")
        XCTAssertEqual(group.options, ["NodeA", "NodeB", "NodeC"])
        XCTAssertNil(group.url)
    }

    /// Verifies parsing a url‑test group from [Proxy Group].
    func testParseProxyGroupBlock_urlTest() {
        let config = """
        [Proxy Group]
        AutoSwitch = url-test, FastNode, SlowNode, BackupNode, url=http://www.gstatic.com/generate_204, interval=120, tolerance=50
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.proxyGroups.count, 1)

        let group = result.proxyGroups[0]
        XCTAssertEqual(group.name, "AutoSwitch")
        XCTAssertEqual(group.type, "url-test")
        XCTAssertEqual(group.options, ["FastNode", "SlowNode", "BackupNode"])
        XCTAssertEqual(group.url, "http://www.gstatic.com/generate_204")
        XCTAssertEqual(group.interval, 120)
        XCTAssertEqual(group.tolerance, 50)
    }

    /// Verifies that a proxy group with no options is skipped gracefully.
    func testParseProxyGroupBlock_missingOptions() {
        let config = """
        [Proxy Group]
        BadGroup = select, url=http://example.com/
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.proxyGroups.count, 0)
        XCTAssertTrue(result.diagnostics.contains {
            $0.contains("no options")
        })
    }

    /// Verifies parsing multiple groups in one block.
    func testParseProxyGroupBlock_multipleGroups() {
        let config = """
        [Proxy Group]
        G1 = select, A, B
        G2 = url-test, X, Y, Z, url=http://test.com/, interval=60
        G3 = select, Single
        """
        let result = UnifiedConfigurationParser.parse(config)
        XCTAssertEqual(result.proxyGroups.count, 3)
    }
}

// MARK: - RoutingEngine Group Registry Tests

final class RoutingEngineGroupTests: XCTestCase {

    /// Verifies that registering a group and resolving it works.
    func testRoutingEngineGroupRegistry() async {
        let engine = RoutingEngine()

        let group = ProxyGroup(
            name: "PrimaryGroup",
            type: .select,
            options: ["NodeOne", "NodeTwo"]
        )
        await engine.registerGroup(group)

        let resolved = await engine.resolveGroup("PrimaryGroup")
        XCTAssertEqual(resolved, "NodeOne")  // default = first option

        // Change selection and re‑resolve.
        await group.select(option: "NodeTwo")
        let resolved2 = await engine.resolveGroup("PrimaryGroup")
        XCTAssertEqual(resolved2, "NodeTwo")
    }

    /// Verifies that an unresolved group name returns itself.
    func testRoutingEngine_resolveNonGroup() async {
        let engine = RoutingEngine()
        let resolved = await engine.resolveGroup("DirectNode")
        XCTAssertEqual(resolved, "DirectNode")
    }

    /// Verifies that engine.reset() clears groups.
    func testRoutingEngineResetClearsGroups() async {
        let engine = RoutingEngine()
        let group = ProxyGroup(name: "G", type: .select, options: ["N"])
        await engine.registerGroup(group)
        await engine.reset()

        let resolved = await engine.resolveGroup("G")
        XCTAssertEqual(resolved, "G")  // no longer a group — passthrough
    }

    /// Verifies that selectOption changes the active group selection.
    func testSelectOption_success() async throws {
        let engine = RoutingEngine()
        let group = ProxyGroup(name: "MyGroup", type: .select, options: ["A", "B", "C"])
        await engine.registerGroup(group)

        // Default is "A".
        let before = await engine.resolveGroup("MyGroup")
        XCTAssertEqual(before, "A")

        // Select "B".
        try await engine.selectOption(inGroup: "MyGroup", optionName: "B")
        let after = await engine.resolveGroup("MyGroup")
        XCTAssertEqual(after, "B")
    }

    /// Verifies that selectOption throws when the group is not found.
    func testSelectOption_groupNotFound() async {
        let engine = RoutingEngine()
        do {
            try await engine.selectOption(inGroup: "NonExistent", optionName: "X")
            XCTFail("Expected groupNotFound error")
        } catch {
            XCTAssertTrue(String(describing: error).contains("NonExistent"))
        }
    }

    /// Verifies that selectOption throws when the option is not in the group.
    func testSelectOption_optionNotFound() async {
        let engine = RoutingEngine()
        let group = ProxyGroup(name: "G", type: .select, options: ["Only"])
        await engine.registerGroup(group)

        do {
            try await engine.selectOption(inGroup: "G", optionName: "Unknown")
            XCTFail("Expected optionNotFound error")
        } catch {
            XCTAssertTrue(String(describing: error).contains("Unknown"))
            XCTAssertTrue(String(describing: error).contains("G"))
        }
    }

    /// Verifies concurrent selectOption calls don't corrupt state.
    func testSelectOption_concurrentSafety() async throws {
        let engine = RoutingEngine()
        let group = ProxyGroup(name: "Concurrent", type: .select, options: ["X", "Y", "Z"])
        await engine.registerGroup(group)

        // Fire multiple concurrent selections.
        await withTaskGroup(of: Void.self) { tg in
            for opt in ["Y", "Z", "X", "Y", "Z"] {
                tg.addTask {
                    _ = try? await engine.selectOption(inGroup: "Concurrent", optionName: opt)
                }
            }
        }

        // State should be consistent — one of X, Y, Z.
        let selected = await engine.resolveGroup("Concurrent")
        XCTAssertTrue(["X", "Y", "Z"].contains(selected))
    }

    /// Verifies selectOption works with url‑test groups.
    func testSelectOption_urlTestGroup() async throws {
        let engine = RoutingEngine()
        let group = ProxyGroup(
            name: "AutoGroup",
            type: .urlTest(url: URL(string: "http://test.com/")!, interval: 300, tolerance: 50),
            options: ["Fast", "Backup"]
        )
        await engine.registerGroup(group)
        await group.stopProbing()

        try await engine.selectOption(inGroup: "AutoGroup", optionName: "Backup")
        let selected = await engine.resolveGroup("AutoGroup")
        XCTAssertEqual(selected, "Backup")
    }

    /// Verifies error description formatting.
    func testRoutingEngineErrorDescriptions() {
        let e1 = RoutingEngineError.groupNotFound("testGroup")
        XCTAssertTrue(e1.description.contains("testGroup"))

        let e2 = RoutingEngineError.optionNotFound("opt", in: "grp")
        XCTAssertTrue(e2.description.contains("opt"))
        XCTAssertTrue(e2.description.contains("grp"))
    }
}
