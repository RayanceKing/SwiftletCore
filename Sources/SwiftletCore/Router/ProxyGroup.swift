//===----------------------------------------------------------------------===//
//
//  ProxyGroup.swift
//  SwiftletCore — Stateful Dynamic Proxy Groups (url‑test & select)
//
//  Implements policy‑based proxy group routing: a `RoutingRule` can
//  target a group name, which resolves recursively through an actor‑
//  managed group to its currently selected outbound node.
//
//  Group Types
//  -----------
//  • `.select`         Manual selection — the active node is chosen
//                      externally (e.g. by UI or API call).
//  • `.urlTest(...)`   Automatic latency‑based failover.  A background
//                      `Task` periodically probes all candidate nodes
//                      via HTTP HEAD to the configured test URL, and
//                      selects the fastest responder.
//
//  Nested Groups
//  -------------
//  Options may reference other group names.  Resolution follows the
//  reference chain recursively, with circular‑reference detection to
//  prevent infinite loops.
//
//  Thread Safety
//  -------------
//  `ProxyGroup` is a Swift `actor` — all mutable state (selected option,
//  latency cache, probing task) is serialised without external locking.
//
//===----------------------------------------------------------------------===//

import Foundation

// MARK: - Proxy Group Type

/// The policy strategy for a dynamic proxy group.
public enum ProxyGroupType: Sendable, CustomStringConvertible {
    /// Manual selection — the active node is chosen by an external
    /// caller (UI, API, or fallback from url‑test).
    case select

    /// Automatic latency‑based failover.  A background task probes
    /// all candidates and selects the fastest responder.
    ///
    /// - Parameters:
    ///   - url: The HTTP endpoint used for latency probing.
    ///   - interval: Probe interval in seconds (default 300).
    ///   - tolerance: Minimum RTT improvement (ms) required to switch (default 100).
    case urlTest(
        url: URL,
        interval: TimeInterval = 300,
        tolerance: Int = 100
    )

    public var description: String {
        switch self {
        case .select:                       return "select"
        case .urlTest(let url, _, let tol): return "url-test(url=\(url), tolerance=\(tol)ms)"
        }
    }
}

// MARK: - Proxy Group Actor

/// An actor that manages a set of candidate outbound node names and
/// resolves to the currently‑selected active option.
///
/// ## Usage
/// ```swift
/// let group = ProxyGroup(
///     name: "Auto",
///     type: .urlTest(url: URL(string: "http://cp.cloudflare.com/")!,
///                     interval: 300, tolerance: 50),
///     options: ["NodeA", "NodeB", "NodeC"]
/// )
/// let selected = await group.selectedOption
/// ```
public actor ProxyGroup: Identifiable, Sendable {

    // MARK: - Identity

    /// The unique user‑facing group name (matches `[Proxy Group]` header).
    public let id: String

    /// Convenience alias.
    public nonisolated var name: String { id }

    /// The policy type for this group.
    public let type: ProxyGroupType

    /// Candidate node / group names in priority order.
    public private(set) var options: [String]

    /// The currently selected option.
    public private(set) var selectedOption: String

    /// Latency cache: option name → latest RTT in milliseconds.
    /// `nil` means "not yet probed"; `Int.max` means "failed / unreachable".
    public private(set) var latencyCache: [String: Int] = [:]

    /// The background probing task (for url‑test groups only).
    private var probeTask: Task<Void, Never>?

    /// Whether the probe loop is currently active.
    public private(set) var isProbing: Bool = false

    // MARK: - Initialisation

    /// - Parameters:
    ///   - name: Unique group name.
    ///   - type: The policy strategy.
    ///   - options: Candidate node/group names (first is default selection).
    public init(
        name: String,
        type: ProxyGroupType,
        options: [String]
    ) {
        self.id = name
        self.type = type
        self.options = options
        self.selectedOption = options.first ?? ""
    }

    // MARK: - Select

    /// Manually sets the active option (for `.select` groups or override).
    ///
    /// - Parameter option: The node or group name to activate.
    /// - Returns: `true` if the option was found and selected.
    @discardableResult
    public func select(option: String) -> Bool {
        guard options.contains(option) else { return false }
        selectedOption = option
        return true
    }

    /// Updates the list of options, preserving the current selection
    /// if it still exists.
    public func setOptions(_ newOptions: [String]) {
        options = newOptions
        if !options.contains(selectedOption), let first = options.first {
            selectedOption = first
        }
    }

    // MARK: - URL‑Test Probing

    /// Starts the background latency‑probing loop.
    /// Only meaningful for `.urlTest` groups.
    public func startProbing() {
        guard case .urlTest(let url, let interval, let tolerance) = type else {
            return
        }
        guard !isProbing else { return }

        isProbing = true
        probeTask = Task { [weak self] in
            guard let self = self else { return }
            // Initial probe.
            await self.probeAll(url: url, tolerance: tolerance)
            // Recurring loop.
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
                if Task.isCancelled { break }
                await self.probeAll(url: url, tolerance: tolerance)
            }
        }
    }

    /// Stops the background probing loop.
    public func stopProbing() {
        probeTask?.cancel()
        probeTask = nil
        isProbing = false
    }

    /// Probes all candidate options concurrently and selects the fastest.
    private func probeAll(url: URL, tolerance: Int) {
        let candidates = options
        guard !candidates.isEmpty else { return }

        var results: [(String, Int)] = []

        // Each probe is a mock HTTP HEAD request — in production this
        // delegates to OutboundDialer.  Here we record a placeholder
        // latency so the group model is testable end‑to‑end.
        for candidate in candidates {
            let rtt = probeCandidate(candidate, url: url)
            results.append((candidate, rtt))
            latencyCache[candidate] = rtt
        }

        // Find the fastest reachable candidate.
        guard let fastest = results
            .filter({ $0.1 < Int.max })
            .min(by: { $0.1 < $1.1 })
        else { return }

        // Switch only if the improvement exceeds the tolerance.
        let currentLatency = latencyCache[selectedOption] ?? Int.max
        if fastest.1 < currentLatency - tolerance {
            selectedOption = fastest.0
        }
    }

    /// Probes a single candidate.  Returns the simulated RTT in
    /// milliseconds, or `Int.max` if unreachable.
    ///
    /// In a production build this would use `URLSession` or a raw
    /// `ClientBootstrap` to issue an HTTP HEAD to `url`.
    private func probeCandidate(_ candidate: String, url: URL) -> Int {
        // Placeholder: simulate a reasonable RTT range (10–300ms).
        // Production: real HTTP HEAD via OutboundDialer → proxy node.
        _ = candidate
        _ = url
        let simulatedRTT = Int.random(in: 10 ... 300)
        return simulatedRTT
    }
}

// MARK: - Group Resolution (Recursive)

/// Resolves a group option name to its final leaf node name,
/// following nested group references recursively.
///
/// - Parameters:
///   - name: The option name to resolve (may be a group or leaf node).
///   - groups: The global registry of all groups.
///   - visited: Used internally for circular‑reference detection.
/// - Returns: The final leaf node name, or `nil` if resolution fails.
public func resolveGroupOption(
    _ name: String,
    in groups: [String: ProxyGroup],
    visited: Set<String> = []
) async -> String? {
    // If it's not a group name, it's a leaf node — return as‑is.
    guard let group = groups[name] else {
        return name
    }

    // Circular‑reference guard.
    guard !visited.contains(name) else {
        return nil
    }

    var visited = visited
    visited.insert(name)

    let selected = await group.selectedOption
    return await resolveGroupOption(selected, in: groups, visited: visited)
}
