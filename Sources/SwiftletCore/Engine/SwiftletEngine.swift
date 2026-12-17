//===----------------------------------------------------------------------===//
//
//  SwiftletEngine.swift
//  SwiftletCore — Unified Kernel Interface Facade
//
//  A high‑level, thread‑safe entry point that abstracts the underlying
//  SwiftNIO event loops, handler plumbing, and protocol outbound
//  machinery behind simple API verbs.  Client applications drive the
//  entire proxy engine lifecycle through `start()` and `shutdown()`.
//
//  Architecture
//  ------------
//  ```
//  ┌─────────────────────────────────────────────────────────────────┐
//  │                     SwiftletEngine (Actor)                       │
//  │                                                                  │
//  │  ┌──────────┐  ┌────────────┐  ┌──────────────┐                │
//  │  │EventLoop  │  │ Routing    │  │ DNS Racing   │                │
//  │  │Group (1)  │  │ Engine     │  │ Client       │                │
//  │  └──────────┘  └────────────┘  └──────────────┘                │
//  │                                                                  │
//  │  ┌──────────────┐  ┌──────────────────────────────────────────┐ │
//  │  │ Connection   │  │ Inbound Servers (SOCKS5 + HTTP CONNECT)   │ │
//  │  │ Pool         │  │                                          │ │
//  │  └──────────────┘  └──────────────────────────────────────────┘ │
//  └─────────────────────────────────────────────────────────────────┘
//  ```
//
//  Thread Safety
//  -------------
//  `SwiftletEngine` is a `final class` marked `@unchecked Sendable`.
//  All mutable state is confined to the engine's serial initialisation
//  and shutdown paths.  The underlying event‑loop group, connection
//  pool, and routing engine are separately Sendable‑safe.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation

// MARK: - Engine State

/// The lifecycle state of the engine.
public enum SwiftletEngineState: Sendable, Equatable, CustomStringConvertible {
    case idle
    case starting
    case running
    case reloading
    case stopping
    case stopped

    public var description: String {
        switch self {
        case .idle:     return "idle"
        case .starting: return "starting"
        case .running:  return "running"
        case .reloading: return "reloading"
        case .stopping: return "stopping"
        case .stopped:  return "stopped"
        }
    }
}

// MARK: - Engine Error

public enum SwiftletEngineError: Error, Sendable, CustomStringConvertible {
    case alreadyRunning
    case notRunning
    case shutdownTimeout
    case bindFailed(port: UInt16, reason: String)
    case invalidConfiguration(String)
    case operationInProgress

    public var description: String {
        switch self {
        case .alreadyRunning:   return "Engine is already running"
        case .notRunning:       return "Engine is not running"
        case .shutdownTimeout:  return "Graceful shutdown timed out"
        case .bindFailed(let port, let reason):
            return "Failed to bind local proxy listener on port \(port): \(reason)"
        case .invalidConfiguration(let reason):
            return "Invalid proxy configuration: \(reason)"
        case .operationInProgress:
            return "A lifecycle operation is in progress"
        }
    }
}

// MARK: - Swiftlet Engine

/// The central orchestration facade for the SwiftletCore proxy kernel.
///
/// ## Usage
/// ```swift
/// let nodes: [ProxyNodeConfiguration] = [...]
/// let rules: [RoutingRule] = [...]
/// let engine = SwiftletEngine()
/// try await engine.start(nodes: nodes, rules: rules)
/// // ... proxy traffic flows ...
/// try await engine.shutdown()
/// ```
///
/// ## From Subscription URIs
/// ```swift
/// try await engine.start(
///     subscriptionURIs: ["ss://...", "vmess://..."],
///     rules: [.defaultProxy]
/// )
/// ```
public final class SwiftletEngine: @unchecked Sendable {

    // MARK: - State

    /// The current lifecycle state.
    public private(set) var state: SwiftletEngineState = .idle

    // MARK: - Event Loop

    /// Single‑thread event loop group for I/O (1 thread → 5‑8 MB profile).
    private var eventLoopGroup: MultiThreadedEventLoopGroup?

    // MARK: - Sub‑components

    /// The central routing engine (radix tree + rule matching).
    private var routingEngine: RoutingEngine?

    /// The encrypted DNS racing client.
    private var dnsRacingClient: SecureDNSRacingClient?

    /// The outbound connection pool (channel reuse).
    private var connectionPool: OutboundConnectionPool?

    /// Main-path diagnostics: session tracker, connection pool and PCAP tap.
    /// Exposed so a host app can enable capture or query live snapshots.
    public var instrumentation: SessionInstrumentation = .shared

    /// Connection reuse policy applied by the unified outbound factory.
    public var reusePolicy: ConnectionReusePolicy = .disabled

    /// Optional replayable session pipeline required by `.optIn` reuse.
    public var reusableSession: ReusableOutboundSession?

    /// The unified outbound pipeline shared by every inbound path.
    public private(set) var outboundFactory: OutboundPipelineFactory?

    /// Optional Fake-IP pool used for domain restoration on outbound dials.
    public private(set) var fakeIPManager: FakeIPPoolManager?

    /// Policy groups with an active url-test probe loop.  Retained so
    /// `shutdown()` can cancel their background tasks.
    private var policyGroups: [ProxyGroup] = []
    private let pipelineSlot = EnginePipelineSlot()
    private var requestedSocksPort: UInt16 = 0
    private var requestedHTTPPort: UInt16 = 0

    // MARK: - Channel References

    /// The SOCKS5 inbound server channel.
    private var socks5Channel: Channel?

    /// The HTTP CONNECT inbound server channel.
    private var httpChannel: Channel?

    // MARK: - Configuration Cache

    /// The proxy nodes currently loaded.
    public private(set) var nodes: [ProxyNodeConfiguration] = []

    /// The routing rules currently loaded.
    public private(set) var rules: [RoutingRule] = []

    /// The local SOCKS5 listen port, or 0 if not started.
    public private(set) var localSocksPort: UInt16 = 0

    /// The local HTTP proxy listen port, or 0 if not started.
    public private(set) var localHttpPort: UInt16 = 0
    public private(set) var startedAt: Date?

    // MARK: - Initialisation

    public init() {}

    /// Starts the engine from the canonical platform-independent model.
    public func start(configuration: ProxyConfiguration) async throws {
        try configuration.validate()
        try await start(
            nodes: configuration.nodes,
            rules: configuration.rules,
            localSocksPort: configuration.localSocksPort,
            localHttpPort: configuration.localHttpPort,
            namedNodes: configuration.namedNodes,
            defaultGroupName: configuration.defaultGroupName,
            fakeIPManager: configuration.fakeIPManager,
            proxyGroups: configuration.proxyGroups,
            policyBindings: configuration.policyBindings
        )
    }

    public func status() async -> EngineStatus {
        let active = await instrumentation.tracker.activeSnapshots
        return EngineStatus(
            state: state,
            nodeCount: nodes.count,
            ruleCount: rules.count,
            activeConnections: active.count,
            totalConnections: await instrumentation.tracker.totalSessionsCreated,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort,
            startedAt: startedAt
        )
    }

    public func activeConnections() async -> [SessionSnapshot] {
        await instrumentation.tracker.activeSnapshots
    }

    public func trafficStatistics() async -> TrafficStatistics {
        await instrumentation.tracker.trafficStatistics()
    }

    // MARK: - Start (Configuration Nodes)

    /// Boots the entire proxy engine from a list of parsed proxy node
    /// configurations and routing rules.
    ///
    /// - Parameters:
    ///   - nodes: The outbound proxy node configurations.
    ///   - rules: Routing rules for traffic classification.
    ///   - localSocksPort: Local SOCKS5 listen port (default 1080).
    ///   - localHttpPort: Local HTTP proxy listen port (default 8080).
    public func start(
        nodes: [ProxyNodeConfiguration],
        rules: [RoutingRule],
        localSocksPort: UInt16 = 1080,
        localHttpPort: UInt16 = 8080,
        namedNodes: [String: ProxyNodeConfiguration] = [:],
        defaultGroupName: String? = nil,
        fakeIPManager: FakeIPPoolManager? = nil,
        proxyGroups: [ProxyGroup] = [],
        policyBindings: [RoutingPolicyBinding] = []
    ) async throws {
        guard state == .idle || state == .stopped else {
            throw SwiftletEngineError.alreadyRunning
        }
        try ProxyConfiguration(
            nodes: nodes,
            namedNodes: namedNodes,
            rules: rules,
            proxyGroups: proxyGroups,
            policyBindings: policyBindings,
            defaultGroupName: defaultGroupName,
            fakeIPManager: fakeIPManager,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        ).validate()
        state = .starting

        self.nodes = nodes
        self.rules = rules
        self.localSocksPort = localSocksPort
        self.localHttpPort = localHttpPort
        self.requestedSocksPort = localSocksPort
        self.requestedHTTPPort = localHttpPort
        self.fakeIPManager = fakeIPManager

        // ---- 1.  Event loop group ---------------------------------------
        let elg = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        self.eventLoopGroup = elg

        // ---- 2.  DNS racing client --------------------------------------
        let dnsClient = SecureDNSRacingClient()
        self.dnsRacingClient = dnsClient

        // ---- 3.  Routing engine -----------------------------------------
        let re = RoutingEngine()
        self.routingEngine = re

        // ---- 4.  Connection pool ----------------------------------------
        let pool = instrumentation.pool
        self.connectionPool = pool

        // ---- 5.  Prime routing table + policy groups --------------------
        for rule in rules {
            await re.add(rule: rule)
        }
        if let fakeIPManager {
            await re.setFakeIPManager(fakeIPManager)
        }
        for binding in policyBindings {
            await re.registerPolicy(binding)
        }
        for group in proxyGroups {
            await re.registerGroup(group)
        }

        // ---- 5b. Real latency probes for url-test groups ----------------
        // The probe dials each candidate through the same
        // ProxyConnectionFactory that carries production traffic.  Without
        // an injected probe a url-test group reports every candidate
        // unreachable instead of inventing a synthetic RTT.
        if !proxyGroups.isEmpty {
            self.policyGroups = proxyGroups
            let probe = ProxyNodeLatencyProbe.make(
                group: elg,
                namedNodes: namedNodes
            )
            for group in proxyGroups {
                await group.setProbe(probe)
                await group.startProbing()
            }
        }

        // ---- 6.  Unified outbound pipeline ------------------------------
        // Both inbound listeners and the TUN path must dial through this
        // factory so routing and the protocol handler chain stay identical.
        let factory = OutboundPipelineFactory(
            nodes: nodes,
            namedNodes: namedNodes,
            routingEngine: re,
            defaultGroupName: defaultGroupName,
            fakeIPManager: fakeIPManager,
            policyBindings: policyBindings,
            instrumentation: instrumentation,
            reusePolicy: reusePolicy,
            reusableSession: reusableSession
        )
        self.outboundFactory = factory
        pipelineSlot.replace(factory)
        let slot = pipelineSlot
        let connector: SwiftletUpstreamConnector = { eventLoop, target in
            slot.current().connect(on: eventLoop, target: target)
        }
        let sessionConnector: SwiftletSessionUpstreamConnector = { eventLoop, target, session in
            slot.current().connect(on: eventLoop, target: target, session: session)
        }

        // ---- 7.  Bootstrap inbound servers ------------------------------
        do {
            let socksServer = Socks5Server(
                group: elg,
                upstreamConnector: connector,
                sessionConnector: sessionConnector
            )
            do {
                self.socks5Channel = try await socksServer.start(
                    host: "127.0.0.1",
                    port: Int(localSocksPort)
                )
            } catch {
                throw SwiftletEngineError.bindFailed(
                    port: localSocksPort,
                    reason: String(describing: error)
                )
            }

            // HTTP CONNECT server (inline bootstrap — HTTPInboundHandler is
            // a ChannelInboundHandler that can be directly added to the pipeline).
            let httpBootstrap = ServerBootstrap(group: elg)
                .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .childChannelInitializer { channel in
                    channel.pipeline.addHandler(
                        HTTPInboundHandler(
                            upstreamConnector: connector,
                            sessionConnector: sessionConnector
                        )
                    )
                }
            do {
                self.httpChannel = try await httpBootstrap.bind(
                    host: "127.0.0.1",
                    port: Int(localHttpPort)
                ).get()
            } catch {
                throw SwiftletEngineError.bindFailed(
                    port: localHttpPort,
                    reason: String(describing: error)
                )
            }

            state = .running
            startedAt = Date()
            if let port = self.socks5Channel?.localAddress?.port {
                self.localSocksPort = UInt16(port)
            }
            if let port = self.httpChannel?.localAddress?.port {
                self.localHttpPort = UInt16(port)
            }
        } catch {
            // A failed bind (typically NIOCore.IOError — address already in
            // use / permission denied) must not leave the engine wedged in
            // `.starting` with a leaked event‑loop group.  Otherwise every
            // subsequent boot throws `alreadyRunning` and the tunnel can
            // never recover.  Tear everything down and reset state first.
            await self.teardownOnFailure()
            state = .stopped
            throw error
        }
    }

    /// Replaces routing and outbound configuration while keeping both local
    /// listeners and established sessions alive. The replacement graph is
    /// built before the pipeline slot is swapped, so validation/build failure
    /// leaves the currently published pipeline untouched.
    public func reload(configuration: ProxyConfiguration) async throws {
        guard state == .running else { throw SwiftletEngineError.notRunning }
        try configuration.validate()
        guard configuration.localSocksPort == requestedSocksPort,
              configuration.localHttpPort == requestedHTTPPort else {
            throw SwiftletEngineError.invalidConfiguration(
                "listener changes require a stop/start cycle"
            )
        }
        guard let eventLoopGroup else { throw SwiftletEngineError.notRunning }

        state = .reloading
        defer { state = .running }

        let replacementRouter = RoutingEngine()
        for rule in configuration.rules { await replacementRouter.add(rule: rule) }
        let fakeIP = configuration.fakeIPManager ?? fakeIPManager
        await replacementRouter.setFakeIPManager(fakeIP)
        for binding in configuration.policyBindings {
            await replacementRouter.registerPolicy(binding)
        }
        for group in configuration.proxyGroups {
            await replacementRouter.registerGroup(group)
        }

        let replacementFactory = OutboundPipelineFactory(
            nodes: configuration.nodes,
            namedNodes: configuration.namedNodes,
            routingEngine: replacementRouter,
            defaultGroupName: configuration.defaultGroupName,
            fakeIPManager: fakeIP,
            policyBindings: configuration.policyBindings,
            instrumentation: instrumentation,
            reusePolicy: reusePolicy,
            reusableSession: reusableSession
        )

        let replacementProbe = ProxyNodeLatencyProbe.make(
            group: eventLoopGroup,
            namedNodes: configuration.namedNodes
        )
        for group in configuration.proxyGroups {
            await group.setProbe(replacementProbe)
            await group.startProbing()
        }

        // One reference swap publishes routing + protocol selection together.
        pipelineSlot.replace(replacementFactory)
        let previousGroups = policyGroups
        policyGroups = configuration.proxyGroups
        for group in previousGroups { await group.stopProbing() }

        routingEngine = replacementRouter
        outboundFactory = replacementFactory
        nodes = configuration.nodes
        rules = configuration.rules
        fakeIPManager = fakeIP
    }

    // MARK: - Failure Teardown

    /// Releases any partially‑initialised resources after a failed
    /// `start()` so the engine can be re‑started cleanly.
    private func teardownOnFailure() async {
        for group in policyGroups { await group.stopProbing() }
        policyGroups = []
        if let ch = socks5Channel { try? await ch.close(mode: .all); socks5Channel = nil }
        if let ch = httpChannel { try? await ch.close(mode: .all); httpChannel = nil }
        if let elg = eventLoopGroup {
            try? await elg.shutdownGracefully()
            eventLoopGroup = nil
        }
        routingEngine = nil
        dnsRacingClient = nil
        connectionPool = nil
        outboundFactory = nil
        fakeIPManager = nil
        localSocksPort = 0
        localHttpPort = 0
        requestedSocksPort = 0
        requestedHTTPPort = 0
        startedAt = nil
    }

    // MARK: - Start (Subscription URIs)

    /// Convenience bootstrap that parses a list of subscription URIs
    /// on‑the‑fly and starts the engine.
    ///
    /// ```swift
    /// try await engine.start(subscriptionURIs: [
    ///     "ss://YWVzLTEyOC1nY206dGVzdA@10.0.0.1:8388",
    ///     "vmess://ZXhhbXBsZQ==",
    /// ])
    /// ```
    public func start(
        subscriptionURIs: [String],
        rules: [RoutingRule] = [],
        localSocksPort: UInt16 = 1080,
        localHttpPort: UInt16 = 8080
    ) async throws {
        // Parse all URIs, filtering out failures.
        let parsedNodes: [ProxyNodeConfiguration] = subscriptionURIs.compactMap {
            SubscriptionParser.parse(uri: $0)
        }

        guard !parsedNodes.isEmpty else {
            throw SwiftletEngineError.invalidConfiguration("no valid subscription nodes")
        }

        try await start(
            nodes: parsedNodes,
            rules: rules,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        )
    }

    // MARK: - Start (Configuration Raw Text)

    /// Parses a Surge/Loon‑style configuration string and starts the
    /// engine with the extracted nodes, rules, and settings.
    ///
    /// ```swift
    /// let config = """
    /// [Proxy]
    /// MySS = ss, example.com, 8388, aes-128-gcm, myPassword
    /// [Rule]
    /// DOMAIN-SUFFIX, google.com, Proxy
    /// """
    /// try await engine.start(configurationRawText: config)
    /// ```
    public func start(
        configurationRawText: String,
        localSocksPort: UInt16 = 1080,
        localHttpPort: UInt16 = 8080
    ) async throws {
        let result = UnifiedConfigurationParser.parse(configurationRawText)

        guard !result.nodes.isEmpty else {
            throw SwiftletEngineError.invalidConfiguration("no valid configuration nodes")
        }

        // Unlike the earlier implementation this path now carries the
        // declared node names, the materialised policy groups, the default
        // group and every rule → group binding into the outbound pipeline.
        try await start(
            nodes: result.nodes,
            rules: result.rules,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort,
            namedNodes: result.namedNodes,
            defaultGroupName: result.defaultGroupName,
            proxyGroups: result.makeProxyGroups(),
            policyBindings: result.policyBindings
        )
    }

    // MARK: - Shutdown

    /// Gracefully tears down the engine: drains the connection pool,
    /// closes all listening channels, stops DNS task groups, and
    /// performs a clean event‑loop shutdown.
    public func shutdown() async throws {
        guard state == .running else {
            throw SwiftletEngineError.notRunning
        }
        state = .stopping

        // ---- 0.  Cancel url-test probe loops before the event loop goes --
        for group in policyGroups { await group.stopProbing() }
        policyGroups = []

        // ---- 1.  Close inbound server channels --------------------------
        if let ch = socks5Channel {
            try await ch.close(mode: .all)
            self.socks5Channel = nil
        }
        if let ch = httpChannel {
            try await ch.close(mode: .all)
            self.httpChannel = nil
        }

        // ---- 2.  Drain connection pool ----------------------------------
        if let pool = connectionPool {
            _ = await pool.drainAll()
        }

        // ---- 3.  Reset DNS counters -------------------------------------
        if let dns = dnsRacingClient {
            await dns.resetCounters()
        }

        // ---- 4.  Reset routing state ------------------------------------
        if let re = routingEngine {
            await re.reset()
        }

        // ---- 5.  Shutdown event loop ------------------------------------
        if let elg = eventLoopGroup {
            try await elg.shutdownGracefully()
            self.eventLoopGroup = nil
        }

        // ---- 6.  Nullify references for zero‑leak guarantee -------------
        self.routingEngine = nil
        self.dnsRacingClient = nil
        self.connectionPool = nil
        self.outboundFactory = nil
        self.fakeIPManager = nil
        self.nodes = []
        self.rules = []
        self.localSocksPort = 0
        self.localHttpPort = 0

        state = .stopped
        startedAt = nil
    }

    // MARK: - Diagnostics

    /// The number of idle channels in the connection pool.
    public var poolIdleChannels: Int {
        get async { await connectionPool?.totalIdleChannels ?? 0 }
    }
}

/// Publishes a complete immutable outbound factory with one reference swap.
private final class EnginePipelineSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var factory: OutboundPipelineFactory?

    func replace(_ factory: OutboundPipelineFactory) {
        lock.withLock { self.factory = factory }
    }

    func current() -> OutboundPipelineFactory {
        lock.withLock { factory! }
    }
}
