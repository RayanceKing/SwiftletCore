//===----------------------------------------------------------------------===//
//
//  OutboundPipelineFactory.swift
//  SwiftletCore — Unified Outbound Pipeline Facade
//
//  The single entry point used by every inbound path (SOCKS5, HTTP CONNECT,
//  and the NetworkExtension TUN bridges) to establish an upstream channel.
//
//  Before this facade existed `SwiftletEngine` injected an inline connector
//  closure that only ever used `nodes.first`, while
//  `SwiftletTunnelProvider` bypassed the outbound machinery entirely and
//  opened a raw TCP socket to the destination.  Both paths now converge on
//  `connect(on:target:)`, so routing policy, node selection and the
//  protocol handler chain are applied identically everywhere.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation

// MARK: - Connector Type

/// The upstream channel builder consumed by `Socks5Server`,
/// `HTTPInboundHandler` and `SwiftletTunnelProvider`.
public typealias SwiftletUpstreamConnector =
    @Sendable (EventLoop, ProxyTarget) -> EventLoopFuture<Channel>

/// Session-aware connector used by the instrumented inbound listeners.
/// The third argument carries the real session ID and client socket address
/// created at the inbound edge, instead of a placeholder UUID.
public typealias SwiftletSessionUpstreamConnector =
    @Sendable (EventLoop, ProxyTarget, SessionContext) -> EventLoopFuture<Channel>

// MARK: - Reusable Session Lane

/// Describes a session pipeline that can be detached and replayed on a
/// pooled channel.  Only transports whose per-session state can be rebuilt
/// from scratch (e.g. a multiplexed QUIC stream) should supply one; the
/// current TCP protocols bind their cipher/address state to one connection
/// and therefore leave this `nil`.
public struct ReusableOutboundSession: Sendable {
    /// Pipeline handler names installed by `install`, removed before the
    /// channel is returned to the pool.
    public let handlerNames: [String]

    /// Re-applies the session-specific pipeline on either a fresh or a
    /// recycled channel.  Must be safe to call more than once per socket.
    public let install:
        @Sendable (Channel, ProxyTarget, SessionContext) -> EventLoopFuture<Void>

    public init(
        handlerNames: [String],
        install: @escaping @Sendable (Channel, ProxyTarget, SessionContext)
            -> EventLoopFuture<Void>
    ) {
        self.handlerNames = handlerNames
        self.install = install
    }
}

// MARK: - Named Node

/// Associates a user-facing node name (as written in a `[Proxy]` or
/// `[Proxy Group]` block) with its parsed configuration.
public struct NamedProxyNode: Sendable, Equatable {
    public let name: String
    public let configuration: ProxyNodeConfiguration

    public init(name: String, configuration: ProxyNodeConfiguration) {
        self.name = name
        self.configuration = configuration
    }
}

// MARK: - Selection

/// The outcome of a routing + node-selection pass for one target.
public enum OutboundNodeSelection: Sendable, Equatable {
    /// Bypass all proxies and connect to the target directly.
    case direct
    /// Dial through the given proxy node.
    case proxy(ProxyNodeConfiguration)
    /// The routing policy rejected this destination.
    case blocked(String)
}

// MARK: - Factory

/// Resolves a `ProxyTarget` into a concrete, fully-instrumented outbound
/// `Channel`.
///
/// The factory is immutable after construction so it can be shared safely
/// across event loops.  Routing decisions are fetched from the
/// `RoutingEngine` actor on a detached `Task` and bridged back onto the
/// caller's `EventLoop` via an `EventLoopPromise`.
public final class OutboundPipelineFactory: @unchecked Sendable {

    /// Ordered fallback list of nodes (used when no policy group resolves).
    public let nodes: [ProxyNodeConfiguration]

    /// Name → node lookup used by policy-group resolution.
    public let namedNodes: [String: ProxyNodeConfiguration]

    /// Optional routing engine; when absent, a node list implies `.proxy`
    /// and an empty list implies `.direct`.
    public let routingEngine: RoutingEngine?

    /// Policy group consulted for `.proxy` decisions, if any.
    public let defaultGroupName: String?

    /// Optional Fake-IP pool used to restore the original domain before
    /// handing an IP target to an outbound protocol handler.
    public let fakeIPManager: FakeIPPoolManager?

    /// Rule → policy bindings consulted synchronously when picking a group.
    /// Kept here as well as in `RoutingEngine` because the NetworkExtension
    /// path cannot `await` inside `startTunnel`, so registering bindings on
    /// the actor there would race the first connection.
    public let policyBindings: [RoutingPolicyBinding]

    /// Diagnostics tracker / connection pool / PCAP tap used by every dial.
    public let instrumentation: SessionInstrumentation

    /// Whether finished sessions may recycle their upstream channel.
    public let reusePolicy: ConnectionReusePolicy

    /// Optional replayable session pipeline required by `.optIn` reuse.
    public let reusableSession: ReusableOutboundSession?

    // MARK: - Initialisation

    public init(
        nodes: [ProxyNodeConfiguration] = [],
        namedNodes: [String: ProxyNodeConfiguration] = [:],
        routingEngine: RoutingEngine? = nil,
        defaultGroupName: String? = nil,
        fakeIPManager: FakeIPPoolManager? = nil,
        policyBindings: [RoutingPolicyBinding] = [],
        instrumentation: SessionInstrumentation = .shared,
        reusePolicy: ConnectionReusePolicy = .disabled,
        reusableSession: ReusableOutboundSession? = nil
    ) {
        self.nodes = nodes
        self.namedNodes = namedNodes
        self.routingEngine = routingEngine
        self.defaultGroupName = defaultGroupName
        self.fakeIPManager = fakeIPManager
        self.policyBindings = policyBindings
        self.instrumentation = instrumentation
        self.reusePolicy = reusePolicy
        self.reusableSession = reusableSession
    }

    /// Convenience initializer from named nodes; preserves declaration order
    /// in `nodes` for fallback selection.
    public init(
        namedNodes: [NamedProxyNode],
        routingEngine: RoutingEngine? = nil,
        defaultGroupName: String? = nil,
        fakeIPManager: FakeIPPoolManager? = nil,
        policyBindings: [RoutingPolicyBinding] = [],
        instrumentation: SessionInstrumentation = .shared,
        reusePolicy: ConnectionReusePolicy = .disabled,
        reusableSession: ReusableOutboundSession? = nil
    ) {
        self.nodes = namedNodes.map(\.configuration)
        var lookup: [String: ProxyNodeConfiguration] = [:]
        for entry in namedNodes { lookup[entry.name] = entry.configuration }
        self.namedNodes = lookup
        self.routingEngine = routingEngine
        self.defaultGroupName = defaultGroupName
        self.fakeIPManager = fakeIPManager
        self.policyBindings = policyBindings
        self.instrumentation = instrumentation
        self.reusePolicy = reusePolicy
        self.reusableSession = reusableSession
    }

    // MARK: - Connector

    /// Produces the legacy two-argument closure expected by callers that do
    /// not have a client `Channel` at hand.  A real (unique) session is still
    /// created so every dial is tracked end-to-end.
    public func makeUpstreamConnector() -> SwiftletUpstreamConnector {
        { [self] eventLoop, target in
            self.connect(on: eventLoop, target: target)
        }
    }

    /// Produces the session-aware closure used by the instrumented SOCKS5 /
    /// HTTP CONNECT listeners, which know the real client socket address.
    public func makeSessionConnector() -> SwiftletSessionUpstreamConnector {
        { [self] eventLoop, target, session in
            self.connect(on: eventLoop, target: target, session: session)
        }
    }

    /// Establishes the upstream channel.  Never blocks the calling thread:
    /// routing and group resolution happen in a `Task`, and the resulting
    /// future is always fulfilled on `eventLoop`.
    public func connect(
        on eventLoop: EventLoop,
        target: ProxyTarget
    ) -> EventLoopFuture<Channel> {
        connect(
            on: eventLoop,
            target: target,
            session: SessionContext(
                inbound: .custom("connector"),
                clientAddress: "unknown",
                target: "\(target.host):\(target.port)"
            )
        )
    }

    /// Instrumented dial used by every main traffic path.  Registers the
    /// session, records the routing outcome, consults the connection pool,
    /// and installs byte-counting telemetry on the upstream channel.
    public func connect(
        on eventLoop: EventLoop,
        target: ProxyTarget,
        session: SessionContext
    ) -> EventLoopFuture<Channel> {
        let promise = eventLoop.makePromise(of: Channel.self)
        let factory = self
        let instrumentation = self.instrumentation
        Task {
            await instrumentation.begin(session)
            let selection = await factory.select(for: target)
            await instrumentation.recordRoute(
                selection.diagnosticLabel, for: session
            )
            let effectiveTarget = factory.restoreDomainIfNeeded(target)

            switch selection {
            case .blocked(let host):
                await instrumentation.end(session)
                promise.fail(ProxyConnectionError.blocked(host))

            case .direct:
                factory.dialFresh(
                    on: eventLoop, target: effectiveTarget,
                    node: nil, session: session
                ).cascade(to: promise)

            case .proxy(let node):
                // Hot path: always consult the pool.  A channel released by
                // the opt-in lane can only be leased again when we can replay
                // its session pipeline; anything else is closed and replaced
                // by a fresh connection instead of being reused unsafely.
                if let pooled = await instrumentation.pool.acquireChannel(
                    for: node, on: eventLoop
                ) {
                    if factory.reusePolicy == .optIn,
                       let lane = factory.reusableSession {
                        await instrumentation.recordPoolReuse(for: session)
                        factory.replay(
                            pooled, lane: lane, node: node,
                            target: effectiveTarget, session: session
                        ).cascade(to: promise)
                    } else {
                        pooled.close(mode: .all, promise: nil)
                        factory.dialFresh(
                            on: eventLoop, target: effectiveTarget,
                            node: node, session: session
                        ).cascade(to: promise)
                    }
                } else if factory.reusePolicy == .optIn,
                          let lane = factory.reusableSession {
                    factory.dialReusable(
                        on: eventLoop, target: effectiveTarget,
                        node: node, lane: lane, session: session
                    ).cascade(to: promise)
                } else {
                    factory.dialFresh(
                        on: eventLoop, target: effectiveTarget,
                        node: node, session: session
                    ).cascade(to: promise)
                }
            }
        }
        return promise.futureResult
    }

    // MARK: - Dial Lanes

    /// Standard lane: one TCP/QUIC connection per session, with telemetry at
    /// the pipeline tail (above protocol handlers, below the relay).
    private func dialFresh(
        on eventLoop: EventLoop,
        target: ProxyTarget,
        node: ProxyNodeConfiguration?,
        session: SessionContext
    ) -> EventLoopFuture<Channel> {
        let instrumentation = self.instrumentation
        let factory = self
        return ProxyConnectionFactory(node: node)
            .connect(on: eventLoop, target: target)
            .flatMap { channel in
                factory.attachTelemetry(
                    to: channel, session: session, recycler: nil
                ).flatMapError { error in
                    channel.close(mode: .all, promise: nil)
                    return channel.eventLoop.makeFailedFuture(error)
                }
            }
            .flatMapError { error in
                Task { await instrumentation.end(session) }
                return eventLoop.makeFailedFuture(error)
            }
    }

    /// Reusable lane: a bare TCP socket to the proxy node whose session
    /// pipeline can be detached and replayed.  Used only under `.optIn`.
    private func dialReusable(
        on eventLoop: EventLoop,
        target: ProxyTarget,
        node: ProxyNodeConfiguration,
        lane: ReusableOutboundSession,
        session: SessionContext
    ) -> EventLoopFuture<Channel> {
        let instrumentation = self.instrumentation
        let factory = self
        let recycler: SessionTelemetryHandler.Recycler = { [weak factory] channel in
            factory?.recycle(channel, node: node, lane: lane)
        }
        let bootstrap = ClientBootstrap(group: eventLoop)
            .connectTimeout(.seconds(10))
            .channelInitializer { channel in
                lane.install(channel, target, session)
            }
        return bootstrap.connect(host: node.host, port: Int(node.port))
            .flatMap { channel in
                factory.attachTelemetry(
                    to: channel, session: session, recycler: recycler
                ).flatMapError { error in
                    channel.close(mode: .all, promise: nil)
                    return channel.eventLoop.makeFailedFuture(error)
                }
            }
            .flatMapError { error in
                Task { await instrumentation.end(session) }
                return eventLoop.makeFailedFuture(error)
            }
    }

    /// Re-applies the session pipeline on a channel leased from the pool.
    private func replay(
        _ channel: Channel,
        lane: ReusableOutboundSession,
        node: ProxyNodeConfiguration,
        target: ProxyTarget,
        session: SessionContext
    ) -> EventLoopFuture<Channel> {
        let factory = self
        let recycler: SessionTelemetryHandler.Recycler = { [weak factory] ch in
            factory?.recycle(ch, node: node, lane: lane)
        }
        var future: EventLoopFuture<Void> =
            channel.eventLoop.makeSucceededVoidFuture()
        for name in lane.handlerNames.reversed() {
            future = future.flatMap {
                channel.pipeline.removeHandler(name: name).recover { _ in }
            }
        }
        return future
            .flatMap { lane.install(channel, target, session) }
            .flatMap {
                factory.attachTelemetry(
                    to: channel, session: session, recycler: recycler
                )
            }
            .flatMapError { error in
                channel.close(mode: .all, promise: nil)
                Task { await factory.instrumentation.end(session) }
                return channel.eventLoop.makeFailedFuture(error)
            }
    }

    private func attachTelemetry(
        to channel: Channel,
        session: SessionContext,
        recycler: SessionTelemetryHandler.Recycler?
    ) -> EventLoopFuture<Channel> {
        channel.pipeline.addHandler(
            SessionTelemetryHandler(
                context: session,
                instrumentation: instrumentation,
                recycler: recycler
            ),
            name: SessionTelemetryHandler.name,
            position: .last
        ).map { channel }
    }

    /// Detaches all per-session handlers and returns the still-live socket
    /// to `OutboundConnectionPool`.  Unknown names are ignored so a channel
    /// created by the HTTP path (which may not have a named relay) is also
    /// recyclable.
    private func recycle(
        _ channel: Channel,
        node: ProxyNodeConfiguration,
        lane: ReusableOutboundSession
    ) {
        let pipeline = channel.pipeline
        let instrumentation = self.instrumentation
        let names = [Socks5PipelineName.relay, SessionTelemetryHandler.name]
            + lane.handlerNames
        var future: EventLoopFuture<Void> =
            channel.eventLoop.makeSucceededVoidFuture()
        for name in names.reversed() {
            future = future.flatMap {
                pipeline.removeHandler(name: name).recover { _ in }
            }
        }
        future.whenSuccess {
            guard channel.isActive else { return }
            Task { await instrumentation.pool.releaseChannel(channel, for: node) }
        }
    }

    // MARK: - Decision

    /// Runs the routing decision and resolves the proxy node for a target.
    ///
    /// This is `async` because `RoutingEngine` and `ProxyGroup` are actors;
    /// it never throws for ordinary policy outcomes so a failing route can
    /// degrade to `.direct` instead of wedging the connection.
    public func select(for target: ProxyTarget) async -> OutboundNodeSelection {
        // Restore Fake-IP destinations to their original domain *before*
        // matching routing rules and policy bindings, otherwise every
        // synthetic address would miss domain rules.
        let effectiveTarget = restoreDomainIfNeeded(target)
        let ip = try? CIDRParser.parseIPv4Address(effectiveTarget.host)
        let domain: String? = ip == nil ? effectiveTarget.host : nil

        let decision: RoutingDecision
        if let engine = routingEngine {
            decision = await engine.route(domain: domain, ip: ip)
        } else {
            decision = nodes.isEmpty ? .direct : .proxy
        }

        switch decision {
        case .block:
            return .blocked(effectiveTarget.host)

        case .direct:
            return .direct

        case .proxy:
            // A matching rule can name a specific policy group; the
            // engine-wide default applies only when no rule bound one.
            var groupName = defaultGroupName
            if let bound = policyBindings.matchingPolicy(forDomain: domain) {
                groupName = bound
            } else if let engine = routingEngine,
                      let bound = await engine.policyGroup(forDomain: domain) {
                groupName = bound
            }

            if let groupName {
                if let engine = routingEngine {
                    // `resolveGroup` returns the input unchanged for a bare
                    // node name, so a rule may target either a group or a
                    // directly named node (nested groups are unwrapped).
                    let leaf = await engine.resolveGroup(groupName)
                    if let node = namedNodes[leaf] {
                        return .proxy(node)
                    }
                } else if let node = namedNodes[groupName] {
                    // Standalone factory without a routing engine.
                    return .proxy(node)
                }
            }

            // Unknown / unresolved group degrades to the ordered node list
            // instead of failing every connection.
            guard let node = nodes.first else {
                return .blocked(effectiveTarget.host)
            }
            return .proxy(node)
        }
    }

    // MARK: - Fake IP Restoration

    /// Replaces a Fake-IP destination with the original domain so the
    /// outbound protocol sends the hostname (not the synthetic address) to
    /// the proxy server.  Required for domain-based remote DNS resolution.
    private func restoreDomainIfNeeded(_ target: ProxyTarget) -> ProxyTarget {
        guard let pool = fakeIPManager,
              let ip = try? CIDRParser.parseIPv4Address(target.host),
              let domain = pool.resolveIPv4(ip)
        else { return target }
        return ProxyTarget(host: domain, port: target.port)
    }
}
