//===----------------------------------------------------------------------===//
//
//  SessionInstrumentation.swift
//  SwiftletCore — Main-Path Session Instrumentation
//
//  Wires the three previously free-standing diagnostic components into the
//  real traffic path:
//
//    • SessionDiagnosticsTracker  — session lifecycle, routing outcome,
//                                   traffic counters and connection-pool
//                                   reuse, all keyed by a real session ID.
//    • OutboundConnectionPool     — consulted on every outbound dial and
//                                   drained by SwiftletEngine on shutdown.
//    • PCAPPacketDumper           — fed real raw L3 IP packets from the TUN
//                                   ingress / egress path (linktype RAW).
//
//  Before this file existed the tracker was only poked from a group-mutation
//  hook and a SYN-parse hook, the PCAP dumper had no production caller at
//  all, and `OutboundDialer.connectPooled` fabricated a fresh `UUID()` for
//  every pool hit — so no snapshot ever showed a reuse.
//
//  Design
//  ------
//  `OutboundPipelineFactory.connect(on:target:session:)` is the single
//  convergence point for SOCKS5, HTTP CONNECT and TUN traffic.  It receives
//  a `SessionContext` created at the inbound edge (real client socket
//  address, real UUID), registers it with the tracker, records the routing
//  decision, and installs `SessionTelemetryHandler` at the tail of the
//  upstream channel.  The telemetry handler:
//
//    • counts real bytes in both directions (ByteBuffer tail of the
//      protocol stack, i.e. after decryption / before encryption);
//    • flushes counters and closes the snapshot on teardown;
//    • when a recycler is supplied, intercepts the peer-close that a relay
//      issues and hands the live channel back to the pool instead of
//      dropping it.
//
//  Recycling is opt-in (`ConnectionReusePolicy.optIn`) and requires a
//  re-playable session pipeline, because every current TCP-based protocol
//  binds one connection to one target / cipher state.  The default policy
//  still consults the pool on the hot path and records reuse against the
//  real session ID, but never releases a non-replayable channel.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
import Foundation

// MARK: - Session Context

/// Identity and origin metadata for one proxied session.
///
/// A single `SessionContext` is created at the inbound edge and threaded
/// through the outbound factory, the diagnostics tracker and the telemetry
/// handler.  Its `id` is the *real* session ID — never a placeholder — so a
/// pool hit and a route change can be attributed to the same snapshot.
public struct SessionContext: Sendable, Equatable {
    public let id: UUID
    public let inbound: SessionInboundType
    public let clientAddress: String
    public let target: String

    public init(
        id: UUID = UUID(),
        inbound: SessionInboundType,
        clientAddress: String,
        target: String
    ) {
        self.id = id
        self.inbound = inbound
        self.clientAddress = clientAddress
        self.target = target
    }

    /// Builds a context for a local client channel, deriving the client
    /// address from the socket rather than inventing one.
    public static func inbound(
        _ type: SessionInboundType,
        channel: Channel,
        target: ProxyTarget
    ) -> SessionContext {
        SessionContext(
            inbound: type,
            clientAddress: channel.remoteAddress?.description ?? "unknown",
            target: "\(target.host):\(target.port)"
        )
    }
}

// MARK: - Reuse Policy

/// Controls whether `OutboundPipelineFactory` may lease a live channel from
/// `OutboundConnectionPool` instead of dialling a fresh one, and whether a
/// finished session may hand its channel back.
public enum ConnectionReusePolicy: String, Sendable, Equatable {
    /// Consult the pool on the hot path, but always dial a fresh connection
    /// and never recycle a finished one.  Safe for the current TCP-based
    /// protocols whose cipher / address state is bound to one session.
    case disabled
    /// Consult the pool, re-play a re-initialisable session pipeline on a
    /// hit, and recycle live channels on teardown.  Requires a
    /// `ReusableOutboundSession` to be injected into the factory.
    case optIn
}

// MARK: - Packet Capture Tap

/// Thread-safe facade over `PCAPPacketDumper`.
///
/// `PCAPPacketDumper` is `@unchecked Sendable` but its buffer is plain
/// mutable state; TUN packet callbacks arrive on a private queue while an
/// export may be requested from the main thread.  This tap serialises every
/// access.
public final class PacketCaptureTap: @unchecked Sendable {
    private let lock = NSLock()
    private let dumper: PCAPPacketDumper
    private var enabled = false

    public init(maxPackets: Int = 2048) {
        self.dumper = PCAPPacketDumper(maxPackets: maxPackets)
    }

    /// Enables or disables capture.  Disabled by default: packet capture is a
    /// diagnostic feature, not something a production tunnel should do.
    public var isEnabled: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return enabled
        }
        set {
            lock.lock()
            defer { lock.unlock() }
            enabled = newValue
            dumper.isEnabled = newValue
        }
    }

    /// Captures a batch of raw L3 IP packets (the exact objects handed to us
    /// by `NEPacketTunnelFlow.readPackets`, or returned by WireGuard).
    public func capture(_ packets: [Data]) {
        lock.lock()
        defer { lock.unlock() }
        guard enabled else { return }
        for packet in packets {
            dumper.capture(packetData: packet)
        }
    }

    public func capture(_ packet: Data) {
        capture([packet])
    }

    /// Exports a complete libpcap file (global header + records).
    public func exportPCAP() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return dumper.dumpActiveBuffersToPCAP()
    }

    public var bufferedCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return dumper.bufferedCount
    }

    public var totalCaptured: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return dumper.totalCaptured
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        dumper.reset()
        enabled = false
    }
}

// MARK: - Instrumentation Coordinator

/// Shared access point for the three diagnostics components.
///
/// A fresh instance can be injected into `OutboundPipelineFactory` for
/// isolated tests; production uses `.shared`.
public final class SessionInstrumentation: @unchecked Sendable {
    public static let shared = SessionInstrumentation()

    public let tracker: SessionDiagnosticsTracker
    public let pool: OutboundConnectionPool
    public let capture: PacketCaptureTap

    public init(
        tracker: SessionDiagnosticsTracker = .shared,
        pool: OutboundConnectionPool = .shared,
        capture: PacketCaptureTap = PacketCaptureTap()
    ) {
        self.tracker = tracker
        self.pool = pool
        self.capture = capture
    }

    @discardableResult
    public func begin(_ context: SessionContext) async -> UUID {
        return await tracker.trackNewSession(
            id: context.id,
            inbound: context.inbound,
            client: context.clientAddress,
            target: context.target
        )
    }

    public func recordRoute(_ label: String, for context: SessionContext) async {
        await tracker.updateRouteInfo(id: context.id, matched: label)
    }

    public func recordPoolReuse(for context: SessionContext) async {
        await tracker.markPoolReused(id: context.id)
    }

    public func recordTraffic(
        for context: SessionContext,
        bytesIn: UInt64,
        bytesOut: UInt64
    ) async {
        await tracker.incrementTraffic(
            id: context.id, bytesIn: bytesIn, bytesOut: bytesOut
        )
    }

    public func end(_ context: SessionContext) async {
        await tracker.closeSession(id: context.id)
    }

    /// Snapshot lookup used by diagnostics consumers and tests.
    public func snapshot(for id: UUID) async -> SessionSnapshot? {
        await tracker.snapshot(for: id)
    }
}

// MARK: - Outbound Selection Label

extension OutboundNodeSelection {
    /// Stable human-readable routing outcome stored in diagnostics.
    public var diagnosticLabel: String {
        switch self {
        case .direct:              return "DIRECT"
        case .blocked(let host):   return "BLOCK(\(host))"
        case .proxy(let node):     return "PROXY(\(node.label))"
        }
    }
}

// MARK: - Telemetry Handler

/// Installed at the tail of an upstream channel's pipeline.
///
/// Sits above the protocol handlers (so `channelRead` sees decrypted
/// application bytes) and below the relay handler (so `write` sees client
/// bytes before encryption).  Bytes are accumulated locally and flushed in
/// one actor hop on teardown to avoid an actor call per packet.
public final class SessionTelemetryHandler: ChannelDuplexHandler,
                                            RemovableChannelHandler,
                                            @unchecked Sendable {
    public static let name = "session-telemetry"

    public typealias InboundIn  = ByteBuffer
    public typealias InboundOut = ByteBuffer
    public typealias OutboundIn = ByteBuffer
    public typealias OutboundOut = ByteBuffer

    /// Invoked instead of closing the socket when a finished session wants
    /// its channel recycled.  The closure owns handler detachment and the
    /// `releaseChannel` call; this handler only guarantees it is called once.
    public typealias Recycler = @Sendable (Channel) -> Void

    private let context: SessionContext
    private let instrumentation: SessionInstrumentation
    private let recycler: Recycler?

    /// Bytes written toward the remote (i.e. received from the local client).
    private var bytesIn: UInt64 = 0
    /// Bytes read from the remote (i.e. delivered back to the local client).
    private var bytesOut: UInt64 = 0
    private var finished = false

    public init(
        context: SessionContext,
        instrumentation: SessionInstrumentation = .shared,
        recycler: Recycler? = nil
    ) {
        self.context = context
        self.instrumentation = instrumentation
        self.recycler = recycler
    }

    public func channelRead(context ctx: ChannelHandlerContext, data: NIOAny) {
        let buffer = self.unwrapInboundIn(data)
        bytesOut &+= UInt64(buffer.readableBytes)
        ctx.fireChannelRead(data)
    }

    public func write(
        context ctx: ChannelHandlerContext,
        data: NIOAny,
        promise: EventLoopPromise<Void>?
    ) {
        let buffer = self.unwrapOutboundIn(data)
        bytesIn &+= UInt64(buffer.readableBytes)
        ctx.write(data, promise: promise)
    }

    /// A relay tears down its peer with `close(mode: .all)`.  When a recycler
    /// is installed we intercept that close, flush the session snapshot and
    /// hand the still-live channel to the recycler instead.
    public func close(
        context ctx: ChannelHandlerContext,
        mode: CloseMode,
        promise: EventLoopPromise<Void>?
    ) {
        guard mode == .all,
              let recycler,
              ctx.channel.isActive,
              !finished else {
            ctx.close(mode: mode, promise: promise)
            finish()
            return
        }

        finished = true
        let channel = ctx.channel
        let instrumentation = self.instrumentation
        let session = self.context
        let bytesIn = self.bytesIn
        let bytesOut = self.bytesOut

        Task {
            await instrumentation.recordTraffic(
                for: session, bytesIn: bytesIn, bytesOut: bytesOut
            )
            await instrumentation.end(session)
        }
        // Detach asynchronously: removing a handler from inside its own
        // `close` callback is not safe on every NIO version.
        ctx.eventLoop.execute {
            recycler(channel)
        }
        promise?.succeed(())
    }

    public func channelInactive(context ctx: ChannelHandlerContext) {
        finish()
        ctx.fireChannelInactive()
    }

    public func errorCaught(context ctx: ChannelHandlerContext, error: Error) {
        finish()
        ctx.fireErrorCaught(error)
    }

    private func finish() {
        guard !finished else { return }
        finished = true
        let instrumentation = self.instrumentation
        let session = self.context
        let bytesIn = self.bytesIn
        let bytesOut = self.bytesOut
        Task {
            await instrumentation.recordTraffic(
                for: session, bytesIn: bytesIn, bytesOut: bytesOut
            )
            await instrumentation.end(session)
        }
    }
}
