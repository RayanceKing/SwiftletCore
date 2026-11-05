//===----------------------------------------------------------------------===//
//
//  SessionInstrumentationIntegrationTests.swift
//  SwiftletCore — Main-path diagnostics / pool / PCAP integration
//
//  These tests exercise the wiring that used to be missing: before
//  `SessionInstrumentation`, the tracker only saw orphan snapshots from a
//  SYN hook and a group-mutation hook, the PCAP dumper had no production
//  caller, and `OutboundDialer.connectPooled` marked reuse against a fresh
//  placeholder UUID that no session owned.
//
//  Covered here, over real sockets where it matters:
//
//    • SOCKS5 → direct echo produces one real snapshot with the client
//      socket address, a DIRECT route label, non-zero byte counters and a
//      closed lifecycle.
//    • BLOCK decisions close their snapshot instead of leaking an active
//      one.
//    • `.optIn` reuse replays a session pipeline on a pooled channel and
//      attributes the hit to the second session's real UUID.
//    • `OutboundDialer.connectPooled` no longer uses a placeholder UUID.
//    • `PacketCaptureTap` emits a standards-compliant RAW-linktype pcap.
//
//  All helpers are `SI`-prefixed to avoid collisions with the other
//  integration suites.
//
//===----------------------------------------------------------------------===//

import Foundation
import Testing
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@testable import SwiftletCore

// MARK: - Timeout / Polling

private struct SITestTimeout: Error {}

private func siWithTimeout<T: Sendable>(
    _ future: EventLoopFuture<T>,
    seconds: TimeInterval = 5
) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await future.get() }
        group.addTask {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            throw SITestTimeout()
        }
        let value = try await group.next()!
        group.cancelAll()
        return value
    }
}

/// Telemetry flushes its counters in a detached `Task`, so tests poll the
/// actor until the snapshot reaches the expected state instead of racing it.
private func siWaitUntil(
    timeout: TimeInterval = 3,
    _ condition: @escaping @Sendable () async -> Bool
) async throws {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if await condition() { return }
        try await Task.sleep(nanoseconds: 20_000_000)
    }
    throw SITestTimeout()
}

// MARK: - Locked Box

private final class SIBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

// MARK: - Byte Collector

private final class SICollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private struct State {
        var bytes = Data()
        var waiters: [(Int, EventLoopPromise<Data>)] = []
    }
    private let box = SIBox(State())

    var bytes: Data { box.withValue { $0.bytes } }

    func waitForTotal(_ total: Int, on loop: EventLoop) -> EventLoopFuture<Data> {
        let promise = loop.makePromise(of: Data.self)
        let already = box.withValue { state -> Data? in
            if state.bytes.count >= total { return state.bytes }
            state.waiters.append((total, promise))
            return nil
        }
        if let already { promise.succeed(already) }
        return promise.futureResult
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        let chunk = Data(buffer.readBytes(length: buffer.readableBytes) ?? [])
        let ready: [(EventLoopPromise<Data>, Data)] = box.withValue { state in
            state.bytes.append(chunk)
            var ready: [(EventLoopPromise<Data>, Data)] = []
            var remaining: [(Int, EventLoopPromise<Data>)] = []
            for waiter in state.waiters {
                if state.bytes.count >= waiter.0 {
                    ready.append((waiter.1, state.bytes))
                } else {
                    remaining.append(waiter)
                }
            }
            state.waiters = remaining
            return ready
        }
        for (promise, snapshot) in ready { promise.succeed(snapshot) }
    }
}

// MARK: - Echo Handler

/// Minimal loopback TCP echo peer used by the live-link tests.
private final class SIEchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        context.writeAndFlush(wrapOutboundOut(buffer), promise: nil)
    }
}

/// Named, replayable per-session handler for the `.optIn` pool lane.
private final class SIMarkerHandler: ChannelDuplexHandler,
                                     RemovableChannelHandler,
                                     @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer
}

// MARK: - Fixture

private func siEchoServer(
    group: EventLoopGroup
) async throws -> Channel {
    try await ServerBootstrap(group: group)
        .serverChannelOption(
            ChannelOptions.socketOption(.so_reuseaddr), value: 1
        )
        .childChannelInitializer { channel in
            channel.pipeline.addHandler(SIEchoHandler())
        }
        .bind(host: "127.0.0.1", port: 0)
        .get()
}

private func siNode(port: UInt16) -> ProxyNodeConfiguration {
    .shadowsocks(
        host: "127.0.0.1",
        port: port,
        cipher: "aes-128-gcm",
        password: "instrumentation-test",
        obfsMode: nil,
        obfsHost: nil
    )
}

private func siFreshInstrumentation() -> SessionInstrumentation {
    SessionInstrumentation(
        tracker: SessionDiagnosticsTracker(),
        pool: OutboundConnectionPool(),
        capture: PacketCaptureTap()
    )
}

// MARK: - Suite A — real diagnostics

@Suite("Session instrumentation — real traffic path")
struct SessionInstrumentationLiveTests {

    @Test func socks5SessionHasRealClientRouteBytesAndClose() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let origin = try await siEchoServer(group: group)
        let originPort = try #require(origin.localAddress?.port)

        let instrumentation = siFreshInstrumentation()
        // No routing engine + no nodes ⇒ `.direct`, so the SOCKS5 session
        // dials the loopback echo server directly.
        let factory = OutboundPipelineFactory(instrumentation: instrumentation)
        let socks = Socks5Server(
            group: group,
            upstreamConnector: factory.makeUpstreamConnector(),
            sessionConnector: factory.makeSessionConnector()
        )
        let listener = try await socks.start(host: "127.0.0.1", port: 0)
        let socksPort = try #require(listener.localAddress?.port)

        let collector = SICollector()
        let client = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.pipeline.addHandler(collector)
            }
            .connect(host: "127.0.0.1", port: socksPort)
            .get()
        let loop = client.eventLoop

        var greeting = client.allocator.buffer(capacity: 3)
        greeting.writeBytes([0x05, 0x01, 0x00])
        let methodFuture = collector.waitForTotal(2, on: loop)
        try await client.writeAndFlush(greeting).get()
        let method = try await siWithTimeout(methodFuture)
        #expect(Array(method.prefix(2)) == [0x05, 0x00])

        var request = client.allocator.buffer(capacity: 16)
        request.writeBytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1])
        request.writeInteger(UInt16(originPort), as: UInt16.self)
        let replyFuture = collector.waitForTotal(12, on: loop)
        try await client.writeAndFlush(request).get()
        let reply = try await siWithTimeout(replyFuture)
        #expect(
            Array(reply[2 ..< 12]) ==
            [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        )

        let payload = "instrumentation-live-payload"
        var payloadBuffer = client.allocator.buffer(capacity: payload.utf8.count)
        payloadBuffer.writeString(payload)
        let echoFuture = collector.waitForTotal(
            12 + payload.utf8.count, on: loop
        )
        try await client.writeAndFlush(payloadBuffer).get()
        let all = try await siWithTimeout(echoFuture)
        #expect(
            String(decoding: all.suffix(payload.utf8.count), as: UTF8.self)
                == payload
        )

        try await client.close().get()

        // The tracker is updated in a detached Task; wait for the snapshot
        // to be closed and carry the accumulated counters.
        let tracker = instrumentation.tracker
        try await siWaitUntil {
            let closed = await tracker.recentClosedSnapshots(count: 10)
            return closed.contains { $0.bytesIn > 0 && $0.bytesOut > 0 }
        }
        let closed = await tracker.recentClosedSnapshots(count: 10)
        let snapshot = try #require(
            closed.first { $0.inboundType == .socks5 }
        )
        #expect(snapshot.clientAddress.contains("127.0.0.1"))
        #expect(snapshot.clientAddress != "unknown")
        #expect(snapshot.destinationTarget == "127.0.0.1:\(originPort)")
        #expect(snapshot.ruleMatched == "DIRECT")
        #expect(snapshot.bytesIn >= UInt64(payload.utf8.count))
        #expect(snapshot.bytesOut >= UInt64(payload.utf8.count))
        #expect(snapshot.isActive == false)
        #expect(snapshot.activeDuration != nil)
        #expect(snapshot.outboundPoolReused == false)
        #expect(await tracker.activeCount == 0)

        try await socks.shutdown()
        try await origin.close().get()
        try await group.shutdownGracefully()
    }

    @Test func blockedDecisionClosesItsSessionSnapshot() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let instrumentation = siFreshInstrumentation()
        let engine = RoutingEngine()
        await engine.add(
            rule: .domainSuffix("blocked.test", decision: .block)
        )
        let factory = OutboundPipelineFactory(
            routingEngine: engine,
            instrumentation: instrumentation
        )

        let session = SessionContext(
            inbound: .custom("test"),
            clientAddress: "unit-test",
            target: "blocked.test:443"
        )
        do {
            _ = try await siWithTimeout(
                factory.connect(
                    on: group.next(),
                    target: ProxyTarget(host: "blocked.test", port: 443),
                    session: session
                )
            )
            Issue.record("BLOCK decision should fail the connect future")
        } catch {
            // Expected: ProxyConnectionError.blocked
        }

        let snapshot = await instrumentation.snapshot(for: session.id)
        let recorded = try #require(snapshot)
        #expect(recorded.ruleMatched == "BLOCK(blocked.test)")
        #expect(recorded.isActive == false)
        #expect(await instrumentation.tracker.activeCount == 0)

        try await group.shutdownGracefully()
    }

    @Test func diagnosticLabelsDescribeEverySelection() {
        #expect(OutboundNodeSelection.direct.diagnosticLabel == "DIRECT")
        #expect(
            OutboundNodeSelection.blocked("ads.example").diagnosticLabel
                == "BLOCK(ads.example)"
        )
        let node = siNode(port: 8388)
        #expect(
            OutboundNodeSelection.proxy(node).diagnosticLabel
                == "PROXY(\(node.label))"
        )
    }
}

// MARK: - Suite B — connection pool

@Suite("Session instrumentation — connection pool")
struct SessionInstrumentationPoolTests {

    @Test func optInReuseIsAttributedToTheRealSessionID() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let echo = try await siEchoServer(group: group)
        let echoPort = try #require(echo.localAddress?.port)
        let node = siNode(port: UInt16(echoPort))
        let instrumentation = siFreshInstrumentation()

        let lane = ReusableOutboundSession(
            handlerNames: ["si-session-marker"]
        ) { channel, _, _ in
            channel.pipeline.addHandler(
                SIMarkerHandler(), name: "si-session-marker"
            )
        }
        let factory = OutboundPipelineFactory(
            nodes: [node],
            instrumentation: instrumentation,
            reusePolicy: .optIn,
            reusableSession: lane
        )
        let loop = group.next()
        let target = ProxyTarget(host: "example.com", port: 80)

        let first = SessionContext(
            inbound: .socks5,
            clientAddress: "127.0.0.1:51001",
            target: "example.com:80"
        )
        let firstChannel = try await siWithTimeout(
            factory.connect(on: loop, target: target, session: first)
        )
        #expect(firstChannel.isActive)

        // Closing the session must recycle the socket rather than tear it
        // down: `SessionTelemetryHandler.close` intercepts this call.
        try await firstChannel.close().get()
        try await siWaitUntil {
            await instrumentation.pool.totalIdleChannels == 1
        }
        #expect(firstChannel.isActive)

        let second = SessionContext(
            inbound: .httpConnect,
            clientAddress: "127.0.0.1:51002",
            target: "example.com:80"
        )
        let secondChannel = try await siWithTimeout(
            factory.connect(on: loop, target: target, session: second)
        )
        #expect(secondChannel === firstChannel)

        try await siWaitUntil {
            let snapshot = await instrumentation.snapshot(for: second.id)
            return snapshot?.outboundPoolReused == true
        }
        let firstSnapshot = try #require(
            await instrumentation.snapshot(for: first.id)
        )
        let secondSnapshot = try #require(
            await instrumentation.snapshot(for: second.id)
        )
        #expect(firstSnapshot.outboundPoolReused == false)
        #expect(secondSnapshot.outboundPoolReused == true)
        #expect(secondSnapshot.ruleMatched == "PROXY(\(node.label))")
        #expect(await instrumentation.pool.totalIdleChannels == 0)

        try await secondChannel.close().get()
        _ = await instrumentation.pool.drainAll()
        await instrumentation.pool.stopEvictionTimer()
        try await echo.close().get()
        try await group.shutdownGracefully()
    }

    @Test func disabledPolicyNeverReleasesANonReplayableChannel() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let echo = try await siEchoServer(group: group)
        let echoPort = try #require(echo.localAddress?.port)
        let instrumentation = siFreshInstrumentation()

        // `.direct` lane with the default `.disabled` policy: the pool is
        // consulted on the hot path but nothing is ever released into it.
        let factory = OutboundPipelineFactory(
            instrumentation: instrumentation
        )
        let session = SessionContext(
            inbound: .custom("test"),
            clientAddress: "unit-test",
            target: "127.0.0.1:\(echoPort)"
        )
        let channel = try await siWithTimeout(
            factory.connect(
                on: group.next(),
                target: ProxyTarget(
                    host: "127.0.0.1", port: UInt16(echoPort)
                ),
                session: session
            )
        )
        try await channel.close().get()
        try await siWaitUntil {
            let snapshot = await instrumentation.snapshot(for: session.id)
            return snapshot?.isActive == false
        }
        #expect(await instrumentation.pool.totalIdleChannels == 0)

        await instrumentation.pool.stopEvictionTimer()
        try await echo.close().get()
        try await group.shutdownGracefully()
    }

    @Test func connectPooledMarksReuseOnTheSuppliedSession() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let echo = try await siEchoServer(group: group)
        let instrumentation = siFreshInstrumentation()
        let node = siNode(port: UInt16(try #require(echo.localAddress?.port)))

        let client = try await ClientBootstrap(group: group)
            .connect(host: "127.0.0.1", port: Int(node.port))
            .get()
        await instrumentation.pool.releaseChannel(client, for: node)

        let session = SessionContext(
            inbound: .custom("test"),
            clientAddress: "unit-test",
            target: "example.com:443"
        )
        await instrumentation.begin(session)

        let proto = OutboundProtocol.shadowsocks(
            cipher: "aes-128-gcm", password: "instrumentation-test"
        )
        let leased = try await proto.connectPooled(
            using: group,
            to: node.host,
            port: Int(node.port),
            configuration: node,
            channelInitializer: { $0.eventLoop.makeSucceededVoidFuture() },
            session: session,
            instrumentation: instrumentation
        )
        #expect(leased === client)

        // No placeholder UUID: the reuse flag lands on the session that
        // actually owns this dial.
        let snapshot = try #require(
            await instrumentation.snapshot(for: session.id)
        )
        #expect(snapshot.outboundPoolReused == true)
        #expect(await instrumentation.tracker.totalSessionsCreated == 1)

        _ = await instrumentation.pool.drainAll()
        await instrumentation.pool.stopEvictionTimer()
        try await echo.close().get()
        try await group.shutdownGracefully()
    }
}

// MARK: - Suite C — PCAP tap

@Suite("Session instrumentation — PCAP tap")
struct SessionInstrumentationPCAPTests {

    @Test func captureTapExportsLibpcapWithRawLinkType() throws {
        let tap = PacketCaptureTap(maxPackets: 8)
        #expect(tap.isEnabled == false)

        let first = Data([0x45, 0x00, 0x00, 0x14] + [UInt8](repeating: 0, count: 16))
        let second = Data([0x60, 0x00, 0x00, 0x00] + [UInt8](repeating: 7, count: 12))
        tap.capture(first)
        #expect(tap.bufferedCount == 0)
        #expect(tap.totalCaptured == 0)

        tap.isEnabled = true
        tap.capture([first, second])
        #expect(tap.bufferedCount == 2)
        #expect(tap.totalCaptured == 2)

        let pcap = tap.exportPCAP()
        // 24-byte global header + two 16-byte record headers + payloads.
        #expect(pcap.count == 24 + 16 + first.count + 16 + second.count)
        #expect(Array(pcap.prefix(4)) == [0xD4, 0xC3, 0xB2, 0xA1])
        #expect(Array(pcap[4 ..< 6]) == [2, 0])   // version major
        #expect(Array(pcap[6 ..< 8]) == [4, 0])   // version minor
        // LINKTYPE_RAW (101) at offset 20.
        #expect(Array(pcap[20 ..< 24]) == [101, 0, 0, 0])
        // First record: incl_len / orig_len.
        #expect(Array(pcap[32 ..< 36]) == [UInt8(first.count), 0, 0, 0])
        #expect(Array(pcap[36 ..< 40]) == [UInt8(first.count), 0, 0, 0])
        #expect(pcap[40 ..< (40 + first.count)] == first)

        tap.reset()
        #expect(tap.isEnabled == false)
        #expect(tap.bufferedCount == 0)
        #expect(tap.totalCaptured == 0)
        #expect(tap.exportPCAP().count == 24)
    }

    @Test func captureTapEvictsOldestPacketsInCircularBuffer() throws {
        let tap = PacketCaptureTap(maxPackets: 2)
        tap.isEnabled = true
        tap.capture(Data([1]))
        tap.capture(Data([2]))
        tap.capture(Data([3]))
        #expect(tap.bufferedCount == 2)
        #expect(tap.totalCaptured == 3)

        let pcap = tap.exportPCAP()
        // Ordered records after wrap: [2] then [3].
        #expect(pcap.count == 24 + 16 + 1 + 16 + 1)
        #expect(pcap[40] == 2)
        #expect(pcap[57] == 3)
    }
}
