import Foundation
import Testing
import NIOCore
import NIOPosix
@testable import SwiftletCore

// MARK: - Thread-safe State Box

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) {
        self.value = value
    }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private final class EchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        context.writeAndFlush(data, promise: nil)
    }
}

// MARK: - Accumulating Read Collector

/// Collects *all* inbound bytes and resolves waiters by cumulative byte count.
///
/// The proxy reply (SOCKS5 method/reply or HTTP `200`) and the echoed payload
/// can be coalesced into a single TCP read.  A per-read waiter would consume
/// the combined buffer and leave the payload waiter pending forever, so wait
/// by total length instead — the same pattern used by the other live-link
/// integration suites.
private final class ReadCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private struct State {
        var accumulated = Data()
        var waiters: [(Int, EventLoopPromise<Data>)] = []
    }

    private let state = LockedBox(State())

    func waitForTotal(_ count: Int, on loop: EventLoop) -> EventLoopFuture<Data> {
        let promise = loop.makePromise(of: Data.self)
        state.withValue { s in
            if s.accumulated.count >= count {
                promise.succeed(Data(s.accumulated.prefix(count)))
            } else {
                s.waiters.append((count, promise))
            }
        }
        return promise.futureResult
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        let bytes = buffer.getBytes(
            at: buffer.readerIndex,
            length: buffer.readableBytes
        ) ?? []
        state.withValue { s in
            s.accumulated.append(contentsOf: bytes)
            s.waiters.removeAll { needed, promise in
                guard s.accumulated.count >= needed else { return false }
                promise.succeed(Data(s.accumulated.prefix(needed)))
                return true
            }
        }
    }
}

private enum IntegrationTimeout: Error {
    case expired
}

@Suite("Proxy TCP integration")
struct ProxyTCPIntegrationTests {
    private func withTimeout<T: Sendable>(
        _ future: EventLoopFuture<T>,
        seconds: Int = 5
    ) async throws -> T {
        let promise = future.eventLoop.makePromise(of: T.self)
        let timeout = future.eventLoop.scheduleTask(in: .seconds(Int64(seconds))) {
            promise.fail(IntegrationTimeout.expired)
        }
        future.whenComplete { result in
            timeout.cancel()
            promise.completeWith(result)
        }
        return try await promise.futureResult.get()
    }

    @Test func socks5RelaysPayloadWhenRequestAndPayloadShareARead() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let origin = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(EchoHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let socks = Socks5Server(group: group)
        let listener = try await socks.start(host: "127.0.0.1", port: 0)
        let originPort = try #require(origin.localAddress?.port)
        let socksPort = try #require(listener.localAddress?.port)

        let collector = ReadCollector()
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
        let method = try await withTimeout(methodFuture)
        #expect(Array(method.prefix(2)) == [0x05, 0x00])

        var requestAndPayload = client.allocator.buffer(capacity: 32)
        requestAndPayload.writeBytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1])
        requestAndPayload.writeInteger(UInt16(originPort), as: UInt16.self)
        requestAndPayload.writeString("payload")

        // 2 (method) + 10 (CONNECT reply) + 7 (echoed payload)
        let allFuture = collector.waitForTotal(19, on: loop)
        try await client.writeAndFlush(requestAndPayload).get()
        let all = try await withTimeout(allFuture)
        #expect(Array(all[2 ..< 4]) == [0x05, 0x00])
        #expect(String(decoding: all.suffix(7), as: UTF8.self) == "payload")

        try await client.close().get()
        try await socks.shutdown()
        try await origin.close().get()
        try await group.shutdownGracefully()
    }

    @Test func httpConnectRelaysPayloadWhenRequestAndPayloadShareARead() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let origin = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(EchoHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let http = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(HTTPInboundHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let originPort = try #require(origin.localAddress?.port)
        let httpPort = try #require(http.localAddress?.port)

        let collector = ReadCollector()
        let client = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.pipeline.addHandler(collector)
            }
            .connect(host: "127.0.0.1", port: httpPort)
            .get()
        let loop = client.eventLoop

        let okHeader = "HTTP/1.1 200 Connection Established\r\n\r\n"
        let headerLength = okHeader.utf8.count
        let payload = "payload"

        var request = client.allocator.buffer(capacity: 128)
        request.writeString(
            "CONNECT 127.0.0.1:\(originPort) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(originPort)\r\n\r\n" + payload
        )

        // Wait for the 200 reply AND the echoed residue in one cumulative
        // read; they may arrive in a single coalesced TCP segment.
        let allFuture = collector.waitForTotal(
            headerLength + payload.utf8.count,
            on: loop
        )
        try await client.writeAndFlush(request).get()
        let all = try await withTimeout(allFuture)
        #expect(
            String(decoding: all.prefix(headerLength), as: UTF8.self) == okHeader
        )
        #expect(
            String(decoding: all.suffix(payload.utf8.count), as: UTF8.self)
                == payload
        )

        try await client.close().get()
        try await http.close().get()
        try await origin.close().get()
        try await group.shutdownGracefully()
    }
}
