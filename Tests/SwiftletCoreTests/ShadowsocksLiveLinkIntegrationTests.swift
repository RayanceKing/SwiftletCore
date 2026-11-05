//===----------------------------------------------------------------------===//
//
//  ShadowsocksLiveLinkIntegrationTests.swift
//  SwiftletCoreTests — Real End-to-End Proxy Link
//
//  These tests deliberately do NOT stop at a codec round-trip.  Each one
//  spins up three real sockets:
//
//     client ──SOCKS5 / HTTP CONNECT──> inbound server
//            ──Shadowsocks AEAD (real TCP)──> test SS server
//            ──plain TCP──> origin echo server
//
//  The SS server is a minimal but genuine AEAD endpoint built from the
//  public `ShadowsocksCipher` / `ShadowsocksSession`: it consumes the
//  client salt, decrypts stream frames, parses the SOCKS5-style address
//  header, dials the origin, forwards plaintext, and re-encrypts origin
//  replies under its own salt.  This verifies real interop, payload
//  integrity, origin receipt, and close propagation.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
import NIOCore
import NIOPosix
@testable import SwiftletCore

// MARK: - Timeout Helper

private enum LinkTimeout: Error, Sendable {
    case expired
}

private func withTimeout<T: Sendable>(
    _ future: EventLoopFuture<T>,
    seconds: Int64 = 5
) async throws -> T {
    let promise = future.eventLoop.makePromise(of: T.self)
    let timeout = future.eventLoop.scheduleTask(in: .seconds(seconds)) {
        promise.fail(LinkTimeout.expired)
    }
    future.whenComplete { result in
        timeout.cancel()
        promise.completeWith(result)
    }
    return try await promise.futureResult.get()
}

/// Minimal thread-safe box; avoids depending on a specific SwiftNIO
/// concurrency-helper module version.
private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

/// A multi-waiter close notification that never holds an unfulfilled
/// `EventLoopPromise` at construction time.  Every waiter promise is created
/// lazily inside `wait(on:)` and is guaranteed to be completed either by
/// `fire()` or `cancelAll()`, so NIO can never raise a "leaking promise"
/// fatal error when the signal is torn down on a path that never observed
/// the close (e.g. a BLOCK decision that dials nothing).
private final class CloseSignal: @unchecked Sendable {
    private struct State {
        var fired = false
        var waiters: [EventLoopPromise<Void>] = []
    }

    private let state = LockedBox(State())

    func fire() {
        let waiters = state.withValue { s -> [EventLoopPromise<Void>] in
            guard !s.fired else { return [] }
            s.fired = true
            let pending = s.waiters
            s.waiters.removeAll()
            return pending
        }
        for waiter in waiters { waiter.succeed(()) }
    }

    func wait(on loop: EventLoop) -> EventLoopFuture<Void> {
        let promise = loop.makePromise(of: Void.self)
        let alreadyFired = state.withValue { s -> Bool in
            if s.fired { return true }
            s.waiters.append(promise)
            return false
        }
        if alreadyFired { promise.succeed(()) }
        return promise.futureResult
    }

    /// Completes any outstanding waiters so no EventLoopPromise is leaked
    /// when the owning link is torn down on a non-happy path.
    func cancelAll() {
        let waiters = state.withValue { s -> [EventLoopPromise<Void>] in
            let pending = s.waiters
            s.waiters.removeAll()
            return pending
        }
        for waiter in waiters { waiter.fail(LinkTimeout.expired) }
    }
}

// MARK: - Accumulating Read Collector

/// Collects all inbound bytes and resolves waiters by *total* byte count,
/// so a SOCKS5/HTTP reply coalesced with echoed payload in one TCP read
/// cannot deadlock the test.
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

// MARK: - Origin Echo Server

private final class RecordingEchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let receivedBox: LockedBox<Data>
    private let closeSignal: CloseSignal

    init(
        receivedBox: LockedBox<Data>,
        closeSignal: CloseSignal
    ) {
        self.receivedBox = receivedBox
        self.closeSignal = closeSignal
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        let bytes = buffer.getBytes(
            at: buffer.readerIndex,
            length: buffer.readableBytes
        ) ?? []
        receivedBox.withValue { $0.append(contentsOf: bytes) }
        context.writeAndFlush(data, promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        closeSignal.fire()
        context.fireChannelInactive()
    }
}

// MARK: - Minimal Real Shadowsocks Server

/// Encrypts origin replies with the server's own salt.  The client's
/// `ShadowsocksOutboundHandler` expects a fresh salt at the head of the
/// inbound stream, exactly like a real Shadowsocks server.
private final class ShadowsocksServerReplyHandler: ChannelInboundHandler,
                                                    @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let clientChannel: Channel
    private let session: ShadowsocksSession
    private var pendingSalt: Data

    init(clientChannel: Channel, cipher: ShadowsocksCipher) {
        self.clientChannel = clientChannel
        let (salt, session) = cipher.newSession()
        self.session = session
        self.pendingSalt = salt
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        guard let bytes = buffer.readBytes(length: buffer.readableBytes),
              !bytes.isEmpty
        else { return }

        do {
            var output = Data()
            if !pendingSalt.isEmpty {
                output.append(pendingSalt)
                pendingSalt = Data()
            }
            output.append(try session.encryptStreamChunk(plaintext: Data(bytes)))
            var outbound = clientChannel.allocator.buffer(capacity: output.count)
            outbound.writeBytes(output)
            clientChannel.writeAndFlush(outbound, promise: nil)
        } catch {
            context.fireErrorCaught(error)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        clientChannel.close(mode: .all, promise: nil)
        context.fireChannelInactive()
    }
}

/// Server-side AEAD endpoint: salt → stream frames → plaintext, then
/// SOCKS5 address header → real TCP dial to the origin.
private final class ShadowsocksTestServerHandler: ChannelInboundHandler,
                                                   @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private enum State {
        case waitingForSalt
        case waitingForLength
        case waitingForPayload(Int)
    }

    private let cipher: ShadowsocksCipher
    private var state: State = .waitingForSalt
    private var decryptSession: ShadowsocksSession?
    private var inboundBuffer: [UInt8] = []
    private var plaintext: [UInt8] = []
    private var headerParsed = false
    private var originConnecting = false
    private var originChannel: Channel?

    init(cipher: ShadowsocksCipher) {
        self.cipher = cipher
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        guard let bytes = buffer.readBytes(length: buffer.readableBytes) else {
            return
        }
        inboundBuffer.append(contentsOf: bytes)
        process(context: context)
    }

    private func process(context: ChannelHandlerContext) {
        defer { consumePlaintext(context: context) }

        let tagLen = cipher.cipherType.tagLength
        let saltLen = cipher.cipherType.saltLength

        while !inboundBuffer.isEmpty {
            switch state {
            case .waitingForSalt:
                guard inboundBuffer.count >= saltLen else { return }
                let salt = Data(inboundBuffer.prefix(saltLen))
                inboundBuffer.removeFirst(saltLen)
                decryptSession = cipher.session(from: salt)
                state = .waitingForLength

            case .waitingForLength:
                guard let session = decryptSession else { return }
                let frameLength = 2 + tagLen
                guard inboundBuffer.count >= frameLength else { return }
                let frame = Data(inboundBuffer.prefix(frameLength))
                do {
                    let length = try session.decryptStreamLength(ciphertext: frame)
                    guard length <= cipher.cipherType.maxChunkSize else { return }
                    inboundBuffer.removeFirst(frameLength)
                    state = .waitingForPayload(length)
                } catch {
                    context.fireErrorCaught(error)
                    context.close(promise: nil)
                    return
                }

            case .waitingForPayload(let length):
                guard let session = decryptSession else { return }
                let frameLength = length + tagLen
                guard inboundBuffer.count >= frameLength else { return }
                let frame = Data(inboundBuffer.prefix(frameLength))
                do {
                    let plain = try session.decryptStreamPayload(
                        ciphertext: frame,
                        length: length
                    )
                    inboundBuffer.removeFirst(frameLength)
                    state = .waitingForLength
                    plaintext.append(contentsOf: plain)
                } catch {
                    context.fireErrorCaught(error)
                    context.close(promise: nil)
                    return
                }
            }
        }
    }

    private func consumePlaintext(context: ChannelHandlerContext) {
        if !headerParsed {
            guard let target = parseAddressHeader() else { return }
            headerParsed = true
            connectToOrigin(context: context, host: target.host, port: target.port)
        }
        drainPlaintext()
    }

    /// Parses `ATYP + address + port` and removes it from `plaintext`.
    private func parseAddressHeader() -> (host: String, port: UInt16)? {
        guard plaintext.count >= 2 else { return nil }
        let atyp = plaintext[0]
        let offset: Int
        let host: String

        switch atyp {
        case 0x01:  // IPv4
            guard plaintext.count >= 1 + 4 + 2 else { return nil }
            host = "\(plaintext[1]).\(plaintext[2]).\(plaintext[3]).\(plaintext[4])"
            offset = 5
        case 0x03:  // domain
            let nameLength = Int(plaintext[1])
            guard plaintext.count >= 2 + nameLength + 2 else { return nil }
            host = String(
                decoding: plaintext[2 ..< (2 + nameLength)],
                as: UTF8.self
            )
            offset = 2 + nameLength
        default:
            return nil
        }

        guard plaintext.count >= offset + 2 else { return nil }
        let port = (UInt16(plaintext[offset]) << 8) | UInt16(plaintext[offset + 1])
        plaintext.removeFirst(offset + 2)
        return (host, port)
    }

    private func connectToOrigin(
        context: ChannelHandlerContext,
        host: String,
        port: UInt16
    ) {
        guard !originConnecting else { return }
        originConnecting = true

        // Only Sendable values may cross into the connect callback.
        let clientChannel = context.channel
        let replyHandler = ShadowsocksServerReplyHandler(
            clientChannel: clientChannel,
            cipher: cipher
        )

        ClientBootstrap(group: context.eventLoop)
            .channelInitializer { channel in
                channel.pipeline.addHandler(replyHandler)
            }
            .connect(host: host, port: Int(port))
            .whenComplete { [self] result in
                switch result {
                case .success(let channel):
                    self.originChannel = channel
                    self.drainPlaintext()
                case .failure(let error):
                    clientChannel.pipeline.fireErrorCaught(error)
                    clientChannel.close(promise: nil)
                }
            }
    }

    private func drainPlaintext() {
        guard let channel = originChannel, !plaintext.isEmpty else { return }
        var buffer = channel.allocator.buffer(capacity: plaintext.count)
        buffer.writeBytes(plaintext)
        plaintext.removeAll()
        channel.writeAndFlush(buffer, promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        originChannel?.close(mode: .all, promise: nil)
        originChannel = nil
        context.fireChannelInactive()
    }
}

// MARK: - Live Link Tests

@Suite("Shadowsocks live link integration")
struct ShadowsocksLiveLinkIntegrationTests {

    private let password = "swiftlet-live-link-secret"
    private let payload = "swiftlet-live-payload"

    /// Boots origin + real SS server + unified outbound factory, then
    /// returns the ports and the promise used to observe close propagation.
    private func bootstrapLink(
        group: EventLoopGroup
    ) async throws -> (
        originPort: Int,
        connector: SwiftletUpstreamConnector,
        received: LockedBox<Data>,
        originClosed: CloseSignal,
        origin: Channel,
        ssServer: Channel
    ) {
        let cipher = ShadowsocksCipher(type: .aes128GCM, password: password)
        let received = LockedBox(Data())
        let originClosed = CloseSignal()

        let origin = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    RecordingEchoHandler(
                        receivedBox: received,
                        closeSignal: originClosed
                    )
                )
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let originPort = try #require(origin.localAddress?.port)

        let ssServer = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    ShadowsocksTestServerHandler(cipher: cipher)
                )
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let ssPort = try #require(ssServer.localAddress?.port)

        let node = ProxyNodeConfiguration.shadowsocks(
            host: "127.0.0.1",
            port: UInt16(ssPort),
            cipher: "aes-128-gcm",
            password: password,
            obfsMode: nil,
            obfsHost: nil
        )
        let connector = OutboundPipelineFactory(nodes: [node])
            .makeUpstreamConnector()

        return (
            originPort, connector, received, originClosed, origin, ssServer
        )
    }

    @Test func socks5ReachesOriginThroughRealShadowsocksServer() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let link = try await bootstrapLink(group: group)
        defer { link.originClosed.cancelAll() }

        let socks = Socks5Server(group: group, upstreamConnector: link.connector)
        let listener = try await socks.start(host: "127.0.0.1", port: 0)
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

        var request = client.allocator.buffer(capacity: 16)
        request.writeBytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1])
        request.writeInteger(UInt16(link.originPort), as: UInt16.self)
        // greeting(2) + SOCKS5 success reply(10)
        let replyFuture = collector.waitForTotal(12, on: loop)
        try await client.writeAndFlush(request).get()
        let reply = try await withTimeout(replyFuture)
        // The full SOCKS5 success reply (VER, REP=0, RSV, ATYP, BND.ADDR, BND.PORT).
        #expect(
            Array(reply[2 ..< 12]) ==
            [0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        )

        var payloadBuffer = client.allocator.buffer(capacity: payload.utf8.count)
        payloadBuffer.writeString(payload)
        let echoFuture = collector.waitForTotal(
            12 + payload.utf8.count,
            on: loop
        )
        try await client.writeAndFlush(payloadBuffer).get()
        let all = try await withTimeout(echoFuture)
        let echoed = String(
            decoding: all.suffix(payload.utf8.count),
            as: UTF8.self
        )
        #expect(echoed == payload)

        let originSaw = link.received.withValue { $0 }
        #expect(String(decoding: originSaw, as: UTF8.self) == payload)

        // Client close must propagate through SOCKS5 → SS → origin.
        try await client.close().get()
        try await withTimeout(link.originClosed.wait(on: loop))

        try await socks.shutdown()
        try await link.ssServer.close().get()
        try await link.origin.close().get()
        try await group.shutdownGracefully()
    }

    @Test func httpConnectReachesOriginThroughRealShadowsocksServer() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let link = try await bootstrapLink(group: group)
        defer { link.originClosed.cancelAll() }

        let http = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    HTTPInboundHandler(upstreamConnector: link.connector)
                )
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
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

        var request = client.allocator.buffer(capacity: 128)
        request.writeString(
            "CONNECT 127.0.0.1:\(link.originPort) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(link.originPort)\r\n\r\n"
        )
        let headerFuture = collector.waitForTotal(headerLength, on: loop)
        try await client.writeAndFlush(request).get()
        let header = try await withTimeout(headerFuture)
        #expect(String(decoding: header, as: UTF8.self) == okHeader)

        var payloadBuffer = client.allocator.buffer(capacity: payload.utf8.count)
        payloadBuffer.writeString(payload)
        let echoFuture = collector.waitForTotal(
            headerLength + payload.utf8.count,
            on: loop
        )
        try await client.writeAndFlush(payloadBuffer).get()
        let all = try await withTimeout(echoFuture)
        let echoed = String(
            decoding: all.suffix(payload.utf8.count),
            as: UTF8.self
        )
        #expect(echoed == payload)

        let originSaw = link.received.withValue { $0 }
        #expect(String(decoding: originSaw, as: UTF8.self) == payload)

        try await client.close().get()
        try await withTimeout(link.originClosed.wait(on: loop))

        try await http.close().get()
        try await link.ssServer.close().get()
        try await link.origin.close().get()
        try await group.shutdownGracefully()
    }

    /// A BLOCK routing decision must never open an upstream socket.
    @Test func blockDecisionDoesNotReachShadowsocksServer() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let link = try await bootstrapLink(group: group)

        let engine = RoutingEngine()
        await engine.add(
            rule: .domainSuffix("127.0.0.1", decision: .block)
        )
        let factory = OutboundPipelineFactory(
            nodes: [],
            routingEngine: engine
        )
        let selection = await factory.select(
            for: ProxyTarget(host: "127.0.0.1", port: UInt16(link.originPort))
        )
        #expect(selection == .blocked("127.0.0.1"))

        // Nothing was dialled, so the origin never observed a connection.
        let originSaw = link.received.withValue { $0 }
        #expect(originSaw.isEmpty)

        try await link.ssServer.close().get()
        try await link.origin.close().get()
        try await group.shutdownGracefully()
    }
}
