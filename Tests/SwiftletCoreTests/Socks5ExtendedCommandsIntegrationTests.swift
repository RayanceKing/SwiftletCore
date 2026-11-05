//===----------------------------------------------------------------------===//
//
//  Socks5ExtendedCommandsIntegrationTests.swift
//  SwiftletCore — SOCKS5 BIND / UDP ASSOCIATE live-link tests
//
//  Exercises the two RFC 1928 commands over real sockets:
//
//    BIND           — real listener, two-stage reply, reverse TCP relay and
//                     control-channel close propagation.
//    UDP ASSOCIATE  — real DatagramChannel relay talking to a real UDP echo
//                     server, with SOCKS5 datagram encapsulation/decapsulation.
//
//  Pure codec tests cover IPv4 / IPv6 / domain headers, FRAG, RSV and
//  truncated datagrams.  All helpers are uniquely `S5`-prefixed so they
//  cannot collide with private helpers in other integration test files.
//
//===----------------------------------------------------------------------===//

import Foundation
import Testing
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@testable import SwiftletCore

// MARK: - Timeout

private struct S5TestTimeout: Error {}

/// Races a SwiftNIO future against a wall-clock deadline so a broken relay
/// fails the test instead of hanging the whole suite.
private func s5WithTimeout<T: Sendable>(
    _ future: EventLoopFuture<T>,
    seconds: TimeInterval = 5
) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await future.get() }
        group.addTask {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            throw S5TestTimeout()
        }
        let value = try await group.next()!
        group.cancelAll()
        return value
    }
}

// MARK: - Locked box

private final class S5Box<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

// MARK: - TCP byte collector

/// Accumulates every inbound byte and resolves waiters once the cumulative
/// byte count reaches a threshold.  Waiting on a total (rather than a single
/// read) is essential because SOCKS5 replies and payload can coalesce.
private final class S5ByteCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private struct State {
        var bytes = Data()
        var waiters: [(Int, EventLoopPromise<Data>)] = []
    }

    private let box = S5Box(State())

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

// MARK: - UDP datagram collector

private final class S5DatagramCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>

    private struct State {
        var packets: [Data] = []
        var waiters: [(Int, EventLoopPromise<[Data]>)] = []
    }

    private let box = S5Box(State())

    var count: Int { box.withValue { $0.packets.count } }

    func waitForCount(_ n: Int, on loop: EventLoop) -> EventLoopFuture<[Data]> {
        let promise = loop.makePromise(of: [Data].self)
        let already = box.withValue { state -> [Data]? in
            if state.packets.count >= n { return state.packets }
            state.waiters.append((n, promise))
            return nil
        }
        if let already { promise.succeed(already) }
        return promise.futureResult
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        let packet = Data(buffer.readBytes(length: buffer.readableBytes) ?? [])
        let ready: [(EventLoopPromise<[Data]>, [Data])] = box.withValue { state in
            state.packets.append(packet)
            var ready: [(EventLoopPromise<[Data]>, [Data])] = []
            var remaining: [(Int, EventLoopPromise<[Data]>)] = []
            for waiter in state.waiters {
                if state.packets.count >= waiter.0 {
                    ready.append((waiter.1, state.packets))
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

// MARK: - UDP echo server

private final class S5UDPEchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        let reply = AddressedEnvelope(
            remoteAddress: envelope.remoteAddress,
            data: envelope.data
        )
        context.writeAndFlush(wrapOutboundOut(reply), promise: nil)
    }
}

// MARK: - Handshake helpers

private func s5Greeting() -> [UInt8] {
    [0x05, 0x01, 0x00]
}

private func s5Request(command: UInt8) -> [UInt8] {
    // ATYP = IPv4, DST.ADDR = 0.0.0.0, DST.PORT = 0 (wildcard peer / UDP hint).
    [0x05, command, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
}

private func s5Write(_ bytes: [UInt8], to channel: Channel) async throws {
    var buffer = channel.allocator.buffer(capacity: bytes.count)
    buffer.writeBytes(bytes)
    try await channel.writeAndFlush(buffer)
}

/// Parses the BND.ADDR / BND.PORT tail of a 10-byte IPv4 reply.
private func s5IPv4BindEndpoint(_ frame: Data) throws -> (String, Int) {
    guard frame.count == 10, frame[3] == 0x01 else {
        throw S5TestTimeout()
    }
    let host = "\(frame[4]).\(frame[5]).\(frame[6]).\(frame[7])"
    let port = (Int(frame[8]) << 8) | Int(frame[9])
    return (host, port)
}

// MARK: - Codec unit tests

@Suite("SOCKS5 UDP datagram codec — RFC 1928 §7")
struct Socks5UDPCodecTests {

    @Test func ipv4RoundTrip() throws {
        let original = Socks5UDPDatagram(
            target: .ipv4(address: "203.0.113.7", port: 5353),
            payload: Data("dns-payload".utf8)
        )
        let decoded = try Socks5UDPCodec.decode(Socks5UDPCodec.encode(original))
        #expect(decoded == original)
    }

    @Test func domainRoundTrip() throws {
        let original = Socks5UDPDatagram(
            target: .domain(name: "example.com", port: 443),
            payload: Data([0x00, 0xFF, 0x10])
        )
        let decoded = try Socks5UDPCodec.decode(Socks5UDPCodec.encode(original))
        #expect(decoded == original)
    }

    @Test func ipv6RoundTrip() throws {
        let original = Socks5UDPDatagram(
            target: .ipv6(address: "::1", port: 8080),
            payload: Data("v6".utf8)
        )
        let decoded = try Socks5UDPCodec.decode(Socks5UDPCodec.encode(original))
        #expect(decoded == original)
    }

    @Test func ipv6FormattingCompressesLongestZeroRun() {
        #expect(Socks5AddressEncoder.formatIPv6(
            [UInt8](repeating: 0, count: 15) + [1]
        ) == "::1")
        #expect(Socks5AddressEncoder.formatIPv6(
            [0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 12)
        ) == "2001:db8::")
    }

    @Test func fragmentationIsRejected() {
        let bytes: [UInt8] = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x35]
        #expect(throws: Socks5UDPError.fragmentationNotSupported(1)) {
            _ = try Socks5UDPCodec.decode(Data(bytes))
        }
    }

    @Test func nonZeroReservedIsRejected() {
        let bytes: [UInt8] = [0x00, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35]
        #expect(throws: Socks5UDPError.invalidReserved(1)) {
            _ = try Socks5UDPCodec.decode(Data(bytes))
        }
    }

    @Test func truncatedDatagramIsRejected() {
        #expect(throws: Socks5UDPError.datagramTooShort) {
            _ = try Socks5UDPCodec.decode(Data([0x00, 0x00, 0x01]))
        }
        #expect(throws: Socks5UDPError.datagramTooShort) {
            // ATYP=IPv4 but only 3 of the required 6 address+port bytes.
            _ = try Socks5UDPCodec.decode(
                Data([0x00, 0x00, 0x00, 0x01, 127, 0, 0])
            )
        }
    }

    @Test func responseEncoderHonoursIPv6BindAddress() {
        var buffer = ByteBuffer()
        Socks5AddressEncoder.encodeResponse(
            reply: .succeeded,
            bindHost: "::1",
            bindPort: 1080,
            into: &buffer
        )
        let bytes = [UInt8](buffer.readableBytesView)
        #expect(bytes[0] == 0x05)
        #expect(bytes[1] == 0x00)   // REP = succeeded
        #expect(bytes[2] == 0x00)   // RSV
        #expect(bytes[3] == 0x04)   // ATYP = IPv6
        #expect(bytes.count == 22)  // 4 + 16 + 2
        #expect(Array(bytes[4 ..< 19]) == [UInt8](repeating: 0, count: 15))
        #expect(bytes[19] == 1)
        #expect((Int(bytes[20]) << 8) | Int(bytes[21]) == 1080)
    }
}

// MARK: - Live BIND / UDP ASSOCIATE tests

@Suite("SOCKS5 extended commands — real sockets")
struct Socks5ExtendedCommandsTests {

    @Test func bindAdvertisesListenerThenRelaysAcceptedPeer() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        // The event loop group is shut down with `await` at the end of the
        // test; `syncShutdownGracefully()` is unavailable in async contexts.
        let loop = group.next()

        let server = Socks5Server(group: group)
        let listener = try await server.start(host: "127.0.0.1", port: 0)
        guard let socksPort = listener.localAddress?.port else {
            Issue.record("SOCKS5 listener has no local port")
            try await group.shutdownGracefully()
            return
        }

        let collector = S5ByteCollector()
        let control = try await ClientBootstrap(group: group)
            .channelInitializer { $0.pipeline.addHandler(collector) }
            .connect(host: "127.0.0.1", port: socksPort).get()

        try await s5Write(s5Greeting(), to: control)
        let method = try await s5WithTimeout(collector.waitForTotal(2, on: loop))
        #expect(Array(method.prefix(2)) == [0x05, 0x00])

        // ---- BIND request → first reply carries the listener endpoint ----
        try await s5Write(s5Request(command: 0x02), to: control)
        let afterFirst = try await s5WithTimeout(collector.waitForTotal(12, on: loop))
        let firstReply = Data(afterFirst[2 ..< 12])
        #expect(firstReply[0] == 0x05)
        #expect(firstReply[1] == 0x00)   // REP = succeeded
        let (bindHost, bindPort) = try s5IPv4BindEndpoint(firstReply)
        #expect(bindHost == "127.0.0.1")
        #expect(bindPort > 0)

        // ---- Real peer connects to the advertised BIND listener ----------
        let peerCollector = S5ByteCollector()
        let peer = try await ClientBootstrap(group: group)
            .channelInitializer { $0.pipeline.addHandler(peerCollector) }
            .connect(host: bindHost, port: bindPort).get()

        let afterSecond = try await s5WithTimeout(collector.waitForTotal(22, on: loop))
        let secondReply = Data(afterSecond[12 ..< 22])
        #expect(secondReply[0] == 0x05)
        #expect(secondReply[1] == 0x00)
        #expect(secondReply[3] == 0x01)
        // The second reply must advertise the accepted peer's source port,
        // which is different from the listener port.
        let (_, peerPort) = try s5IPv4BindEndpoint(secondReply)
        #expect(peerPort > 0)
        #expect(peerPort != bindPort)

        // ---- Bidirectional raw relay -------------------------------------
        try await s5Write(Array("from-peer".utf8), to: peer)
        let toControl = try await s5WithTimeout(collector.waitForTotal(31, on: loop))
        #expect(Data(toControl[22 ..< 31]) == Data("from-peer".utf8))

        try await s5Write(Array("from-client".utf8), to: control)
        let toPeer = try await s5WithTimeout(peerCollector.waitForTotal(11, on: loop))
        #expect(Data(toPeer) == Data("from-client".utf8))

        // ---- Control channel teardown closes the accepted peer ----------
        try await control.close()
        _ = try await s5WithTimeout(peer.closeFuture, seconds: 3)
        #expect(peer.isActive == false)

        try await listener.close()
        try await group.shutdownGracefully()
    }

    @Test func udpAssociateRelaysToRealUDPServerAndClosesWithControl() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        // The event loop group is shut down with `await` at the end of the
        // test; `syncShutdownGracefully()` is unavailable in async contexts.
        let loop = group.next()

        // A real UDP echo server that the SOCKS5 relay must decapsulate to.
        let echo = try await DatagramBootstrap(group: group)
            .channelInitializer { $0.pipeline.addHandler(S5UDPEchoHandler()) }
            .bind(host: "127.0.0.1", port: 0).get()
        guard let echoPort = echo.localAddress?.port else {
            Issue.record("UDP echo server has no local port")
            try await group.shutdownGracefully()
            return
        }

        let server = Socks5Server(group: group)
        let listener = try await server.start(host: "127.0.0.1", port: 0)
        guard let socksPort = listener.localAddress?.port else {
            Issue.record("SOCKS5 listener has no local port")
            try await group.shutdownGracefully()
            return
        }

        let controlCollector = S5ByteCollector()
        let control = try await ClientBootstrap(group: group)
            .channelInitializer { $0.pipeline.addHandler(controlCollector) }
            .connect(host: "127.0.0.1", port: socksPort).get()

        try await s5Write(s5Greeting(), to: control)
        let method = try await s5WithTimeout(controlCollector.waitForTotal(2, on: loop))
        #expect(Array(method.prefix(2)) == [0x05, 0x00])

        try await s5Write(s5Request(command: 0x03), to: control)
        let afterReply = try await s5WithTimeout(controlCollector.waitForTotal(12, on: loop))
        let reply = Data(afterReply[2 ..< 12])
        #expect(reply[0] == 0x05)
        #expect(reply[1] == 0x00)
        let (relayHost, relayPort) = try s5IPv4BindEndpoint(reply)
        #expect(relayHost == "127.0.0.1")
        #expect(relayPort > 0)

        // ---- Client-side UDP socket --------------------------------------
        let udpCollector = S5DatagramCollector()
        let clientUDP = try await DatagramBootstrap(group: group)
            .channelInitializer { $0.pipeline.addHandler(udpCollector) }
            .bind(host: "127.0.0.1", port: 0).get()

        let relayAddress = try SocketAddress(ipAddress: relayHost, port: relayPort)
        let payload = Data("ping-through-socks5-udp".utf8)
        let framed = Socks5UDPCodec.encode(
            target: .ipv4(address: "127.0.0.1", port: echoPort),
            payload: payload
        )
        var buffer = clientUDP.allocator.buffer(capacity: framed.count)
        buffer.writeBytes([UInt8](framed))
        let envelope = AddressedEnvelope<ByteBuffer>(
            remoteAddress: relayAddress, data: buffer
        )
        try await clientUDP.writeAndFlush(envelope)

        let packets = try await s5WithTimeout(udpCollector.waitForCount(1, on: loop))
        let decoded = try Socks5UDPCodec.decode(packets[0])
        #expect(decoded.payload == payload)
        #expect(decoded.frag == 0)
        switch decoded.target {
        case .ipv4(let address, let port):
            #expect(address == "127.0.0.1")
            #expect(port == echoPort)
        default:
            Issue.record("Expected an IPv4 source address in the UDP reply header")
        }

        // ---- RFC 1928: closing the control TCP connection ends the
        //      association, so a later datagram must not be relayed. -------
        try await control.close()
        try await Task.sleep(nanoseconds: 150_000_000)
        var again = clientUDP.allocator.buffer(capacity: framed.count)
        again.writeBytes([UInt8](framed))
        try await clientUDP.writeAndFlush(
            AddressedEnvelope<ByteBuffer>(remoteAddress: relayAddress, data: again)
        )
        try await Task.sleep(nanoseconds: 250_000_000)
        #expect(udpCollector.count == 1)

        try await clientUDP.close()
        try await echo.close()
        try await listener.close()
        try await group.shutdownGracefully()
    }
}
