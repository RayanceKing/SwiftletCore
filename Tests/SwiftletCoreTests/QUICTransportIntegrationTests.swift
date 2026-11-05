import Foundation
import NIOCore
import NIOPosix
import Testing
@testable import SwiftletCore

// MARK: - Test helpers

private enum LinkTimeout: Error {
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

private struct CollectorState {
    var data = Data()
    var waiters: [(count: Int, promise: EventLoopPromise<Data>)] = []
}

private final class ByteCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let box = LockedBox(CollectorState())

    func waitForTotal(_ count: Int, on loop: EventLoop) -> EventLoopFuture<Data> {
        let promise = loop.makePromise(of: Data.self)
        box.withValue { state in
            if state.data.count >= count {
                promise.succeed(state.data)
            } else {
                state.waiters.append((count, promise))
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
        box.withValue { state in
            state.data.append(contentsOf: bytes)
            state.waiters.removeAll { waiter in
                guard state.data.count >= waiter.count else { return false }
                waiter.promise.succeed(state.data)
                return true
            }
        }
    }
}

/// Deterministic in-process QUIC peer.  It implements the same
/// `QUICTransport` contract as `NetworkQUICTransport` but never touches the
/// network, so the full SwiftNIO loopback chain can be exercised offline.
private enum QUICTestPeerMode {
    case echo
    case hysteria2
    case tuic
}

private final class QUICTestPeer: @unchecked Sendable {
    private let mode: QUICTestPeerMode
    private let accumulate = LockedBox(ByteBuffer())

    init(mode: QUICTestPeerMode) { self.mode = mode }

    func replies(for data: Data) -> [Data] {
        switch mode {
        case .echo:
            return [data]
        case .hysteria2:
            return hysteria2Replies(for: data)
        case .tuic:
            return tuicReplies(for: data)
        }
    }

    private func hysteria2Replies(for data: Data) -> [Data] {
        // Hysteria2 handshake bytes are QUIC-varint headers, not frames.
        // Only complete tcpData frames are echoed.
        var replies: [Data] = []
        var offset = 0
        while offset + 5 <= data.count {
            let type = data[offset]
            guard type == Hysteria2FrameType.tcpData.rawValue else {
                offset += 1
                continue
            }
            let length = (Int(data[offset + 3]) << 8) | Int(data[offset + 4])
            guard offset + 5 + length <= data.count else { break }
            let frame = Data(data[offset ..< (offset + 5 + length)])
            if case .tcpData(let streamID, let payload)? =
                try? Hysteria2FrameParser.parse(frame) {
                replies.append(
                    Hysteria2FrameBuilder.build(
                        .tcpData(streamID: streamID, payload: payload)
                    )
                )
            }
            offset += 5 + length
        }
        return replies
    }

    private func tuicReplies(for data: Data) -> [Data] {
        var replies: [Data] = []
        accumulate.withValue { buffer in
            var incoming = ByteBuffer(bytes: data)
            buffer.writeBuffer(&incoming)
            while true {
                do {
                    guard let frame = try TUICStreamDecoder.decodeNextFrame(
                        from: &buffer
                    ) else { break }
                    if case .packet(let sessionID, let payload) = frame {
                        var encoded = TUICFrameEncoder.encode(
                                .packet(sessionID: sessionID, payload: payload)
                            )
                            let bytes = encoded.readBytes(
                                length: encoded.readableBytes
                            ) ?? []
                            replies.append(Data(bytes))
                    }
                } catch {
                    buffer.clear()
                    break
                }
            }
            buffer.discardReadBytes()
        }
        return replies
    }
}

private final class LoopbackQUICTransport: QUICTransport, @unchecked Sendable {
    private struct State {
        var endpoint: QUICEndpoint?
        var onData: (@Sendable (Data) -> Void)?
        var onState: (@Sendable (QUICTransportState) -> Void)?
        var value: QUICTransportState = .idle
        var sent: [Data] = []
    }

    private let box = LockedBox(State())
    private let peer: QUICTestPeer

    init(mode: QUICTestPeerMode) {
        self.peer = QUICTestPeer(mode: mode)
    }

    var sentBytes: [Data] { box.withValue { $0.sent } }
    var connectedEndpoint: QUICEndpoint? { box.withValue { $0.endpoint } }

    func connect(
        to endpoint: QUICEndpoint,
        onData: @escaping @Sendable (Data) -> Void,
        onState: @escaping @Sendable (QUICTransportState) -> Void
    ) async throws {
        box.withValue {
            $0.endpoint = endpoint
            $0.onData = onData
            $0.onState = onState
            $0.value = .connecting
        }
        onState(.connecting)
        box.withValue { $0.value = .ready }
        onState(.ready)
    }

    func send(_ data: Data) async throws {
        box.withValue { $0.sent.append(data) }
        let callback = box.withValue { $0.onData }
        for reply in peer.replies(for: data) {
            callback?(reply)
        }
    }

    func close() async {
        let callback = box.withValue { state -> (@Sendable (QUICTransportState) -> Void)? in
            state.value = .closed
            return state.onState
        }
        callback?(.closed)
    }

    func state() -> QUICTransportState { box.withValue { $0.value } }
}

// MARK: - Tests

@Suite("QUIC transport integration")
struct QUICTransportIntegrationTests {

    @Test func networkTransportRejectsSendBeforeConnect() async throws {
        let transport = NetworkQUICTransport()
        #expect(transport.state() == .idle)
        do {
            try await transport.send(Data([0x01]))
            Issue.record("send before connect should fail")
        } catch let error as QUICTransportError {
            guard case .notConnected = error else {
                Issue.record("unexpected error: \(error)")
                return
            }
        }
        await transport.close()
        #expect(transport.state() == .closed)
    }

    @Test func bridgeCarriesBytesBothWaysOverRealSocket() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }

        let transport = LoopbackQUICTransport(mode: .echo)
        let bridge = QUICStreamBridge(transport: transport)
        let channel = try await bridge.connect(
            on: group.next(),
            endpoint: QUICEndpoint(
                host: "127.0.0.1", port: 443,
                alpn: [QUICALPN.hysteria2]
            )
        ).get()

        let collector = ByteCollector()
        try await channel.pipeline.addHandler(collector).get()

        let payload = "quic-bridge-roundtrip"
        var buffer = channel.allocator.buffer(capacity: payload.utf8.count)
        buffer.writeString(payload)
        let echo = collector.waitForTotal(payload.utf8.count, on: channel.eventLoop)
        try await channel.writeAndFlush(buffer).get()
        let received = try await withTimeout(echo)

        #expect(String(decoding: received, as: UTF8.self) == payload)
        #expect(transport.connectedEndpoint?.alpn == [QUICALPN.hysteria2])
        #expect(transport.sentBytes.contains(Data(payload.utf8)))

        try await channel.close().get()
    }

    @Test func hysteria2NodeDialsOverQUICAndFramesPayload() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }

        let transport = LoopbackQUICTransport(mode: .hysteria2)
        let node = ProxyNodeConfiguration.hysteria2(
            host: "127.0.0.1", port: 4433,
            password: "secret", obfsOption: nil, obfsPassword: nil,
            sni: "hy.example.com", insecure: true
        )
        let factory = ProxyConnectionFactory(
            node: node, quicTransport: transport
        )
        let channel = try await factory.connect(
            on: group.next(),
            target: ProxyTarget(host: "example.com", port: 80)
        ).get()

        let collector = ByteCollector()
        try await channel.pipeline.addHandler(collector).get()

        let payload = "hysteria2-over-quic"
        var buffer = channel.allocator.buffer(capacity: payload.utf8.count)
        buffer.writeString(payload)
        let echo = collector.waitForTotal(payload.utf8.count, on: channel.eventLoop)
        try await channel.writeAndFlush(buffer).get()
        let received = try await withTimeout(echo)
        #expect(String(decoding: received, as: UTF8.self) == payload)

        // Reaching the echo proves the QUIC handshake completed, so endpoint
        // metadata and the auth/TCP-request prologue are now observable.
        #expect(transport.connectedEndpoint?.alpn == [QUICALPN.hysteria2])
        #expect(transport.connectedEndpoint?.serverName == "hy.example.com")
        #expect(transport.connectedEndpoint?.allowInsecure == true)
        #expect(transport.connectedEndpoint?.isDatagram == true)

        // QUIC is a byte stream: the loopback TCP hop may coalesce the auth
        // prologue with the first data frame, or split a frame across two
        // sends.  Search the concatenated stream for the exact tcpData frame
        // instead of assuming one send starts at a frame boundary.
        let allSent = transport.sentBytes.reduce(Data(), +)
        let expectedFrame = Hysteria2FrameBuilder.build(
            .tcpData(streamID: 1, payload: Data(payload.utf8))
        )
        #expect(allSent.range(of: expectedFrame) != nil)
        #expect(allSent.range(of: Data("example.com:80".utf8)) != nil)

        try await channel.close().get()
    }

    @Test func tuicNodeDialsOverQUICAndFramesPayload() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }

        let transport = LoopbackQUICTransport(mode: .tuic)
        let uuid = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
        let node = ProxyNodeConfiguration.tuic(
            host: "127.0.0.1", port: 4433,
            uuid: uuid, password: "pw", congestionControl: "bbr",
            sni: "tuic.example.com", alpn: nil, insecure: false
        )
        let factory = ProxyConnectionFactory(
            node: node, quicTransport: transport
        )
        let channel = try await factory.connect(
            on: group.next(),
            target: ProxyTarget(host: "example.com", port: 443)
        ).get()

        let collector = ByteCollector()
        try await channel.pipeline.addHandler(collector).get()

        let payload = "tuic-over-quic"
        var buffer = channel.allocator.buffer(capacity: payload.utf8.count)
        buffer.writeString(payload)
        let echo = collector.waitForTotal(payload.utf8.count, on: channel.eventLoop)
        try await channel.writeAndFlush(buffer).get()
        let received = try await withTimeout(echo)
        #expect(String(decoding: received, as: UTF8.self) == payload)

        #expect(transport.connectedEndpoint?.alpn == [QUICALPN.tuic])
        #expect(transport.connectedEndpoint?.serverName == "tuic.example.com")
        // Authenticate (0x00, 18 bytes) followed by Connect (0x01).
        let allSent = transport.sentBytes.reduce(Data(), +)
        #expect(allSent.first == TUICFrameType.authenticate.rawValue)
        #expect(allSent.contains(TUICFrameType.connect.rawValue))

        try await channel.close().get()
    }

    @Test func invalidTUICUUIDFailsWithoutOpeningQUIC() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }

        let transport = LoopbackQUICTransport(mode: .echo)
        let node = ProxyNodeConfiguration.tuic(
            host: "127.0.0.1", port: 4433,
            uuid: "not-a-uuid", password: "pw", congestionControl: "bbr",
            sni: nil, alpn: nil, insecure: false
        )
        let factory = ProxyConnectionFactory(
            node: node, quicTransport: transport
        )
        do {
            _ = try await factory.connect(
                on: group.next(),
                target: ProxyTarget(host: "example.com", port: 443)
            ).get()
            Issue.record("invalid TUIC UUID should fail")
        } catch let error as ProxyConnectionError {
            guard case .unsupportedNode = error else {
                Issue.record("unexpected error: \(error)")
                return
            }
        }
        #expect(transport.connectedEndpoint == nil)
    }
}
