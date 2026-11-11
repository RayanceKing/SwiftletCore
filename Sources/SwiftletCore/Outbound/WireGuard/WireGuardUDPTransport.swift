@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation
import CryptoKit

public enum WireGuardUDPTransportError: Error, Sendable, CustomStringConvertible {
    case invalidNode(String)
    case invalidKey(String)
    case invalidEndpoint(String)
    case handshakeFailed(String)
    case notReady

    public var description: String {
        switch self {
        case .invalidNode(let value): return "Not a WireGuard node: \(value)"
        case .invalidKey(let value): return "Invalid WireGuard key: \(value)"
        case .invalidEndpoint(let value): return "Invalid WireGuard endpoint: \(value)"
        case .handshakeFailed(let value): return "WireGuard handshake failed: \(value)"
        case .notReady: return "WireGuard session is not ready"
        }
    }
}

private final class WGLockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private final class WireGuardHandshakeHandler: ChannelDuplexHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    typealias InboundOut = AddressedEnvelope<ByteBuffer>
    typealias OutboundIn = AddressedEnvelope<ByteBuffer>
    typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    private let initiation: Data
    private let machine: WireGuardNoiseMachine
    private let localIndex: UInt32
    private let endpoint: SocketAddress
    private let onPacket: @Sendable (Data) -> Void
    private let ready: EventLoopPromise<Void>
    private var established = false
    private var processingResponse = false

    init(
        initiation: Data,
        machine: WireGuardNoiseMachine,
        localIndex: UInt32,
        endpoint: SocketAddress,
        onPacket: @escaping @Sendable (Data) -> Void,
        ready: EventLoopPromise<Void>
    ) {
        self.initiation = initiation
        self.machine = machine
        self.localIndex = localIndex
        self.endpoint = endpoint
        self.onPacket = onPacket
        self.ready = ready
    }

    func channelActive(context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: initiation.count)
        buffer.writeBytes(initiation)
        context.writeAndFlush(wrapOutboundOut(
            AddressedEnvelope(remoteAddress: endpoint, data: buffer)
        ), promise: nil)
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        if established {
            context.fireChannelRead(data)
            return
        }
        guard !processingResponse else { return }
        var buffer = unwrapInboundIn(data).data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes) else { return }
        let datagram = Data(bytes)
        guard WireGuardMessages.messageType(from: datagram) == .response else { return }

        processingResponse = true
        let machine = self.machine
        let loop = context.eventLoop
        let pipeline = context.pipeline
        let channel = context.channel
        let onPacket = self.onPacket
        let localIndex = self.localIndex
        let endpoint = self.endpoint
        let ready = self.ready
        let handler = self

        Task {
            do {
                let keys = try await machine.processResponse(datagram)
                loop.execute {
                    guard !handler.established else { return }
                    handler.established = true
                    let transport = WireGuardOutboundHandler(
                        sendKey: keys.sendKey,
                        receiveKey: keys.receiveKey,
                        receiverIndex: keys.peerSenderIndex,
                        remoteAddress: endpoint,
                        localIndex: localIndex
                    )
                    let delivery = WireGuardInnerPacketHandler(onPacket: onPacket)
                    pipeline.addHandlers([transport, delivery], position: .after(handler))
                        .whenComplete { result in
                            switch result {
                            case .success:
                                ready.succeed(())
                            case .failure(let error):
                                ready.fail(error)
                                channel.close(promise: nil)
                            }
                        }
                }
            } catch {
                let reason = String(describing: error)
                loop.execute {
                    ready.fail(WireGuardUDPTransportError.handshakeFailed(
                        "Type-2 authentication failed: \(reason)"
                    ))
                    channel.close(promise: nil)
                }
            }
        }
    }

    func write(
        context: ChannelHandlerContext,
        data: NIOAny,
        promise: EventLoopPromise<Void>?
    ) {
        context.write(data, promise: promise)
    }

    func channelInactive(context: ChannelHandlerContext) {
        if !established {
            ready.fail(WireGuardUDPTransportError.handshakeFailed("socket closed"))
        }
        context.fireChannelInactive()
    }
}

private final class WireGuardInnerPacketHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    private let onPacket: @Sendable (Data) -> Void

    init(onPacket: @escaping @Sendable (Data) -> Void) { self.onPacket = onPacket }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes), !bytes.isEmpty else { return }
        onPacket(Data(bytes))
    }
}

public final class WireGuardUDPTransport: @unchecked Sendable {
    private struct State {
        var ready = false
        var closed = false
        var channel: Channel?
        var keepalive: RepeatedTask?
        var packetsSent = 0
        var packetsReceived = 0
    }

    private let group: EventLoopGroup
    private let machine: WireGuardNoiseMachine
    private let endpoint: SocketAddress
    private let keepaliveInterval: TimeAmount
    private let state = WGLockedBox(State())

    public convenience init(
        group: EventLoopGroup,
        node: ProxyNodeConfiguration,
        keepaliveSeconds: Int64 = 25
    ) throws {
        guard case .wireguard(let privateKey, let peerPublicKey, let endpoint,
                              let psk, _, _, _) = node else {
            throw WireGuardUDPTransportError.invalidNode(node.label)
        }
        try self.init(
            group: group,
            privateKeyBase64: privateKey,
            peerPublicKeyBase64: peerPublicKey,
            endpoint: endpoint,
            presharedKeyBase64: psk,
            keepaliveSeconds: keepaliveSeconds
        )
    }

    public init(
        group: EventLoopGroup,
        privateKeyBase64: String,
        peerPublicKeyBase64: String,
        endpoint: String,
        presharedKeyBase64: String? = nil,
        keepaliveSeconds: Int64 = 25
    ) throws {
        guard let localBytes = Data(base64Encoded: privateKeyBase64), localBytes.count == 32,
              let peerBytes = Data(base64Encoded: peerPublicKeyBase64), peerBytes.count == 32 else {
            throw WireGuardUDPTransportError.invalidKey("keys must decode to 32 bytes")
        }
        let privateKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: localBytes)
        let peerKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerBytes)
        let psk: SymmetricKey?
        if let encoded = presharedKeyBase64 {
            guard let bytes = Data(base64Encoded: encoded), bytes.count == 32 else {
                throw WireGuardUDPTransportError.invalidKey("PSK must decode to 32 bytes")
            }
            psk = SymmetricKey(data: bytes)
        } else {
            psk = nil
        }
        guard let address = Self.parseEndpoint(endpoint) else {
            throw WireGuardUDPTransportError.invalidEndpoint(endpoint)
        }
        self.group = group
        self.machine = WireGuardNoiseMachine(
            staticPrivate: privateKey,
            peerStaticPublic: peerKey,
            presharedKey: psk
        )
        self.endpoint = address
        self.keepaliveInterval = .seconds(keepaliveSeconds)
    }

    public static func parseEndpoint(_ value: String) -> SocketAddress? {
        let host: String
        let portString: String
        if value.hasPrefix("["), let closing = value.firstIndex(of: "]") {
            host = String(value[value.index(after: value.startIndex) ..< closing])
            let rest = value[value.index(after: closing)...]
            guard rest.hasPrefix(":") else { return nil }
            portString = String(rest.dropFirst())
        } else {
            guard let colon = value.lastIndex(of: ":") else { return nil }
            host = String(value[..<colon])
            portString = String(value[value.index(after: colon)...])
        }
        guard !host.isEmpty, let port = Int(portString), (1 ..< 65536).contains(port) else { return nil }
        return try? SocketAddress(ipAddress: host, port: port)
    }

    public var isReady: Bool { state.withValue { $0.ready && !$0.closed } }
    public var packetsSent: Int { state.withValue { $0.packetsSent } }
    public var packetsReceived: Int { state.withValue { $0.packetsReceived } }

    public func start(onPacket: @escaping @Sendable (Data) -> Void) -> EventLoopFuture<Void> {
        let loop = group.next()
        let promise = loop.makePromise(of: Void.self)
        let machine = self.machine
        Task {
            do {
                let initiation = try await machine.buildInitiationMessage()
                let localIndex = await machine.senderIndex
                loop.execute {
                    self.bind(
                        initiation: initiation,
                        localIndex: localIndex,
                        onPacket: onPacket,
                        promise: promise
                    )
                }
            } catch {
                promise.fail(error)
            }
        }
        return promise.futureResult
    }

    private func bind(
        initiation: Data,
        localIndex: UInt32,
        onPacket: @escaping @Sendable (Data) -> Void,
        promise: EventLoopPromise<Void>
    ) {
        let transport = self
        let endpoint = self.endpoint
        let bootstrap = DatagramBootstrap(group: group)
            .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .channelInitializer { channel in
                let handshake = WireGuardHandshakeHandler(
                    initiation: initiation,
                    machine: transport.machine,
                    localIndex: localIndex,
                    endpoint: endpoint,
                    onPacket: { packet in
                        transport.state.withValue { $0.packetsReceived += 1 }
                        onPacket(packet)
                    },
                    ready: promise
                )
                return channel.pipeline.addHandler(handshake)
            }

        bootstrap.bind(host: "0.0.0.0", port: 0).whenComplete { result in
            switch result {
            case .success(let channel):
                transport.state.withValue { $0.channel = channel }
                channel.closeFuture.whenComplete { _ in
                    transport.state.withValue { state in
                        state.ready = false
                        state.channel = nil
                        state.keepalive?.cancel()
                        state.keepalive = nil
                    }
                }
                promise.futureResult.whenSuccess {
                    transport.state.withValue { $0.ready = true }
                    transport.scheduleKeepalive(on: channel.eventLoop)
                }
            case .failure(let error):
                promise.fail(error)
            }
        }
    }

    private func scheduleKeepalive(on loop: EventLoop) {
        let transport = self
        let endpoint = self.endpoint
        let task = loop.scheduleRepeatedTask(
            initialDelay: keepaliveInterval,
            delay: keepaliveInterval
        ) { _ in
            guard let channel = transport.state.withValue({ $0.channel }), channel.isActive else { return }
            var buffer = channel.allocator.buffer(capacity: 0)
            channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: endpoint, data: buffer), promise: nil
            )
        }
        state.withValue { $0.keepalive = task }
    }

    public func sendPacket(_ packet: Data) {
        let transport = self
        let endpoint = self.endpoint
        group.next().execute {
            guard let channel = transport.state.withValue({ $0.channel }),
                  channel.isActive,
                  transport.state.withValue({ $0.ready }) else { return }
            var buffer = channel.allocator.buffer(capacity: packet.count)
            buffer.writeBytes(packet)
            channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: endpoint, data: buffer), promise: nil
            )
            transport.state.withValue { $0.packetsSent += 1 }
        }
    }

    public func stop() {
        let snapshot = state.withValue { state -> (Channel?, RepeatedTask?) in
            state.closed = true
            state.ready = false
            let result = (state.channel, state.keepalive)
            state.channel = nil
            state.keepalive = nil
            return result
        }
        snapshot.1?.cancel()
        snapshot.0?.close(promise: nil)
    }
}
