//===----------------------------------------------------------------------===//
//
//  WireGuardUDPTransport.swift
//  SwiftletCore — WireGuard UDP session orchestrator
//
//  Previously the WireGuard code was a set of disconnected pieces: a Noise
//  machine, message builders and a Type-4 ChannelHandler, but nothing ever
//  opened a UDP socket, consumed the Type-2 response, installed the handler,
//  or sent keepalives.  `ProxyConnectionFactory` returned
//  `udpTransportNotWired` and the tunnel provider always used a plain UDP
//  relay.
//
//  This class wires those pieces into a single live datagram session:
//
//      bind UDP :0  →  send Type 1 initiation
//                  ←  consume Type 2 response (peer sender index)
//                  →  install WireGuardOutboundHandler(sendKey, receiveKey)
//                  →  bidirectional Type 4 inner-IP-packet transport
//                  →  periodic Type 4 keepalive
//
//  WireGuard is an IP-layer tunnel, so it is connected at the *raw packet*
//  level in SwiftletTunnelProvider (before TUN2Socks / TUN2Udp), not to the
//  per-session TCP connector.
//
//  Interop caveat: the in-repo WireGuardNoiseMachine is a simplified
//  Noise_IKpsk2 variant (HKDF-SHA256 instead of BLAKE2s, zero MAC1/MAC2,
//  zero TAI64N timestamp, no cookie reply).  The UDP data path, handshake
//  state machine and Type-4 framing below are real, but a peer must
//  implement the same variant; this is NOT interoperable with a standard
//  WireGuard server.  See README "当前能力边界".
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation
import CryptoKit

// MARK: - Errors

public enum WireGuardUDPTransportError: Error, Sendable, CustomStringConvertible {
    case invalidNode(String)
    case invalidKey(String)
    case invalidEndpoint(String)
    case missingSessionKeys
    case handshakeFailed(String)
    case notReady

    public var description: String {
        switch self {
        case .invalidNode(let s):     return "Not a WireGuard node: \(s)"
        case .invalidKey(let s):      return "Invalid WireGuard key: \(s)"
        case .invalidEndpoint(let s): return "Invalid WireGuard endpoint: \(s)"
        case .missingSessionKeys:     return "Noise machine derived no session keys"
        case .handshakeFailed(let s): return "WireGuard handshake failed: \(s)"
        case .notReady:               return "WireGuard session is not ready"
        }
    }
}

// MARK: - State box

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

// MARK: - Handshake handler

/// Lives at the head of the datagram pipeline.  Emits the Type-1 initiation
/// on activation, consumes the Type-2 response, then installs the Type-4
/// encrypt/decrypt handler.  All mutable state stays on the event loop.
private final class WireGuardHandshakeHandler: ChannelDuplexHandler,
                                               @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    typealias InboundOut = AddressedEnvelope<ByteBuffer>
    typealias OutboundIn = AddressedEnvelope<ByteBuffer>
    typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    private let initiation: Data
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let ourSenderIndex: UInt32
    private let endpoint: SocketAddress
    private let onPacket: @Sendable (Data) -> Void
    private let ready: EventLoopPromise<Void>

    private var established = false

    init(
        initiation: Data,
        sendKey: SymmetricKey,
        receiveKey: SymmetricKey,
        ourSenderIndex: UInt32,
        endpoint: SocketAddress,
        onPacket: @escaping @Sendable (Data) -> Void,
        ready: EventLoopPromise<Void>
    ) {
        self.initiation = initiation
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.ourSenderIndex = ourSenderIndex
        self.endpoint = endpoint
        self.onPacket = onPacket
        self.ready = ready
    }

    func channelActive(context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: initiation.count)
        buffer.writeBytes(initiation)
        context.writeAndFlush(
            wrapOutboundOut(
                AddressedEnvelope(remoteAddress: endpoint, data: buffer)
            ),
            promise: nil
        )
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        if !established {
            var buffer = envelope.data
            guard let bytes = buffer.readBytes(length: buffer.readableBytes)
            else { return }
            let datagram = Data(bytes)
            if WireGuardMessages.messageType(from: datagram) == .response,
               let response = WireGuardMessages.parseResponse(datagram) {
                // The peer echoes our sender index in `receiverIndex`.
                guard response.receiverIndex == ourSenderIndex else {
                    ready.fail(WireGuardUDPTransportError.handshakeFailed(
                        "Type-2 receiver index mismatch"
                    ))
                    context.close(promise: nil)
                    return
                }
                established = true
                let handler = WireGuardOutboundHandler(
                    sendKey: sendKey,
                    receiveKey: receiveKey,
                    receiverIndex: response.senderIndex,
                    remoteAddress: endpoint
                )
                let delivery = WireGuardInnerPacketHandler(onPacket: onPacket)
                context.pipeline.addHandlers([handler, delivery], position: .after(self))
                    .whenComplete { [ready] result in
                        switch result {
                        case .success: ready.succeed(())
                        case .failure(let error): ready.fail(error)
                        }
                    }
                return
            }
            // Cookie reply / unexpected datagram before the handshake.
            return
        }
        context.fireChannelRead(data)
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

/// Delivers decrypted inner IP packets to the TUN writer.
private final class WireGuardInnerPacketHandler: ChannelInboundHandler,
                                                  @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>

    private let onPacket: @Sendable (Data) -> Void

    init(onPacket: @escaping @Sendable (Data) -> Void) {
        self.onPacket = onPacket
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes),
              !bytes.isEmpty
        else { return }
        onPacket(Data(bytes))
    }
}

// MARK: - Transport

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

    /// Creates the orchestrator from a `.wireguard` node configuration.
    public convenience init(
        group: EventLoopGroup,
        node: ProxyNodeConfiguration,
        keepaliveSeconds: Int64 = 25
    ) throws {
        guard case .wireguard(
            let privateKey, let peerPublicKey, let endpointString,
            let presharedKey, _, _, _
        ) = node else {
            throw WireGuardUDPTransportError.invalidNode(node.label)
        }
        try self.init(
            group: group,
            privateKeyBase64: privateKey,
            peerPublicKeyBase64: peerPublicKey,
            endpoint: endpointString,
            presharedKeyBase64: presharedKey,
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
        guard let privateRaw = Data(base64Encoded: privateKeyBase64),
              let peerRaw = Data(base64Encoded: peerPublicKeyBase64)
        else {
            throw WireGuardUDPTransportError.invalidKey("base64 decode failed")
        }
        let privateKey = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: privateRaw
        )
        let peerPublicKey = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: peerRaw
        )
        var psk: SymmetricKey?
        if let encoded = presharedKeyBase64,
           let raw = Data(base64Encoded: encoded), raw.count == 32 {
            psk = SymmetricKey(data: raw)
        }
        guard let address = Self.parseEndpoint(endpoint) else {
            throw WireGuardUDPTransportError.invalidEndpoint(endpoint)
        }

        self.group = group
        self.machine = WireGuardNoiseMachine(
            staticPrivate: privateKey,
            peerStaticPublic: peerPublicKey,
            presharedKey: psk
        )
        self.endpoint = address
        self.keepaliveInterval = .seconds(keepaliveSeconds)
    }

    /// Splits `host:port` (including `[IPv6]:port`) into a SocketAddress.
    public static func parseEndpoint(_ value: String) -> SocketAddress? {
        let host: String
        let portString: String
        if value.hasPrefix("["), let closing = value.firstIndex(of: "]") {
            host = String(value[value.index(after: value.startIndex) ..< closing])
            let rest = value[value.index(after: closing)...]
            guard rest.hasPrefix(":") else { return nil }
            portString = String(rest.dropFirst())
        } else {
            guard let lastColon = value.lastIndex(of: ":") else { return nil }
            host = String(value[..<lastColon])
            portString = String(value[value.index(after: lastColon)...])
        }
        guard !host.isEmpty, let port = Int(portString), port > 0, port < 65536
        else { return nil }
        return try? SocketAddress(ipAddress: host, port: port)
    }

    public var isReady: Bool { state.withValue { $0.ready && !$0.closed } }
    public var packetsSent: Int { state.withValue { $0.packetsSent } }
    public var packetsReceived: Int { state.withValue { $0.packetsReceived } }

    /// Opens the UDP socket, performs the handshake and resolves once Type-4
    /// transport is established.
    public func start(
        onPacket: @escaping @Sendable (Data) -> Void
    ) -> EventLoopFuture<Void> {
        let loop = group.next()
        let promise = loop.makePromise(of: Void.self)
        let machine = self.machine
        let endpoint = self.endpoint
        let transport = self

        Task {
            do {
                let initiation = try await machine.buildInitiationMessage()
                let sendKey = await machine.sendKey
                let receiveKey = await machine.receiveKey
                let senderIndex = await machine.senderIndex
                guard let sendKey, let receiveKey else {
                    throw WireGuardUDPTransportError.missingSessionKeys
                }
                let keys = (sendKey, receiveKey, senderIndex, initiation)
                loop.execute {
                    transport.bind(
                        initiation: keys.3,
                        sendKey: keys.0,
                        receiveKey: keys.1,
                        ourSenderIndex: keys.2,
                        endpoint: endpoint,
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
        sendKey: SymmetricKey,
        receiveKey: SymmetricKey,
        ourSenderIndex: UInt32,
        endpoint: SocketAddress,
        onPacket: @escaping @Sendable (Data) -> Void,
        promise: EventLoopPromise<Void>
    ) {
        let transport = self
        let handshake = WGLockedBox<WireGuardHandshakeHandler?>(nil)
        let bootstrap = DatagramBootstrap(group: group)
            .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .channelInitializer { channel in
                let handler = WireGuardHandshakeHandler(
                    initiation: initiation,
                    sendKey: sendKey,
                    receiveKey: receiveKey,
                    ourSenderIndex: ourSenderIndex,
                    endpoint: endpoint,
                    onPacket: { data in
                        transport.state.withValue { $0.packetsReceived += 1 }
                        onPacket(data)
                    },
                    ready: promise
                )
                handshake.withValue { $0 = handler }
                return channel.pipeline.addHandler(handler)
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
            guard let channel = transport.state.withValue({ $0.channel }),
                  channel.isActive
            else { return }
            let empty = channel.allocator.buffer(capacity: 0)
            channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: endpoint, data: empty),
                promise: nil
            )
        }
        state.withValue { $0.keepalive = task }
    }

    /// Encapsulates one raw inner IP packet as a Type-4 datagram.
    public func sendPacket(_ packet: Data) {
        let transport = self
        let endpoint = self.endpoint
        group.next().execute {
            guard let channel = transport.state.withValue({ $0.channel }),
                  channel.isActive,
                  transport.state.withValue({ $0.ready })
            else { return }
            var buffer = channel.allocator.buffer(capacity: packet.count)
            buffer.writeBytes(packet)
            channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: endpoint, data: buffer),
                promise: nil
            )
            transport.state.withValue { $0.packetsSent += 1 }
        }
    }

    public func stop() {
        let snapshot = state.withValue { state -> (Channel?, RepeatedTask?) in
            state.closed = true
            state.ready = false
            let pair = (state.channel, state.keepalive)
            state.channel = nil
            state.keepalive = nil
            return pair
        }
        snapshot.1?.cancel()
        snapshot.0?.close(promise: nil)
    }
}
