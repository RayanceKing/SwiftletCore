//===----------------------------------------------------------------------===//
//
//  DatagramUDPTransport.swift
//  SwiftletCore — Real UDP Datagram Egress
//
//  Gives `TUN2UdpBridge` an actual socket.  Previously every
//  `.forward(...)` result was acknowledged and dropped, so UDP traffic
//  (DNS, QUIC, VoIP, gaming) could never leave the tunnel.
//
//  Each 4-tuple session gets its own bound `DatagramChannel`.  Inbound
//  datagrams are delivered through `onReply` so the caller can reassemble
//  an IPv4/UDP packet and inject it back into `packetFlow`.
//
//  Scope note: this is a plain UDP relay.  Hysteria 2 / TUIC still need a
//  QUIC transport (congestion control, loss recovery, TLS 1.3 handshake);
//  their frame codecs can be installed via `handlerInstaller`, but that
//  alone does not make a conforming QUIC endpoint.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation

// MARK: - Errors

public enum DatagramUDPTransportError: Error, Sendable, CustomStringConvertible {
    case invalidDestination(String)

    public var description: String {
        switch self {
        case .invalidDestination(let host):
            return "Cannot resolve UDP destination: \(host)"
        }
    }
}

// MARK: - Reply Relay

/// Delivers datagram payloads from one UDP socket back to the TUN bridge.
private final class UDPReplyRelayHandler: ChannelInboundHandler,
                                           @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>

    private let onReply: @Sendable (Data) -> Void

    init(onReply: @escaping @Sendable (Data) -> Void) {
        self.onReply = onReply
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes) else {
            return
        }
        onReply(Data(bytes))
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(mode: .all, promise: nil)
    }
}

// MARK: - Transport

/// Owns the UDP datagram channels used by TUN-side UDP forwarding.
///
/// All mutable state is confined to the group's event loop; callers may
/// invoke `forward` from the packet-read queue without additional locking.
public final class DatagramUDPTransport: @unchecked Sendable {

    /// Optional protocol handlers installed above the datagram socket,
    /// e.g. `Hysteria2ClientHandler` or `WireGuardOutboundHandler`.
    public typealias HandlerInstaller =
        @Sendable (Channel) -> EventLoopFuture<Void>

    private let group: EventLoopGroup
    private let handlerInstaller: HandlerInstaller?

    private var channels: [UdpBridgeSessionKey: Channel] = [:]
    private var remoteAddresses: [UdpBridgeSessionKey: SocketAddress] = [:]
    private let stateLock = NSLock()

    public init(
        group: EventLoopGroup,
        handlerInstaller: HandlerInstaller? = nil
    ) {
        self.group = group
        self.handlerInstaller = handlerInstaller
    }

    // MARK: - Forwarding

    /// Sends a TUN UDP payload to its destination, allocating a datagram
    /// channel on first use.  `onReply` is invoked for every inbound
    /// datagram on that channel.
    public func forward(
        session: UdpBridgeSessionKey,
        payload: Data,
        onReply: @escaping @Sendable (Data) -> Void
    ) {
        let loop = group.next()
        loop.execute { [self] in
            if let channel = readChannel(for: session), channel.isActive {
                write(channel, session: session, payload: payload)
                return
            }

            let host = session.destinationAddress.description
            let port = Int(session.destinationPort)
            guard let address = try? SocketAddress(ipAddress: host, port: port) else {
                return
            }

            let bootstrap = DatagramBootstrap(group: group)
                .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .channelInitializer { [self] channel in
                    let base = handlerInstaller?(channel)
                        ?? channel.eventLoop.makeSucceededVoidFuture()
                    return base.flatMap {
                        channel.pipeline.addHandler(
                            UDPReplyRelayHandler(onReply: onReply)
                        )
                    }
                }

            bootstrap.bind(host: "0.0.0.0", port: 0)
                .whenComplete { [self] result in
                    switch result {
                    case .success(let channel):
                        store(channel: channel, address: address, for: session)
                        write(channel, session: session, payload: payload)
                        channel.closeFuture.whenComplete { [self] _ in
                            remove(for: session)
                        }
                    case .failure:
                        break
                    }
                }
        }
    }

    private func write(
        _ channel: Channel,
        session: UdpBridgeSessionKey,
        payload: Data
    ) {
        guard let address = readAddress(for: session) else { return }
        var buffer = channel.allocator.buffer(capacity: payload.count)
        buffer.writeBytes(payload)
        let envelope = AddressedEnvelope(remoteAddress: address, data: buffer)
        channel.writeAndFlush(envelope, promise: nil)
    }

    // MARK: - Lifecycle

    /// Closes one session's datagram channel.
    public func close(session: UdpBridgeSessionKey) {
        let loop = group.next()
        loop.execute { [self] in
            if let channel = readChannel(for: session) {
                channel.close(mode: .all, promise: nil)
            }
            remove(for: session)
        }
    }

    /// Closes every datagram channel (called from `stopTunnel`).
    ///
    /// Deliberately synchronous: the tunnel tears down its event loop
    /// immediately afterwards, so a hop onto that loop could be cancelled
    /// before the sockets are released.
    public func closeAll() {
        let snapshot = snapshotChannels()
        for (_, channel) in snapshot {
            channel.close(mode: .all, promise: nil)
        }
        stateLock.lock()
        channels.removeAll()
        remoteAddresses.removeAll()
        stateLock.unlock()
    }

    /// Number of live datagram channels (diagnostics).
    public var activeSessionCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return channels.count
    }

    // MARK: - Locked State Access

    private func readChannel(for session: UdpBridgeSessionKey) -> Channel? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return channels[session]
    }

    private func readAddress(for session: UdpBridgeSessionKey) -> SocketAddress? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return remoteAddresses[session]
    }

    private func store(
        channel: Channel,
        address: SocketAddress,
        for session: UdpBridgeSessionKey
    ) {
        stateLock.lock()
        channels[session] = channel
        remoteAddresses[session] = address
        stateLock.unlock()
    }

    private func remove(for session: UdpBridgeSessionKey) {
        stateLock.lock()
        channels.removeValue(forKey: session)
        remoteAddresses.removeValue(forKey: session)
        stateLock.unlock()
    }

    private func snapshotChannels() -> [UdpBridgeSessionKey: Channel] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return channels
    }
}
