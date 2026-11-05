import Foundation
import NIOCore
import NIOPosix

/// Adapts a `QUICTransport` (Network.framework, which is not a SwiftNIO
/// `Channel`) to the `EventLoopFuture<Channel>` contract used by every inbound
/// path in this package.
///
/// The bridge starts an in-process loopback TCP listener.  The channel returned
/// to the caller is a genuine SwiftNIO socket channel, so protocol handlers,
/// relays, back-pressure and close propagation keep working unchanged.  Bytes
/// written to that channel are forwarded to the QUIC peer; bytes received from
/// QUIC are written back to the same channel.
///
/// This is a one-hop userspace adapter (the same pattern as tun2socks), not a
/// re-implementation of QUIC.  The QUIC stack itself is `NWProtocolQUIC`.
public final class QUICStreamBridge: @unchecked Sendable {
    private let transport: any QUICTransport

    public init(transport: any QUICTransport) {
        self.transport = transport
    }

    /// - Parameter clientInitializer: handlers to install on the channel that
    ///   is returned to the inbound session (e.g. a Hysteria2 / TUIC codec).
    public func connect(
        on eventLoop: EventLoop,
        endpoint: QUICEndpoint,
        clientInitializer: @escaping @Sendable (Channel) -> EventLoopFuture<Void>
            = { $0.eventLoop.makeSucceededVoidFuture() }
    ) -> EventLoopFuture<Channel> {
        let loop = eventLoop
        // Bind a local strong reference so every escaping closure captures the
        // same ownership (Swift 6 rejects mixed strong/weak captures).
        let bridge = self
        let server = ServerBootstrap(group: loop)
            .serverChannelOption(
                ChannelOptions.socketOption(.so_reuseaddr), value: 1
            )
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    QUICBridgeRelayHandler(
                        transport: bridge.transport,
                        endpoint: endpoint
                    )
                )
            }

        return server.bind(host: "127.0.0.1", port: 0)
            .flatMap { listener -> EventLoopFuture<Channel> in
                guard let port = listener.localAddress?.port else {
                    listener.close(promise: nil)
                    return loop.makeFailedFuture(
                        QUICTransportError.invalidEndpoint(
                            "loopback listener has no port"
                        )
                    )
                }

                let client = ClientBootstrap(group: loop)
                    .channelInitializer(clientInitializer)
                    .connect(host: "127.0.0.1", port: port)

                client.whenFailure { _ in listener.close(promise: nil) }
                return client.flatMap { channel in
                    channel.closeFuture.whenComplete { _ in
                        listener.close(promise: nil)
                        Task { await bridge.transport.close() }
                    }
                    return loop.makeSucceededFuture(channel)
                }
            }
    }
}

/// Server-side half of the loopback adapter.  All mutable state is confined to
/// the channel's event loop; QUIC callbacks hop back onto that loop before
/// touching the channel.
private final class QUICBridgeRelayHandler: ChannelDuplexHandler,
                                              @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let transport: any QUICTransport
    private let endpoint: QUICEndpoint

    private var channel: Channel?
    private var pending: [Data] = []
    private var ready = false
    private var sending = false
    private var closed = false

    init(transport: any QUICTransport, endpoint: QUICEndpoint) {
        self.transport = transport
        self.endpoint = endpoint
    }

    func handlerAdded(context: ChannelHandlerContext) {
        channel = context.channel
    }

    func channelActive(context: ChannelHandlerContext) {
        let loop = context.eventLoop
        let channel = context.channel
        // Single strong reference shared by all escaping closures.
        let handler = self
        let transport = self.transport
        let endpoint = self.endpoint

        Task {
            do {
                try await transport.connect(
                    to: endpoint,
                    onData: { data in
                        loop.execute {
                            guard !handler.closed else { return }
                            var buffer = channel.allocator.buffer(
                                capacity: data.count
                            )
                            buffer.writeBytes(data)
                            channel.writeAndFlush(buffer, promise: nil)
                        }
                    },
                    onState: { state in
                        guard case .failed = state else { return }
                        loop.execute { channel.close(promise: nil) }
                    }
                )
                loop.execute {
                    handler.ready = true
                    handler.flush()
                }
            } catch {
                loop.execute { channel.close(promise: nil) }
            }
        }
        context.fireChannelActive()
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        guard let bytes = buffer.readBytes(length: buffer.readableBytes),
              !bytes.isEmpty
        else { return }
        pending.append(Data(bytes))
        flush()
    }

    func channelInactive(context: ChannelHandlerContext) {
        closed = true
        pending.removeAll()
        let transport = self.transport
        Task { await transport.close() }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }

    /// Serialises writes so QUIC datagrams/stream bytes keep their order even
    /// when several TCP reads arrive before the handshake completes.
    private func flush() {
        guard ready, !sending, !closed, !pending.isEmpty else { return }
        sending = true
        let batch = pending
        pending.removeAll(keepingCapacity: true)
        let transport = self.transport
        let handler = self
        guard let channel = self.channel else {
            sending = false
            return
        }
        let loop = channel.eventLoop
        Task {
            for data in batch {
                do {
                    try await transport.send(data)
                } catch {
                    loop.execute { channel.close(promise: nil) }
                    return
                }
            }
            loop.execute {
                handler.sending = false
                handler.flush()
            }
        }
    }
}
