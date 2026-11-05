//===----------------------------------------------------------------------===//
//
//  Socks5Handler.swift
//  SwiftletCore — SOCKS5 Inbound Connection Handler
//
//  This file implements the core SOCKS5 protocol state machine as a
//  `ChannelInboundHandler`.  It drives the two‑phase client handshake
//  (authentication → request) and then dispatches all three RFC 1928
//  commands:
//
//    CONNECT        — dial an upstream channel and enter raw TCP relay mode.
//    BIND           — open a listener, advertise it in a first reply, then
//                     advertise the accepted peer in a second reply before
//                     entering raw TCP relay mode.
//    UDP ASSOCIATE  — bind a real DatagramChannel that decapsulates client
//                     datagrams and encapsulates target replies; the control
//                     TCP connection stays open as the association lifetime.
//
//  State Machine
//  -------------
//  ```
//  awaitingGreeting ──[greeting]──► awaitingRequest
//                                        │
//            ┌───────────────────────────┼───────────────────────────┐
//            ▼                           ▼                           ▼
//        CONNECT                      BIND                  UDP ASSOCIATE
//            │                           │                           │
//         connecting                 binding                 udpAssociating
//            │                    [peer accepted]              [UDP relay bound]
//            ▼                           ▼                           ▼
//     setup relay + reply      second reply + relay      reply, keep control idle
//  ```
//
//  For CONNECT and BIND the decoder, encoder and this handler are removed
//  from the pipeline and replaced with `Socks5RelayHandler` instances.  For
//  UDP ASSOCIATE they stay installed: the decoder runs in `controlIdle`
//  mode, discarding stray bytes so the accumulator cannot grow unbounded.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation

// MARK: - Bind accept gate

/// Serialises the "first accepted peer" hand-off for a BIND listener.
///
/// A BIND listener may see more than one inbound connection, and the control
/// connection may disappear while we are waiting.  Both paths try to fulfil
/// the same promise, so fulfilment must be idempotent — a double `succeed`
/// on `EventLoopPromise` traps in debug builds.
private final class Socks5BindAcceptGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resolved = false
    private let promise: EventLoopPromise<Channel>

    init(promise: EventLoopPromise<Channel>) {
        self.promise = promise
    }

    /// The single-shot future fulfilled by either `succeed` or `fail`.
    var futureResult: EventLoopFuture<Channel> { promise.futureResult }

    func succeed(_ channel: Channel) {
        lock.lock()
        let fresh = !resolved
        resolved = true
        lock.unlock()
        if fresh { promise.succeed(channel) }
    }

    func fail(_ error: Error) {
        lock.lock()
        let fresh = !resolved
        resolved = true
        lock.unlock()
        if fresh { promise.fail(error) }
    }
}

/// Internal sentinel used to abort a pending BIND when the control TCP
/// connection goes away.  Never surfaced to the client.
private enum Socks5BindAbort: Error {
    case controlClosed
}

/// Installed on the accepted BIND child channel.  Resolving the accept gate
/// from `channelActive` (rather than from `childChannelInitializer`) is
/// essential: the initializer runs *before* the child is registered/active,
/// and closing the parent listener from inside that initializer tears the
/// half-accepted child down with it.
private final class Socks5BindAcceptHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let gate: Socks5BindAcceptGate

    init(gate: Socks5BindAcceptGate) {
        self.gate = gate
    }

    func channelActive(context: ChannelHandlerContext) {
        gate.succeed(context.channel)
        context.fireChannelActive()
    }

    func channelInactive(context: ChannelHandlerContext) {
        gate.fail(Socks5BindAbort.controlClosed)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        gate.fail(error)
        context.close(mode: .all, promise: nil)
    }
}

// MARK: - Handler

/// A `ChannelInboundHandler` implementing RFC 1928 CONNECT, BIND and
/// UDP ASSOCIATE with NO AUTHENTICATION REQUIRED.
///
/// - Important: This handler is **not** shareable — a fresh instance must be
///   created for each inbound client channel.
public final class Socks5InboundHandler: ChannelInboundHandler, RemovableChannelHandler, @unchecked Sendable {

    // MARK: - NIO Type Aliases

    public typealias InboundIn  = Socks5InboundMessage
    public typealias OutboundOut = Socks5OutboundMessage

    // MARK: - Connection State

    /// Models the linear progression of a SOCKS5 connection.
    private enum State: Sendable {
        /// Waiting for the initial client greeting (method advertisement).
        case awaitingGreeting
        /// Authentication completed; waiting for the CONNECT / BIND / UDP request.
        case awaitingRequest
        /// A CONNECT upstream dial is in flight.
        case connecting
        /// BIND: first reply sent, waiting for the remote peer to connect.
        case binding
        /// UDP ASSOCIATE: relay bound, control connection kept alive but idle.
        case udpAssociating
        /// The handler is being removed from the pipeline; relay mode is active.
        case done
    }

    /// Current position in the SOCKS5 connection lifecycle.
    private var state: State = .awaitingGreeting
    private var pendingInbound = [ByteBuffer]()

    /// BIND listener and its first accepted peer.  Retained so a control
    /// connection teardown can close both.
    private var bindListener: Channel?
    private var boundPeer: Channel?
    private var bindAcceptGate: Socks5BindAcceptGate?

    /// UDP ASSOCIATE relay.  Its lifetime is tied to the control channel.
    private var udpRelayChannel: Channel?

    private let upstreamConnector: @Sendable (EventLoop, ProxyTarget) -> EventLoopFuture<Channel>

    /// Session-aware connector used when the caller can supply a real
    /// `SessionContext` (client socket address + stable UUID).
    private let sessionConnector: SwiftletSessionUpstreamConnector?

    public init(
        upstreamConnector: @escaping @Sendable (EventLoop, ProxyTarget) -> EventLoopFuture<Channel>
            = { eventLoop, target in
                ProxyConnectionFactory().connect(on: eventLoop, target: target)
            },
        sessionConnector: SwiftletSessionUpstreamConnector? = nil
    ) {
        self.upstreamConnector = upstreamConnector
        self.sessionConnector = sessionConnector
    }

    // MARK: - ChannelInboundHandler

    /// Routes an inbound SOCKS5 message to the correct handler based on the
    /// current connection state.
    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let message = unwrapInboundIn(data)

        switch (state, message) {
        case (.awaitingGreeting, .greeting(let greeting)):
            handleGreeting(context: context, greeting: greeting)

        case (.awaitingRequest, .request(let request)):
            handleRequest(context: context, request: request)

        case (.connecting, .raw(let buffer)):
            pendingInbound.append(buffer)

        case (.connecting, _):
            // The client sent data before we finished connecting — this is a
            // protocol violation.  Drop the data; the connection will be
            // resolved (success or failure) momentarily.
            break

        case (.binding, _), (.udpAssociating, _), (.done, _):
            // The control connection carries no further SOCKS5 frames.
            // `Socks5Decoder` is already in `controlIdle` mode and discards
            // stray bytes, but stay defensive here as well.
            break

        default:
            // Unexpected message for the current state (e.g. a request before
            // a greeting, or a second greeting).  Tear down the connection.
            context.close(mode: .all, promise: nil)
        }
    }

    /// When the client disconnects mid‑handshake (or terminates a BIND /
    /// UDP association), tear down every auxiliary channel owned by this
    /// session.  This is the RFC 1928 lifetime rule for UDP ASSOCIATE.
    public func channelInactive(context: ChannelHandlerContext) {
        state = .done
        bindAcceptGate?.fail(Socks5BindAbort.controlClosed)
        bindListener?.close(mode: .all, promise: nil)
        boundPeer?.close(mode: .all, promise: nil)
        udpRelayChannel?.close(mode: .all, promise: nil)
        bindAcceptGate = nil
        bindListener = nil
        boundPeer = nil
        udpRelayChannel = nil
        context.fireChannelInactive()
    }

    /// If the decoder or any other pipeline component throws, close the
    /// channel immediately.  The error has already been logged by NIO.
    public func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(mode: .all, promise: nil)
    }

    // MARK: - Greeting Handler

    /// Selects an authentication method from the client's offered list.
    ///
    /// Currently only `NO AUTHENTICATION REQUIRED` (0x00) is supported.
    /// If the client does not offer it, we send `NO ACCEPTABLE METHODS`
    /// (0xFF) and close the connection per RFC 1928 §3.
    private func handleGreeting(
        context: ChannelHandlerContext,
        greeting: Socks5Greeting
    ) {
        if greeting.methods.contains(.noAuthentication) {
            // Accept the connection with no authentication.
            let selection = Socks5OutboundMessage.methodSelection(.noAuthentication)
            context.writeAndFlush(wrapOutboundOut(selection), promise: nil)
            state = .awaitingRequest
        } else {
            // The client did not offer NO AUTH — reject.
            let rejection = Socks5OutboundMessage.methodSelection(.noAcceptable)
            let channel = context.channel
            context.writeAndFlush(wrapOutboundOut(rejection)).whenComplete { _ in
                channel.close(mode: .all, promise: nil)
            }
        }
    }

    // MARK: - Request Handler

    /// Validates the client's request and dispatches to the RFC 1928 command
    /// implementation.  CONNECT dials upstream, BIND opens a reverse
    /// listener, UDP ASSOCIATE binds a datagram relay.
    private func handleRequest(
        context: ChannelHandlerContext,
        request: Socks5Request
    ) {
        switch request.command {
        case .connect:
            state = .connecting
            connectToRemote(context: context, target: request.target)

        case .bind:
            state = .binding
            handleBind(context: context, request: request)

        case .udpAssociate:
            state = .udpAssociating
            handleUDPAssociate(context: context, request: request)
        }
    }

    // MARK: - Reply Helper

    /// Writes a SOCKS5 reply through the still-installed encoder.  Using the
    /// `Channel` (rather than a `ChannelHandlerContext`) keeps the callback
    /// free of non‑Sendable captures.
    private func sendResponse(
        _ reply: Socks5Reply,
        bindHost: String = "0.0.0.0",
        bindPort: UInt16 = 0,
        to channel: Channel,
        thenClose: Bool = false
    ) {
        let message = Socks5OutboundMessage.response(
            Socks5Response(reply: reply, bindHost: bindHost, bindPort: bindPort)
        )
        let write = channel.writeAndFlush(message)
        if thenClose {
            write.whenComplete { _ in channel.close(mode: .all, promise: nil) }
        }
    }

    // MARK: - CONNECT

    /// Launches a `ClientBootstrap` on the same event loop as the inbound
    /// channel to keep everything single‑threaded and allocation‑friendly.
    private func connectToRemote(
        context: ChannelHandlerContext,
        target: Socks5Target
    ) {
        let proxyTarget = Self.proxyTarget(from: target)
        let future: EventLoopFuture<Channel>
        if let sessionConnector {
            let session = SessionContext.inbound(
                .socks5, channel: context.channel, target: proxyTarget
            )
            future = sessionConnector(context.eventLoop, proxyTarget, session)
        } else {
            future = upstreamConnector(context.eventLoop, proxyTarget)
        }

        // Capture the client Channel for lifetime checks inside the
        // @Sendable closure without capturing the non-Sendable context.
        let clientChannel = context.channel

        future.whenComplete { [weak self] result in
            guard let self = self else { return }

            // If the client channel closed while we were connecting, there
            // is nothing left to do — discard the upstream channel (if any).
            guard clientChannel.isActive else {
                if case .success(let channel) = result {
                    channel.close(mode: .all, promise: nil)
                }
                return
            }

            switch result {
            case .success(let remoteChannel):
                self.handleOutboundSuccess(
                    clientChannel: clientChannel,
                    remoteChannel: remoteChannel
                )
            case .failure(let error):
                self.handleOutboundFailure(
                    clientChannel: clientChannel,
                    error: error
                )
            }
        }
    }

    /// The upstream connection was established.  Send a success reply to the
    /// client and reconfigure the pipeline for bidirectional relay.
    private func handleOutboundSuccess(
        clientChannel: Channel,
        remoteChannel: Channel
    ) {
        // CONNECT's BND.ADDR/BND.PORT are informational; the conventional
        // 0.0.0.0:0 reply encodes to the canonical 10-byte IPv4 response.
        var reply = clientChannel.allocator.buffer(capacity: 10)
        reply.writeBytes([
            0x05, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00
        ])
        let writePromise = clientChannel.eventLoop.makePromise(of: Void.self)
        setupRelay(
            clientChannel: clientChannel,
            remoteChannel: remoteChannel,
            replyBytes: reply,
            responsePromise: writePromise,
            pendingInbound: pendingInbound
        )
        pendingInbound.removeAll(keepingCapacity: false)
    }

    /// Maps the underlying connection error to a SOCKS5 reply code, sends
    /// a raw error reply to the client, and closes the channel.
    private func handleOutboundFailure(
        clientChannel: Channel,
        error: Error
    ) {
        sendResponse(mapToReply(error), to: clientChannel, thenClose: true)
    }

    /// Maps a NIO or system connection error to the closest SOCKS5 reply code.
    private func mapToReply(_ error: Error) -> Socks5Reply {
        switch error {
        case let ioError as IOError:
            switch ioError.errnoCode {
            case ECONNREFUSED:
                return .connectionRefused
            case ENETUNREACH:
                return .networkUnreachable
            case EHOSTUNREACH, EHOSTDOWN:
                return .hostUnreachable
            case ETIMEDOUT:
                return .ttlExpired
            default:
                return .generalFailure
            }
        case is ChannelError:
            // Channel-level errors from NIO (e.g. connect timeout).
            return .hostUnreachable
        default:
            return .generalFailure
        }
    }

    // MARK: - BIND (RFC 1928 §4 / §6)

    /// Opens a listener on the same address family as the control connection,
    /// advertises it in a first reply, waits for the peer named in DST.ADDR,
    /// then advertises the accepted peer in a second reply and starts relaying.
    private func handleBind(
        context: ChannelHandlerContext,
        request: Socks5Request
    ) {
        let clientChannel = context.channel
        let loop = context.eventLoop
        let bindHost = clientChannel.localAddress?.ipAddress ?? "127.0.0.1"
        let expectedPeer = Self.expectedPeerAddress(from: request.target)

        let gate = Socks5BindAcceptGate(promise: loop.makePromise(of: Channel.self))
        self.bindAcceptGate = gate

        let bootstrap = ServerBootstrap(group: loop)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .serverChannelOption(ChannelOptions.backlog, value: 16)
            // Hold reads until the relay handlers are installed, otherwise
            // bytes arriving immediately after accept would be dropped.
            .childChannelOption(ChannelOptions.autoRead, value: false)
            .childChannelInitializer { channel in
                // RFC 1928: only the host named in DST.ADDR may connect.
                if let expectedPeer,
                   let actual = channel.remoteAddress?.ipAddress,
                   actual != expectedPeer {
                    channel.close(mode: .all, promise: nil)
                    return channel.eventLoop.makeSucceededVoidFuture()
                }
                return channel.pipeline.addHandler(
                    Socks5BindAcceptHandler(gate: gate),
                    name: Socks5PipelineName.bindAccept
                )
            }

        bootstrap.bind(host: bindHost, port: 0).whenComplete { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure:
                self.sendResponse(.generalFailure, to: clientChannel, thenClose: true)

            case .success(let listener):
                self.bindListener = listener
                let port = UInt16(listener.localAddress?.port ?? 0)
                self.sendResponse(
                    .succeeded, bindHost: bindHost, bindPort: port,
                    to: clientChannel
                )

                // If the listener dies for any reason, abort the pending
                // accept instead of leaving the promise suspended forever.
                listener.closeFuture.whenComplete { _ in
                    gate.fail(Socks5BindAbort.controlClosed)
                }

                gate.futureResult.whenComplete { [weak self] accepted in
                    guard let self else { return }
                    guard clientChannel.isActive else {
                        if case .success(let channel) = accepted {
                            channel.close(mode: .all, promise: nil)
                        }
                        return
                    }
                    switch accepted {
                    case .success(let peer):
                        self.boundPeer = peer
                        // BIND accepts exactly one peer.  Defer the listener
                        // close to the next event-loop turn: `channelActive`
                        // runs while the accept batch is still being handed
                        // off, and an immediate parent close can tear the
                        // freshly accepted child down with it.
                        self.bindListener = nil
                        listener.eventLoop.execute {
                            listener.close(mode: .all, promise: nil)
                        }
                        let peerHost = peer.remoteAddress?.ipAddress ?? bindHost
                        let peerPort = UInt16(peer.remoteAddress?.port ?? 0)
                        self.finishBind(
                            clientChannel: clientChannel,
                            peerChannel: peer,
                            bindHost: peerHost,
                            bindPort: peerPort
                        )
                    case .failure:
                        self.sendResponse(
                            .generalFailure, to: clientChannel, thenClose: true
                        )
                    }
                }
            }
        }
    }

    /// Sends BIND's second reply and converts both channels into a raw relay.
    private func finishBind(
        clientChannel: Channel,
        peerChannel: Channel,
        bindHost: String,
        bindPort: UInt16
    ) {
        var reply = clientChannel.allocator.buffer(capacity: 32)
        Socks5AddressEncoder.encodeResponse(
            reply: .succeeded,
            bindHost: bindHost,
            bindPort: bindPort,
            into: &reply
        )
        let promise = clientChannel.eventLoop.makePromise(of: Void.self)
        setupRelay(
            clientChannel: clientChannel,
            remoteChannel: peerChannel,
            replyBytes: reply,
            responsePromise: promise,
            pendingInbound: []
        )
    }

    // MARK: - UDP ASSOCIATE (RFC 1928 §7)

    /// Binds a real `DatagramChannel` running `Socks5UDPRelayHandler` and
    /// advertises its address in the reply.  The control TCP connection is
    /// the association's lifetime: closing it closes the relay (and vice
    /// versa if the relay itself fails).
    private func handleUDPAssociate(
        context: ChannelHandlerContext,
        request: Socks5Request
    ) {
        let clientChannel = context.channel
        let loop = context.eventLoop
        let bindHost = clientChannel.localAddress?.ipAddress ?? "127.0.0.1"

        let bootstrap = DatagramBootstrap(group: loop)
            .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .channelInitializer { channel in
                channel.pipeline.addHandler(Socks5UDPRelayHandler())
            }

        bootstrap.bind(host: bindHost, port: 0).whenComplete { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure:
                self.sendResponse(.generalFailure, to: clientChannel, thenClose: true)

            case .success(let udp):
                self.udpRelayChannel = udp
                let port = UInt16(udp.localAddress?.port ?? 0)
                self.sendResponse(
                    .succeeded, bindHost: bindHost, bindPort: port,
                    to: clientChannel
                )
                udp.closeFuture.whenComplete { _ in
                    clientChannel.close(mode: .all, promise: nil)
                }
            }
        }
    }

    // MARK: - Helpers

    private static func proxyTarget(from target: Socks5Target) -> ProxyTarget {
        switch target {
        case .ipv4(let address, let port):
            return ProxyTarget(host: address, port: UInt16(port))
        case .domain(let name, let port):
            return ProxyTarget(host: name, port: UInt16(port))
        case .ipv6(let address, let port):
            return ProxyTarget(host: address, port: UInt16(port))
        }
    }

    /// Extracts an optional peer filter from a BIND request's DST.ADDR.
    /// Wildcard addresses (and domain names, which would require a reverse
    /// lookup) accept any peer.
    private static func expectedPeerAddress(from target: Socks5Target) -> String? {
        switch target {
        case .ipv4(let address, _):
            return address == "0.0.0.0" ? nil : address
        case .ipv6(let address, _):
            return (address == "::" || address == "::0") ? nil : address
        case .domain:
            return nil
        }
    }

    // MARK: - Pipeline Reconfiguration (Relay Setup)

    /// Replaces the SOCKS5 codec and handshake handler with lightweight
    /// `Socks5RelayHandler` instances on both the client and upstream
    /// channels so raw TCP bytes flow bidirectionally.
    ///
    /// `replyBytes` are written as raw bytes *after* the encoder has been
    /// removed, so both the CONNECT reply and BIND's second reply travel on
    /// the same socket without needing a live `ChannelHandlerContext`.
    private func setupRelay(
        clientChannel: Channel,
        remoteChannel: Channel,
        replyBytes: ByteBuffer,
        responsePromise: EventLoopPromise<Void>,
        pendingInbound: [ByteBuffer]
    ) {

        let clientRelay = Socks5RelayHandler(peerChannel: remoteChannel)
        let remoteRelay = Socks5RelayHandler(peerChannel: clientChannel)

        // Remove the SOCKS5 codec and handshake handler from the client
        // pipeline, then install the relay handlers on both sides.
        //
        // Order matters: remove the handshake handler first so it cannot
        // receive any more `channelRead` events, then strip the codec.
        clientChannel.pipeline.removeHandler(
            name: Socks5PipelineName.handler
        ).flatMap {
            clientChannel.pipeline.removeHandler(
                name: Socks5PipelineName.encoder
            )
        }.flatMap {
            clientChannel.pipeline.removeHandler(
                name: Socks5PipelineName.decoder
            )
        }.flatMap {
            clientChannel.pipeline.addHandler(
                clientRelay,
                name: Socks5PipelineName.relay
            )
        }.flatMap {
            remoteChannel.pipeline.addHandler(
                remoteRelay,
                name: Socks5PipelineName.relay
            )
        }.whenComplete { result in
            switch result {
            case .success:
                clientChannel.writeAndFlush(
                    replyBytes,
                    promise: responsePromise
                )
                responsePromise.futureResult.whenComplete { _ in
                    for buffer in pendingInbound {
                        remoteChannel.writeAndFlush(buffer, promise: nil)
                    }
                    clientChannel.read()
                    remoteChannel.read()
                }

            case .failure(let error):
                // Pipeline reconfiguration failed — tear both sides down.
                responsePromise.fail(error)
                clientChannel.close(mode: .all, promise: nil)
                remoteChannel.close(mode: .all, promise: nil)
            }
        }
    }
}
