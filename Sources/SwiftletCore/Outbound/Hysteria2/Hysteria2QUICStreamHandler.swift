import Foundation
import NIOCore

/// Bridges a raw TCP `Channel` to a Hysteria2 session carried over a real QUIC
/// transport (see `QUICStreamBridge`).
///
/// Outbound bytes are wrapped in `tcpData` frames; inbound QUIC bytes are
/// accumulated, framed and unwrapped back into the raw stream.  The Hysteria2
/// auth header and TCP request are emitted as soon as the channel becomes
/// active — `QUICStreamBridge` buffers them until the QUIC handshake is ready.
public final class Hysteria2QUICStreamHandler: ChannelDuplexHandler,
                                               @unchecked Sendable {
    public typealias InboundIn = ByteBuffer
    public typealias InboundOut = ByteBuffer
    public typealias OutboundIn = ByteBuffer
    public typealias OutboundOut = ByteBuffer

    private let authSecret: String
    private let target: ProxyTarget
    private let streamID: UInt16

    private var handshakeSent = false
    private var inbound = ByteBuffer()

    public init(
        password: String,
        target: ProxyTarget,
        streamID: UInt16 = 1
    ) {
        self.authSecret = password
        self.target = target
        self.streamID = streamID
    }

    public func channelActive(context: ChannelHandlerContext) {
        if !handshakeSent {
            handshakeSent = true
            let auth = Hysteria2HandshakeBuilder.buildAuthHeader(
                authSecret: authSecret
            )
            let request = Hysteria2HandshakeBuilder.buildTCPRequest(
                address: target.host,
                port: target.port
            )
            var buffer = context.channel.allocator.buffer(
                capacity: auth.count + request.count
            )
            buffer.writeBytes(auth)
            buffer.writeBytes(request)
            context.writeAndFlush(wrapOutboundOut(buffer), promise: nil)
        }
        context.fireChannelActive()
    }

    public func write(
        context: ChannelHandlerContext,
        data: NIOAny,
        promise: EventLoopPromise<Void>?
    ) {
        var payload = unwrapOutboundIn(data)
        let bytes = payload.readBytes(length: payload.readableBytes) ?? []
        guard !bytes.isEmpty else {
            context.write(data, promise: promise)
            return
        }

        // Salamander obfuscation works on the QUIC datagram payload, not on
        // the framed TCP stream, so it is applied by the transport layer.
        let frame = Hysteria2FrameBuilder.build(
            .tcpData(streamID: streamID, payload: Data(bytes))
        )
        var out = context.channel.allocator.buffer(capacity: frame.count)
        out.writeBytes(frame)
        context.write(wrapOutboundOut(out), promise: promise)
    }

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        inbound.writeBuffer(&buffer)
        drainFrames(context: context)
        inbound.discardReadBytes()
    }

    /// QUIC streams are byte streams, so a `receiveMessage` may split or
    /// coalesce Hysteria2 frames.  Re-assemble using the 5-byte data header.
    private func drainFrames(context: ChannelHandlerContext) {
        while true {
            guard let type: UInt8 = inbound.getInteger(at: inbound.readerIndex)
            else { break }

            let frameLength: Int
            switch type {
            case Hysteria2FrameType.tcpData.rawValue,
                 Hysteria2FrameType.udpData.rawValue:
                guard inbound.readableBytes >= 5,
                      let length: UInt16 = inbound.getInteger(
                        at: inbound.readerIndex + 3
                      )
                else { return }
                frameLength = 5 + Int(length)
            case Hysteria2FrameType.auth.rawValue,
                 Hysteria2FrameType.ping.rawValue:
                guard inbound.readableBytes >= 2,
                      let length: UInt8 = inbound.getInteger(
                        at: inbound.readerIndex + 1
                      )
                else { return }
                frameLength = 2 + Int(length)
            default:
                // Unknown tag: resynchronise one byte at a time.
                inbound.moveReaderIndex(forwardBy: 1)
                continue
            }

            guard inbound.readableBytes >= frameLength,
                  var slice = inbound.readSlice(length: frameLength),
                  let bytes = slice.readBytes(length: frameLength)
            else { return }

            if type == Hysteria2FrameType.tcpData.rawValue,
               let frame = try? Hysteria2FrameParser.parse(Data(bytes)),
               case .tcpData(_, let payload) = frame {
                var out = context.channel.allocator.buffer(
                    capacity: payload.count
                )
                out.writeBytes(payload)
                context.fireChannelRead(wrapInboundOut(out))
            }
        }
    }
}
