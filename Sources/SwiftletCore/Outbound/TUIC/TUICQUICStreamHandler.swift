import Foundation
import NIOCore

/// Bridges a raw TCP `Channel` to a TUIC v5 session over a real QUIC
/// transport (see `QUICStreamBridge`).
///
/// `authenticate` and `connect` frames are sent on channel activation, stream
/// payload is wrapped in `packet` frames, and inbound QUIC bytes are decoded
/// back into the raw stream with `TUICStreamDecoder` (which handles partial
/// and coalesced frames).
public final class TUICQUICStreamHandler: ChannelDuplexHandler,
                                          @unchecked Sendable {
    public typealias InboundIn = ByteBuffer
    public typealias InboundOut = ByteBuffer
    public typealias OutboundIn = ByteBuffer
    public typealias OutboundOut = ByteBuffer

    private let uuid: UUID
    private let target: ProxyTarget
    private let sessionID: UInt16

    private var handshakeSent = false
    private var inbound = ByteBuffer()

    public init(uuid: UUID, target: ProxyTarget, sessionID: UInt16 = 1) {
        self.uuid = uuid
        self.target = target
        self.sessionID = sessionID
    }

    public func channelActive(context: ChannelHandlerContext) {
        if !handshakeSent {
            handshakeSent = true
            let isIPv4 = (try? CIDRParser.parseIPv4Address(target.host)) != nil
            let frames: [TUICFrame] = [
                .authenticate(uuid: uuid, udpMode: 0x00),
                .connect(
                    addressType: isIPv4 ? .ipv4 : .domain,
                    address: target.host,
                    port: target.port
                ),
            ]
            var buffer = context.channel.allocator.buffer(capacity: 64)
            for frame in frames {
                var encoded = TUICFrameEncoder.encode(frame)
                buffer.writeBuffer(&encoded)
            }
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
        let encoded = TUICFrameEncoder.encode(
            .packet(sessionID: sessionID, payload: Data(bytes))
        )
        context.write(wrapOutboundOut(encoded), promise: promise)
    }

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        inbound.writeBuffer(&buffer)

        while true {
            do {
                guard let frame = try TUICStreamDecoder.decodeNextFrame(
                    from: &inbound
                ) else { break }
                if case .packet(_, let payload) = frame, !payload.isEmpty {
                    var out = context.channel.allocator.buffer(
                        capacity: payload.count
                    )
                    out.writeBytes(payload)
                    context.fireChannelRead(wrapInboundOut(out))
                }
            } catch {
                // A malformed frame cannot be recovered by re-syncing on a
                // byte stream; tear the session down instead of looping.
                context.fireErrorCaught(error)
                context.close(promise: nil)
                break
            }
        }
        inbound.discardReadBytes()
    }
}
