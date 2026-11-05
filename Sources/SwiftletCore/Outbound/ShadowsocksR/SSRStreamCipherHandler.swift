//===----------------------------------------------------------------------===//
//
//  SSRStreamCipherHandler.swift
//  SwiftletCore — live SSR cipher layer for SwiftNIO channels
//
//  Install this handler closest to the application side of the pipeline:
//
//    [TCP socket] → SSRObfsPluginHandler → SSRProtocolPluginHandler
//                 → SSRStreamCipherHandler → [session relay]
//
//  Outbound writes are encrypted first (then the protocol/obfs handlers wrap
//  them); inbound bytes are decrypted last.  Each direction starts with its
//  own cleartext IV, so the handler must consume the peer's IV from the head
//  of the first inbound reads before any decryption can happen.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
import Foundation

public final class SSRStreamCipherHandler: ChannelDuplexHandler,
                                            RemovableChannelHandler,
                                            @unchecked Sendable {
    public typealias InboundIn = ByteBuffer
    public typealias InboundOut = ByteBuffer
    public typealias OutboundIn = ByteBuffer
    public typealias OutboundOut = ByteBuffer

    private let engine: SSRStreamCipherEngine
    private let outboundIV: [UInt8]
    private var outboundStarted = false
    private var inboundStarted = false
    private var inbound = ByteBuffer()

    /// - Parameters:
    ///   - cipher: SSR cipher name as written in the node configuration.
    ///   - password: Shared secret used for MD5 key derivation.
    ///   - outboundIV: Injectable for deterministic tests; production uses
    ///     a cryptographically random IV of the cipher's required length.
    public init(
        cipher: String,
        password: String,
        outboundIV: [UInt8]? = nil
    ) throws {
        let normalised = cipher.lowercased()
        guard let type = SSRStreamCipherType(rawValue: normalised) else {
            throw SSRStreamCipherError.unsupportedCipher(cipher)
        }
        self.engine = try SSRStreamCipherEngine(type: type, password: password)
        self.outboundIV = outboundIV
            ?? SSRKeyDerivation.generateIV(length: type.ivLength)
        if type.ivLength == 0 {
            try engine.startOutbound(iv: [])
            try engine.startInbound(iv: [])
            outboundStarted = true
            inboundStarted = true
        }
    }

    public func write(
        context: ChannelHandlerContext,
        data: NIOAny,
        promise: EventLoopPromise<Void>?
    ) {
        var plaintext = unwrapOutboundIn(data)
        let bytes = plaintext.readBytes(length: plaintext.readableBytes) ?? []

        do {
            if !outboundStarted {
                try engine.startOutbound(iv: outboundIV)
                outboundStarted = true
            }
            let ciphertext = try engine.encrypt(Data(bytes))
            let prepend = !ivPrepended
            var out = context.channel.allocator.buffer(
                capacity: (prepend ? outboundIV.count : 0) + ciphertext.count
            )
            if prepend {
                out.writeBytes(outboundIV)
                ivPrepended = true
            }
            out.writeBytes(ciphertext)
            context.write(wrapOutboundOut(out), promise: promise)
        } catch {
            promise?.fail(error)
            context.close(promise: nil)
        }
    }

    private var ivPrepended = false

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        inbound.writeBuffer(&buffer)

        if !inboundStarted {
            guard inbound.readableBytes >= engine.ivLength else { return }
            if let iv = inbound.readBytes(length: engine.ivLength) {
                do {
                    try engine.startInbound(iv: iv)
                    inboundStarted = true
                } catch {
                    context.close(promise: nil)
                    return
                }
            } else {
                return
            }
        }

        guard inbound.readableBytes > 0,
              let bytes = inbound.readBytes(length: inbound.readableBytes)
        else {
            inbound.clear()
            return
        }

        do {
            let plaintext = try engine.decrypt(Data(bytes))
            var out = context.channel.allocator.buffer(capacity: plaintext.count)
            out.writeBytes(plaintext)
            context.fireChannelRead(wrapInboundOut(out))
        } catch {
            context.close(promise: nil)
        }
        inbound.discardReadBytes()
    }

    public func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}
