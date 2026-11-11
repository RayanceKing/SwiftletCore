import Foundation
import CryptoKit
@preconcurrency import NIOCore

public struct WireGuardReplayWindow: Sendable {
    public static let windowSize = 2_048
    private var highest: UInt64?
    private var bitmap = [UInt64](repeating: 0, count: windowSize / 64)

    public init() {}

    public var highestCounter: UInt64? { highest }

    public mutating func accept(_ counter: UInt64) -> Bool {
        guard let currentHighest = highest else {
            highest = counter
            bitmap[0] = 1
            return true
        }
        if counter > currentHighest {
            let shift = counter - currentHighest
            if shift >= UInt64(Self.windowSize) {
                bitmap = [UInt64](repeating: 0, count: Self.windowSize / 64)
            } else {
                shiftWindow(by: Int(shift))
            }
            highest = counter
            bitmap[0] |= 1
            return true
        }
        let distance = currentHighest - counter
        guard distance < UInt64(Self.windowSize) else { return false }
        let word = Int(distance / 64)
        let mask = UInt64(1) << (distance % 64)
        guard bitmap[word] & mask == 0 else { return false }
        bitmap[word] |= mask
        return true
    }

    private mutating func shiftWindow(by shift: Int) {
        let wordShift = shift / 64
        let bitShift = shift % 64
        var shifted = [UInt64](repeating: 0, count: bitmap.count)
        for index in bitmap.indices {
            let target = index + wordShift
            guard target < shifted.count else { continue }
            shifted[target] |= bitmap[index] << bitShift
            if bitShift > 0, target + 1 < shifted.count {
                shifted[target + 1] |= bitmap[index] >> (64 - bitShift)
            }
        }
        bitmap = shifted
    }
}

public final class WireGuardOutboundHandler: ChannelDuplexHandler,
                                              RemovableChannelHandler,
                                              @unchecked Sendable {
    public typealias InboundIn = AddressedEnvelope<ByteBuffer>
    public typealias InboundOut = AddressedEnvelope<ByteBuffer>
    public typealias OutboundIn = AddressedEnvelope<ByteBuffer>
    public typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let receiverIndex: UInt32
    private let localIndex: UInt32
    private var sendCounter: UInt64 = 0
    private var replayWindow = WireGuardReplayWindow()
    private let fallbackRemoteAddress: SocketAddress?

    public init(
        sendKey: SymmetricKey,
        receiveKey: SymmetricKey,
        receiverIndex: UInt32,
        remoteAddress: SocketAddress? = nil,
        localIndex: UInt32? = nil
    ) {
        self.sendKey = sendKey
        self.receiveKey = receiveKey
        self.receiverIndex = receiverIndex
        self.localIndex = localIndex ?? receiverIndex
        self.fallbackRemoteAddress = remoteAddress
    }

    public func write(
        context: ChannelHandlerContext,
        data: NIOAny,
        promise: EventLoopPromise<Void>?
    ) {
        let envelope = unwrapOutboundIn(data)
        let destination = fallbackRemoteAddress ?? envelope.remoteAddress
        guard sendCounter < UInt64.max - 2_000_000 else {
            promise?.fail(WireGuardHandlerError.rekeyRequired)
            return
        }
        guard let payload = envelope.data.getBytes(
            at: envelope.data.readerIndex,
            length: envelope.data.readableBytes
        ) else {
            promise?.succeed(())
            return
        }
        do {
            let encrypted = try Self.encryptPayload(
                plaintext: Data(payload), key: sendKey, counter: sendCounter
            )
            let datagram = WireGuardMessages.buildTransportData(
                receiverIndex: receiverIndex,
                counter: sendCounter,
                encryptedPayload: encrypted
            )
            sendCounter += 1
            var output = context.channel.allocator.buffer(capacity: datagram.count)
            output.writeBytes(datagram)
            context.write(wrapOutboundOut(AddressedEnvelope(
                remoteAddress: destination, data: output
            )), promise: promise)
        } catch {
            promise?.fail(error)
        }
    }

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        guard let bytes = envelope.data.getBytes(
            at: envelope.data.readerIndex,
            length: envelope.data.readableBytes
        ),
        let parsed = WireGuardMessages.parseTransportData(Data(bytes)),
        parsed.receiverIndex == localIndex else { return }

        var candidateWindow = replayWindow
        guard candidateWindow.accept(parsed.counter) else { return }
        do {
            let plaintext = try Self.decryptPayload(
                encryptedPayload: parsed.encryptedPayload,
                key: receiveKey,
                counter: parsed.counter
            )
            replayWindow = candidateWindow
            guard !plaintext.isEmpty else { return }
            var output = context.channel.allocator.buffer(capacity: plaintext.count)
            output.writeBytes(plaintext)
            context.fireChannelRead(wrapInboundOut(AddressedEnvelope(
                remoteAddress: envelope.remoteAddress, data: output
            )))
        } catch {
            // Authentication failures are dropped without advancing replay state.
        }
    }

    public static func encryptPayload(
        plaintext: Data,
        key: SymmetricKey,
        counter: UInt64
    ) throws -> Data {
        let sealed = try ChaChaPoly.seal(
            plaintext, using: key, nonce: makeNonce(counter: counter)
        )
        return sealed.ciphertext + sealed.tag
    }

    public static func decryptPayload(
        encryptedPayload: Data,
        key: SymmetricKey,
        counter: UInt64
    ) throws -> Data {
        guard encryptedPayload.count >= 16 else {
            throw CryptoKitError.authenticationFailure
        }
        let split = encryptedPayload.count - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: makeNonce(counter: counter),
            ciphertext: encryptedPayload.prefix(split),
            tag: encryptedPayload.suffix(16)
        )
        return try ChaChaPoly.open(box, using: key)
    }

    public static func makeNonce(counter: UInt64) -> ChaChaPoly.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        for offset in 0 ..< 8 {
            bytes[offset] = UInt8(truncatingIfNeeded: counter >> UInt64(offset * 8))
        }
        return try! ChaChaPoly.Nonce(data: bytes)
    }

    public var currentSendCounter: UInt64 { sendCounter }
    public var currentReceiveCounter: UInt64 { replayWindow.highestCounter ?? 0 }
}

public enum WireGuardHandlerError: Error, Sendable, Equatable {
    case rekeyRequired
}
