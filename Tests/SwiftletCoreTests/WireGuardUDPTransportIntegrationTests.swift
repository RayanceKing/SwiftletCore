import Foundation
import NIOCore
import NIOPosix
import CryptoKit
import Testing
@testable import SwiftletCore

// MARK: - Helpers

private enum WGTestTimeout: Error { case expired }

private func wgWithTimeout<T: Sendable>(
    _ future: EventLoopFuture<T>,
    seconds: Int64 = 6
) async throws -> T {
    let promise = future.eventLoop.makePromise(of: T.self)
    let timeout = future.eventLoop.scheduleTask(in: .seconds(seconds)) {
        promise.fail(WGTestTimeout.expired)
    }
    future.whenComplete { result in
        timeout.cancel()
        promise.completeWith(result)
    }
    return try await promise.futureResult.get()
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

private struct WGPacketState {
    var packets: [Data] = []
    var waiters: [(count: Int, promise: EventLoopPromise<[Data]>)] = []
}

private final class WGPacketCollector: @unchecked Sendable {
    private let box = WGLockedBox(WGPacketState())

    func append(_ data: Data) {
        box.withValue { state in
            state.packets.append(data)
            state.waiters.removeAll { waiter in
                guard state.packets.count >= waiter.count else { return false }
                waiter.promise.succeed(state.packets)
                return true
            }
        }
    }

    func waitFor(_ count: Int, on loop: EventLoop) -> EventLoopFuture<[Data]> {
        let promise = loop.makePromise(of: [Data].self)
        box.withValue { state in
            if state.packets.count >= count {
                promise.succeed(state.packets)
            } else {
                state.waiters.append((count, promise))
            }
        }
        return promise.futureResult
    }
}

private struct WGServerState {
    var sawInitiation = false
    var sawTransportData = false
    var decrypted: [Data] = []
}

// MARK: - Conforming test peer

/// Implements the same simplified Noise variant as `WireGuardNoiseMachine`:
/// it derives the chaining key from DH(peerStatic, clientEphemeral), answers
/// Type 1 with Type 2, then decrypts/echoes Type 4 datagrams.
private final class WGTestPeerHandler: ChannelInboundHandler,
                                        @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>

    private let staticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let box: WGLockedBox<WGServerState>
    private var sendKey: SymmetricKey?   // key used to encrypt replies
    private var receiveKey: SymmetricKey? // key used to decrypt client data
    private var senderIndex: UInt32 = 0
    private var replyCounter: UInt64 = 0

    init(
        staticPrivate: Curve25519.KeyAgreement.PrivateKey,
        box: WGLockedBox<WGServerState>
    ) {
        self.staticPrivate = staticPrivate
        self.box = box
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes)
        else { return }
        let datagram = Data(bytes)

        switch WireGuardMessages.messageType(from: datagram) {
        case .initiation:
            handleInitiation(datagram, to: envelope.remoteAddress, context: context)
        case .transport:
            handleTransport(datagram, to: envelope.remoteAddress, context: context)
        default:
            break
        }
    }

    private func handleInitiation(
        _ datagram: Data,
        to address: SocketAddress,
        context: ChannelHandlerContext
    ) {
        guard let initiation = WireGuardMessages.parseInitiation(datagram) else { return }
        box.withValue { $0.sawInitiation = true }
        do {
            let ephemeral = try Curve25519.KeyAgreement.PublicKey(
                rawRepresentation: initiation.ephemeralPubKey
            )
            let shared = try staticPrivate.sharedSecretFromKeyAgreement(with: ephemeral)
            let secretData = shared.withUnsafeBytes { Data($0) }
            let label = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".data(using: .utf8)!
            let chainingKey = hkdf(ikm: secretData, salt: label)
            // Client encrypts with "send" and decrypts with "recv".
            receiveKey = SymmetricKey(data: hkdf(
                ikm: Data("send".utf8), salt: chainingKey
            ))
            sendKey = SymmetricKey(data: hkdf(
                ikm: Data("recv".utf8), salt: chainingKey
            ))

            senderIndex = UInt32.random(in: 1 ... UInt32.max)
            let response = WireGuardMessages.buildResponse(
                senderIndex: senderIndex,
                receiverIndex: initiation.senderIndex,
                ephemeralPubKey: Data(repeating: 0xAB, count: 32),
                encryptedNothing: Data(repeating: 0, count: 16)
            )
            var out = context.channel.allocator.buffer(capacity: response.count)
            out.writeBytes(response)
            context.channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: address, data: out),
                promise: nil
            )
        } catch {
            context.close(promise: nil)
        }
    }

    private func handleTransport(
        _ datagram: Data,
        to address: SocketAddress,
        context: ChannelHandlerContext
    ) {
        guard let parsed = WireGuardMessages.parseTransportData(datagram),
              let receiveKey, let sendKey
        else { return }
        box.withValue { $0.sawTransportData = true }
        do {
            let plaintext = try WireGuardOutboundHandler.decryptPayload(
                encryptedPayload: parsed.encryptedPayload,
                key: receiveKey,
                counter: parsed.counter
            )
            box.withValue { $0.decrypted.append(plaintext) }
            // An empty plaintext is a keepalive; WireGuard does not reply.
            guard !plaintext.isEmpty else { return }
            let encrypted = try WireGuardOutboundHandler.encryptPayload(
                plaintext: plaintext, key: sendKey, counter: replyCounter
            )
            let reply = WireGuardMessages.buildTransportData(
                receiverIndex: senderIndex,
                counter: replyCounter,
                encryptedPayload: encrypted
            )
            replyCounter &+= 1
            var out = context.channel.allocator.buffer(capacity: reply.count)
            out.writeBytes(reply)
            context.channel.writeAndFlush(
                AddressedEnvelope(remoteAddress: address, data: out),
                promise: nil
            )
        } catch {
            // AEAD failure — ignore, the test will time out and report it.
        }
    }

    private func hkdf(ikm: Data, salt: Data) -> Data {
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt, info: Data(), outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }
}

// MARK: - Tests

@Suite("WireGuard UDP live session")
struct WireGuardUDPTransportIntegrationTests {

    @Test func endpointParsingHandlesIPv4AndIPv6() {
        let v4 = WireGuardUDPTransport.parseEndpoint("127.0.0.1:51820")
        #expect(v4?.port == 51820)
        let v6 = WireGuardUDPTransport.parseEndpoint("[::1]:51820")
        #expect(v6?.port == 51820)
        #expect(WireGuardUDPTransport.parseEndpoint("nonsense") == nil)
        #expect(WireGuardUDPTransport.parseEndpoint("127.0.0.1:0") == nil)
    }

    @Test func wireGuardCannotBeDialledAsATCPStream() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }
        let node = ProxyNodeConfiguration.wireguard(
            privateKey: Data(repeating: 1, count: 32).base64EncodedString(),
            peerPublicKey: Data(repeating: 2, count: 32).base64EncodedString(),
            endpoint: "127.0.0.1:51820", presharedKey: nil,
            reservedBytes: nil, addresses: nil, mtu: nil
        )
        do {
            _ = try await ProxyConnectionFactory(node: node)
                .connect(
                    on: group.next(),
                    target: ProxyTarget(host: "example.com", port: 80)
                ).get()
            Issue.record("WireGuard must not be dialled as a TCP stream")
        } catch let error as ProxyConnectionError {
            guard case .wireGuardRequiresPacketTunnel = error else {
                Issue.record("unexpected error: \(error)")
                return
            }
        }
    }

    @Test func handshakeThenType4RoundTripOverRealUDPSocket() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }
        let loop = group.next()

        let clientStatic = Curve25519.KeyAgreement.PrivateKey()
        let peerStatic = Curve25519.KeyAgreement.PrivateKey()
        let stateBox = WGLockedBox(WGServerState())

        let server = try await DatagramBootstrap(group: group)
            .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .channelInitializer { channel in
                channel.pipeline.addHandler(
                    WGTestPeerHandler(
                        staticPrivate: peerStatic, box: stateBox
                    )
                )
            }
            .bind(host: "127.0.0.1", port: 0).get()
        defer { server.close(promise: nil) }
        guard let port = server.localAddress?.port else {
            Issue.record("peer has no port")
            return
        }

        let transport = try WireGuardUDPTransport(
            group: group,
            privateKeyBase64: clientStatic.rawRepresentation.base64EncodedString(),
            peerPublicKeyBase64: peerStatic.publicKey.rawRepresentation
                .base64EncodedString(),
            endpoint: "127.0.0.1:\(port)",
            keepaliveSeconds: 60
        )
        defer { transport.stop() }

        let collector = WGPacketCollector()
        try await wgWithTimeout(
            transport.start { packet in collector.append(packet) }
        )
        #expect(transport.isReady)

        let innerPacket = Data("wg-inner-ip-packet-over-real-udp".utf8)
        let wait = collector.waitFor(1, on: loop)
        transport.sendPacket(innerPacket)
        let received = try await wgWithTimeout(wait)
        #expect(received.first == innerPacket)

        let snapshot = stateBox.withValue { $0 }
        #expect(snapshot.sawInitiation)
        #expect(snapshot.sawTransportData)
        #expect(snapshot.decrypted.contains(innerPacket))
        #expect(transport.packetsSent >= 1)
        #expect(transport.packetsReceived >= 1)
    }
}
