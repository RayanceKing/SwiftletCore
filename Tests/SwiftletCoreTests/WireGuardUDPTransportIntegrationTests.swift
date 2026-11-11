import Foundation
import NIOCore
import NIOPosix
import CryptoKit
import Testing
@testable import SwiftletCore

private enum WGTestTimeout: Error { case expired }

private func wgWithTimeout<T: Sendable>(_ future: EventLoopFuture<T>, seconds: Int64 = 6) async throws -> T {
    let promise = future.eventLoop.makePromise(of: T.self)
    let timeout = future.eventLoop.scheduleTask(in: .seconds(seconds)) { promise.fail(WGTestTimeout.expired) }
    future.whenComplete { result in
        timeout.cancel()
        promise.completeWith(result)
    }
    return try await promise.futureResult.get()
}

private final class WGBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private struct WGPeerState {
    var gotInitiation = false
    var gotTransport = false
    var received: [Data] = []
}

private struct WGCollectorState {
    var packets: [Data] = []
    var waiters: [(Int, EventLoopPromise<[Data]>)] = []
}

private final class WGCollector: @unchecked Sendable {
    private let box = WGBox(WGCollectorState())
    func append(_ packet: Data) {
        box.withValue { state in
            state.packets.append(packet)
            state.waiters.removeAll { count, promise in
                guard state.packets.count >= count else { return false }
                promise.succeed(state.packets)
                return true
            }
        }
    }
    func wait(_ count: Int, on loop: EventLoop) -> EventLoopFuture<[Data]> {
        let promise = loop.makePromise(of: [Data].self)
        box.withValue { state in
            if state.packets.count >= count { promise.succeed(state.packets) }
            else { state.waiters.append((count, promise)) }
        }
        return promise.futureResult
    }
}

private final class StandardWGPeer: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    private let staticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let state: WGBox<WGPeerState>
    private var sendKey: SymmetricKey?
    private var receiveKey: SymmetricKey?
    private var senderIndex: UInt32 = 0
    private var receiverIndex: UInt32 = 0
    private var sendCounter: UInt64 = 0

    init(staticPrivate: Curve25519.KeyAgreement.PrivateKey, state: WGBox<WGPeerState>) {
        self.staticPrivate = staticPrivate
        self.state = state
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        var buffer = envelope.data
        guard let bytes = buffer.readBytes(length: buffer.readableBytes) else { return }
        let packet = Data(bytes)
        switch WireGuardMessages.messageType(from: packet) {
        case .initiation: receiveInitiation(packet, address: envelope.remoteAddress, context: context)
        case .transport: receiveTransport(packet, address: envelope.remoteAddress, context: context)
        default: break
        }
    }

    private func receiveInitiation(_ packet: Data, address: SocketAddress, context: ChannelHandlerContext) {
        guard let initMessage = WireGuardMessages.parseInitiation(packet) else { return }
        receiverIndex = initMessage.senderIndex
        state.withValue { $0.gotInitiation = true }
        do {
            let clientEphemeral = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: initMessage.ephemeralPubKey)
            let protocolHash = try BLAKE2s.hash(Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8))
            var ck = protocolHash
            var h = try BLAKE2s.hash(protocolHash + Data("WireGuard v1 zx2c4 2020-05-26".utf8))
            h = try BLAKE2s.hash(h + Data(staticPrivate.publicKey.rawRepresentation))
            h = try BLAKE2s.hash(h + initMessage.ephemeralPubKey)
            let es = try staticPrivate.sharedSecretFromKeyAgreement(with: clientEphemeral)
            let first = mixKey(&ck, es)
            let clientStaticRaw = try open(initMessage.encryptedStatic, key: first[1], h: h)
            h = try BLAKE2s.hash(h + initMessage.encryptedStatic)
            let clientStatic = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientStaticRaw)
            let ss = try staticPrivate.sharedSecretFromKeyAgreement(with: clientStatic)
            let second = mixKey(&ck, ss)
            _ = try open(initMessage.encryptedTimestamp, key: second[1], h: h)
            h = try BLAKE2s.hash(h + initMessage.encryptedTimestamp)

            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            let ephemeralPublic = Data(ephemeral.publicKey.rawRepresentation)
            h = try BLAKE2s.hash(h + ephemeralPublic)
            let ee = try ephemeral.sharedSecretFromKeyAgreement(with: clientEphemeral)
            _ = mixKey(&ck, ee)
            let se = try ephemeral.sharedSecretFromKeyAgreement(with: clientStatic)
            _ = mixKey(&ck, se)
            let pskMix = kdf(ck, Data(repeating: 0, count: 32), 3)
            ck = pskMix[0]
            h = try BLAKE2s.hash(h + pskMix[1])
            let encryptedNothing = try seal(Data(), key: pskMix[2], h: h)
            let split = kdf(ck, Data(), 2)
            receiveKey = SymmetricKey(data: split[0])
            sendKey = SymmetricKey(data: split[1])
            senderIndex = UInt32.random(in: 1 ... UInt32.max)
            var response = WireGuardMessages.buildResponse(
                senderIndex: senderIndex,
                receiverIndex: initMessage.senderIndex,
                ephemeralPubKey: ephemeralPublic,
                encryptedNothing: encryptedNothing
            )
            let macKey = try BLAKE2s.hash(Data("mac1----".utf8) + Data(clientStatic.rawRepresentation))
            let mac = try BLAKE2s.hash(Data(response.prefix(60)), key: macKey, outputLength: 16)
            response.replaceSubrange(60 ..< 76, with: mac)
            var out = context.channel.allocator.buffer(capacity: response.count)
            out.writeBytes(response)
            context.channel.writeAndFlush(AddressedEnvelope(remoteAddress: address, data: out), promise: nil)
        } catch {
            context.close(promise: nil)
        }
    }

    private func receiveTransport(_ packet: Data, address: SocketAddress, context: ChannelHandlerContext) {
        guard let frame = WireGuardMessages.parseTransportData(packet),
              let receiveKey, let sendKey else { return }
        state.withValue { $0.gotTransport = true }
        do {
            let plaintext = try WireGuardOutboundHandler.decryptPayload(
                encryptedPayload: frame.encryptedPayload, key: receiveKey, counter: frame.counter
            )
            state.withValue { $0.received.append(plaintext) }
            guard !plaintext.isEmpty else { return }
            let encrypted = try WireGuardOutboundHandler.encryptPayload(
                plaintext: plaintext, key: sendKey, counter: sendCounter
            )
            let response = WireGuardMessages.buildTransportData(
                receiverIndex: receiverIndex, counter: sendCounter, encryptedPayload: encrypted
            )
            sendCounter += 1
            var out = context.channel.allocator.buffer(capacity: response.count)
            out.writeBytes(response)
            context.channel.writeAndFlush(AddressedEnvelope(remoteAddress: address, data: out), promise: nil)
        } catch { }
    }

    private func mixKey(_ ck: inout Data, _ secret: SharedSecret) -> [Data] {
        let raw = secret.withUnsafeBytes { Data($0) }
        let result = kdf(ck, raw, 2)
        ck = result[0]
        return result
    }
    private func kdf(_ ck: Data, _ input: Data, _ count: Int) -> [Data] {
        let temp = hmac(ck, input)
        var previous = Data()
        return (1 ... count).map { i in
            previous = hmac(temp, previous + Data([UInt8(i)]))
            return previous
        }
    }
    private func hmac(_ key: Data, _ message: Data) -> Data {
        var padded = key
        padded.append(contentsOf: repeatElement(0, count: 64 - padded.count))
        let inner = try! BLAKE2s.hash(Data(padded.map { $0 ^ 0x36 }) + message)
        return try! BLAKE2s.hash(Data(padded.map { $0 ^ 0x5c }) + inner)
    }
    private func seal(_ text: Data, key: Data, h: Data) throws -> Data {
        let box = try ChaChaPoly.seal(text, using: SymmetricKey(data: key), nonce: WireGuardOutboundHandler.makeNonce(counter: 0), authenticating: h)
        return box.ciphertext + box.tag
    }
    private func open(_ bytes: Data, key: Data, h: Data) throws -> Data {
        guard bytes.count >= 16 else { throw CryptoKitError.authenticationFailure }
        let split = bytes.count - 16
        let box = try ChaChaPoly.SealedBox(nonce: WireGuardOutboundHandler.makeNonce(counter: 0), ciphertext: bytes.prefix(split), tag: bytes.suffix(16))
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: h)
    }
}

@Suite("WireGuard UDP live session")
struct WireGuardUDPTransportIntegrationTests {
    @Test func endpointParsingHandlesIPv4AndIPv6() {
        #expect(WireGuardUDPTransport.parseEndpoint("127.0.0.1:51820")?.port == 51820)
        #expect(WireGuardUDPTransport.parseEndpoint("[::1]:51820")?.port == 51820)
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
            _ = try await ProxyConnectionFactory(node: node).connect(
                on: group.next(), target: ProxyTarget(host: "example.com", port: 80)
            ).get()
            Issue.record("WireGuard must not be dialled as a TCP stream")
        } catch let error as ProxyConnectionError {
            guard case .wireGuardRequiresPacketTunnel = error else { Issue.record("unexpected error: \(error)"); return }
        }
    }

    @Test func handshakeThenType4RoundTripOverRealUDPSocket() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }
        let loop = group.next()
        let client = Curve25519.KeyAgreement.PrivateKey()
        let peer = Curve25519.KeyAgreement.PrivateKey()
        let peerState = WGBox(WGPeerState())
        let server = try await DatagramBootstrap(group: group)
            .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .channelInitializer { channel in channel.pipeline.addHandler(StandardWGPeer(staticPrivate: peer, state: peerState)) }
            .bind(host: "127.0.0.1", port: 0).get()
        defer { server.close(promise: nil) }
        guard let port = server.localAddress?.port else { Issue.record("missing peer port"); return }
        let transport = try WireGuardUDPTransport(
            group: group,
            privateKeyBase64: client.rawRepresentation.base64EncodedString(),
            peerPublicKeyBase64: peer.publicKey.rawRepresentation.base64EncodedString(),
            endpoint: "127.0.0.1:\(port)", keepaliveSeconds: 60
        )
        defer { transport.stop() }
        let collector = WGCollector()
        do {
            try await wgWithTimeout(transport.start { collector.append($0) })
        } catch {
            let snapshot = peerState.withValue { $0 }
            Issue.record("handshake failed: \(error); initiation=\(snapshot.gotInitiation), transport=\(snapshot.gotTransport), ready=\(transport.isReady)")
            return
        }
        #expect(transport.isReady)
        let payload = Data("wg-inner-packet".utf8)
        let response = collector.wait(1, on: loop)
        transport.sendPacket(payload)
        do {
            let received = try await wgWithTimeout(response)
            #expect(received.first == payload)
        } catch {
            let snapshot = peerState.withValue { $0 }
            Issue.record("Type-4 wait failed: \(error); peer transport=\(snapshot.gotTransport), decrypted=\(snapshot.received.count), sent=\(transport.packetsSent), received=\(transport.packetsReceived)")
            return
        }
        let snapshot = peerState.withValue { $0 }
        #expect(snapshot.gotInitiation)
        #expect(snapshot.gotTransport)
        #expect(snapshot.received.contains(payload))
    }
}
