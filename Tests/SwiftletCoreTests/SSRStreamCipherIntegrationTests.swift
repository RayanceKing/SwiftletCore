import Foundation
import NIOCore
import NIOPosix
import Testing
@testable import SwiftletCore

// MARK: - Helpers

private enum SSRTestTimeout: Error { case expired }

private func ssrWithTimeout<T: Sendable>(
    _ future: EventLoopFuture<T>,
    seconds: Int64 = 5
) async throws -> T {
    let promise = future.eventLoop.makePromise(of: T.self)
    let timeout = future.eventLoop.scheduleTask(in: .seconds(seconds)) {
        promise.fail(SSRTestTimeout.expired)
    }
    future.whenComplete { result in
        timeout.cancel()
        promise.completeWith(result)
    }
    return try await promise.futureResult.get()
}

private final class SSRLockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

private struct SSRCollectorState {
    var data = Data()
    var waiters: [(count: Int, promise: EventLoopPromise<Data>)] = []
}

private final class SSRByteCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    private let box = SSRLockedBox(SSRCollectorState())

    func waitForTotal(_ count: Int, on loop: EventLoop) -> EventLoopFuture<Data> {
        let promise = loop.makePromise(of: Data.self)
        box.withValue { state in
            if state.data.count >= count {
                promise.succeed(state.data)
            } else {
                state.waiters.append((count, promise))
            }
        }
        return promise.futureResult
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        let bytes = buffer.getBytes(
            at: buffer.readerIndex, length: buffer.readableBytes
        ) ?? []
        box.withValue { state in
            state.data.append(contentsOf: bytes)
            state.waiters.removeAll { waiter in
                guard state.data.count >= waiter.count else { return false }
                waiter.promise.succeed(state.data)
                return true
            }
        }
    }
}

// MARK: - Test SSR peer (real TCP server)

/// A minimal but genuine SSR peer: it consumes the client's cleartext IV,
/// derives the same MD5 key, decrypts the SOCKS address header + payload,
/// then re-encrypts the payload with its own IV.
private final class SSRTestServerHandler: ChannelDuplexHandler,
                                           @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let cipherType: SSRStreamCipherType
    private let password: String
    private let serverIV: [UInt8]

    private var engine: SSRStreamCipherEngine?
    private var inbound = ByteBuffer()
    private var plaintext = ByteBuffer()
    private var clientIVConsumed = false
    private var addressConsumed = false
    private var ivSent = false

    init(cipherType: SSRStreamCipherType, password: String, serverIV: [UInt8]) {
        self.cipherType = cipherType
        self.password = password
        self.serverIV = serverIV
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = unwrapInboundIn(data)
        inbound.writeBuffer(&buffer)

        if !clientIVConsumed {
            guard inbound.readableBytes >= cipherType.ivLength else { return }
            guard let iv = inbound.readBytes(length: cipherType.ivLength) else { return }
            do {
                let newEngine = try SSRStreamCipherEngine(
                    type: cipherType, password: password
                )
                try newEngine.startInbound(iv: iv)
                try newEngine.startOutbound(iv: serverIV)
                engine = newEngine
                clientIVConsumed = true
            } catch {
                context.close(promise: nil)
                return
            }
        }

        guard inbound.readableBytes > 0,
              let cipherBytes = inbound.readBytes(length: inbound.readableBytes),
              let engine
        else {
            inbound.discardReadBytes()
            return
        }
        inbound.discardReadBytes()

        do {
            let plain = try engine.decrypt(Data(cipherBytes))
            plaintext.writeBytes(plain)
            try drainAddress()
            guard addressConsumed, plaintext.readableBytes > 0,
                  let echoBytes = plaintext.readBytes(length: plaintext.readableBytes)
            else {
                plaintext.discardReadBytes()
                return
            }
            plaintext.discardReadBytes()
            let cipher = try engine.encrypt(Data(echoBytes))
            var out = context.channel.allocator.buffer(
                capacity: (ivSent ? 0 : serverIV.count) + cipher.count
            )
            if !ivSent {
                out.writeBytes(serverIV)
                ivSent = true
            }
            out.writeBytes(cipher)
            context.writeAndFlush(wrapOutboundOut(out), promise: nil)
        } catch {
            context.close(promise: nil)
        }
    }

    /// Drops the Shadowsocks `[ATYP][addr][port]` header before echoing.
    private func drainAddress() throws {
        guard !addressConsumed else { return }
        guard let atyp: UInt8 = plaintext.getInteger(at: plaintext.readerIndex)
        else { return }
        let headerLength: Int
        switch atyp {
        case 0x01: headerLength = 1 + 4 + 2
        case 0x04: headerLength = 1 + 16 + 2
        case 0x03:
            guard let nameLength: UInt8 = plaintext.getInteger(
                at: plaintext.readerIndex + 1
            ) else { return }
            headerLength = 1 + 1 + Int(nameLength) + 2
        default: throw SSRStreamCipherError.unsupportedCipher("bad ATYP")
        }
        guard plaintext.readableBytes >= headerLength else { return }
        plaintext.moveReaderIndex(forwardBy: headerLength)
        addressConsumed = true
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}

// MARK: - Tests

@Suite("SSR stream cipher and live link")
struct SSRStreamCipherIntegrationTests {

    @Test func md5KeyDerivationMatchesEVPBytesToKey() {
        // OpenSSL EVP_BytesToKey(MD5) for password "password", 16 bytes:
        // D1 = MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99
        let key = SSRKeyDerivation.evpBytesToKey(password: "password", length: 16)
        #expect(
            key.map { String(format: "%02x", $0) }.joined()
                == "5f4dcc3b5aa765d61d8327deb882cf99"
        )
    }

    @Test func aesCFBMatchesNISTSP80038AVector() throws {
        // NIST SP 800-38A, CFB128-AES128 first block.
        let key = Array(Data([
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
            0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
        ]))
        let iv = Array(Data([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        ]))
        let plaintext = Data([
            0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96,
            0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A,
        ])
        let expected = Data([
            0x3B, 0x3F, 0xD9, 0x2E, 0xB7, 0x2D, 0xAD, 0x20,
            0x33, 0x34, 0x49, 0xF8, 0xE8, 0x3C, 0xFB, 0x4A,
        ])
        let engine = try SSRStreamCipherEngine(type: .aes128CFB, key: key)
        try engine.startOutbound(iv: iv)
        #expect(try engine.encrypt(plaintext) == expected)

        let peer = try SSRStreamCipherEngine(type: .aes128CFB, key: key)
        try peer.startInbound(iv: iv)
        #expect(try peer.decrypt(expected) == plaintext)
    }

    @Test func chaCha20BlockMatchesRFC7539Vector() {
        let key = (0 ..< 32).map(UInt8.init)
        let nonce: [UInt8] = [
            0x00, 0x00, 0x00, 0x09,
            0x00, 0x00, 0x00, 0x4A,
            0x00, 0x00, 0x00, 0x00,
        ]
        let block = SSRChaCha20.block(
            key: key, nonce: nonce, counter: 1, ietf: true
        )
        #expect(block.count == 64)
        #expect(
            Array(block.prefix(16)) == [
                0x10, 0xF1, 0xE7, 0xE4, 0xD1, 0x3B, 0x59, 0x15,
                0x50, 0x0F, 0xDD, 0x1F, 0xA3, 0x20, 0x71, 0xC4,
            ]
        )
    }

    @Test func everyCipherRoundTripsAcrossMultipleWrites() throws {
        let password = "ssr-roundtrip-secret"
        for type in SSRStreamCipherType.allCases {
            let client = try SSRStreamCipherEngine(type: type, password: password)
            let server = try SSRStreamCipherEngine(type: type, password: password)
            let clientIV = SSRKeyDerivation.generateIV(length: type.ivLength)
            let serverIV = SSRKeyDerivation.generateIV(length: type.ivLength)
            try client.startOutbound(iv: clientIV)
            try server.startInbound(iv: clientIV)
            try server.startOutbound(iv: serverIV)
            try client.startInbound(iv: serverIV)

            let chunks = [
                Data("first-chunk".utf8),
                Data("second-chunk-with-more-bytes-1234567890".utf8),
                Data("z".utf8),
            ]
            var ciphertexts: [Data] = []
            for chunk in chunks { ciphertexts.append(try client.encrypt(chunk)) }
            for (index, cipher) in ciphertexts.enumerated() {
                #expect(try server.decrypt(cipher) == chunks[index])
            }
            let reply = try server.encrypt(Data("reply".utf8))
            #expect(try client.decrypt(reply) == Data("reply".utf8))
        }
    }

    @Test func ssrNodeDialsOverRealSocketWithAESCFB() async throws {
        try await runLiveSSREcho(type: .aes256CFB)
    }

    @Test func ssrNodeDialsOverRealSocketWithChaCha20() async throws {
        try await runLiveSSREcho(type: .chacha20)
    }

    @Test func ssrNodeDialsOverRealSocketWithRC4MD5() async throws {
        try await runLiveSSREcho(type: .rc4MD5)
    }

    @Test func unknownSSRCipherFailsBeforeDialing() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }

        let node = ProxyNodeConfiguration.shadowsocksr(
            host: "127.0.0.1", port: 9,
            cipher: "made-up-cipher", password: "pw",
            protocolMode: "origin", protocolParam: nil,
            obfsMode: "plain", obfsParam: nil
        )
        let factory = ProxyConnectionFactory(node: node)
        do {
            _ = try await factory.connect(
                on: group.next(),
                target: ProxyTarget(host: "example.com", port: 80)
            ).get()
            Issue.record("unknown SSR cipher must fail")
        } catch {
            // SwiftNIO wraps channel-initializer errors in a
            // SingleConnectionFailure, so inspect the described chain.
            #expect(
                String(describing: error).contains("unsupportedCipher"),
                "unexpected error: \(error)"
            )
        }
    }

    // MARK: - Live link

    private func runLiveSSREcho(type: SSRStreamCipherType) async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { Task { try? await group.shutdownGracefully() } }
        let loop = group.next()
        let password = "ssr-live-secret"

        let serverIV = SSRKeyDerivation.generateIV(length: type.ivLength)
        let server = try await ServerBootstrap(group: group)
            .serverChannelOption(
                ChannelOptions.socketOption(.so_reuseaddr), value: 1
            )
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    SSRTestServerHandler(
                        cipherType: type,
                        password: password,
                        serverIV: serverIV
                    )
                )
            }
            .bind(host: "127.0.0.1", port: 0).get()
        defer { server.close(promise: nil) }
        guard let port = server.localAddress?.port else {
            Issue.record("server has no port")
            return
        }

        let node = ProxyNodeConfiguration.shadowsocksr(
            host: "127.0.0.1", port: UInt16(port),
            cipher: type.rawValue, password: password,
            protocolMode: "origin", protocolParam: nil,
            obfsMode: "plain", obfsParam: nil
        )
        let channel = try await ProxyConnectionFactory(node: node)
            .connect(on: loop, target: ProxyTarget(host: "example.com", port: 80))
            .get()

        let collector = SSRByteCollector()
        try await channel.pipeline.addHandler(collector).get()

        let payload = "ssr-\(type.rawValue)-over-real-tcp"
        var buffer = channel.allocator.buffer(capacity: payload.utf8.count)
        buffer.writeString(payload)
        let echo = collector.waitForTotal(payload.utf8.count, on: channel.eventLoop)
        try await channel.writeAndFlush(buffer).get()
        let received = try await ssrWithTimeout(echo)
        #expect(String(decoding: received, as: UTF8.self) == payload)

        try await channel.close().get()
    }
}
