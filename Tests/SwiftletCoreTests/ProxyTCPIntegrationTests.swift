import Testing
import NIOCore
import NIOPosix
@testable import SwiftletCore

private final class EchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        context.writeAndFlush(data, promise: nil)
    }
}

private final class ReadCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private var waiters = [EventLoopPromise<ByteBuffer>]()

    func next(on eventLoop: EventLoop) -> EventLoopFuture<ByteBuffer> {
        let promise = eventLoop.makePromise(of: ByteBuffer.self)
        waiters.append(promise)
        return promise.futureResult
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = unwrapInboundIn(data)
        guard !waiters.isEmpty else { return }
        waiters.removeFirst().succeed(buffer)
    }
}

private enum IntegrationTimeout: Error {
    case expired
}

@Suite("Proxy TCP integration")
struct ProxyTCPIntegrationTests {
    private func withTimeout<T: Sendable>(
        _ future: EventLoopFuture<T>,
        seconds: Int = 5
    ) async throws -> T {
        let promise = future.eventLoop.makePromise(of: T.self)
        let timeout = future.eventLoop.scheduleTask(in: .seconds(Int64(seconds))) {
            promise.fail(IntegrationTimeout.expired)
        }
        future.whenComplete { result in
            timeout.cancel()
            promise.completeWith(result)
        }
        return try await promise.futureResult.get()
    }

    @Test func socks5RelaysPayloadWhenRequestAndPayloadShareARead() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let origin = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(EchoHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let socks = Socks5Server(group: group)
        let listener = try await socks.start(host: "127.0.0.1", port: 0)
        let originPort = try #require(origin.localAddress?.port)
        let socksPort = try #require(listener.localAddress?.port)

        let collector = ReadCollector()
        let client = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.pipeline.addHandler(collector)
            }
            .connect(host: "127.0.0.1", port: socksPort)
            .get()
        let loop = client.eventLoop

        var greeting = client.allocator.buffer(capacity: 3)
        greeting.writeBytes([0x05, 0x01, 0x00])
        let greetingResponse = collector.next(on: loop)
        try await client.writeAndFlush(greeting).get()
        let method = try await withTimeout(greetingResponse)
        #expect(method.getBytes(at: method.readerIndex, length: 2) == [0x05, 0x00])

        var requestAndPayload = client.allocator.buffer(capacity: 32)
        requestAndPayload.writeBytes([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1])
        requestAndPayload.writeInteger(UInt16(originPort), as: UInt16.self)
        requestAndPayload.writeString("payload")
        let connectResponse = collector.next(on: loop)
        try await client.writeAndFlush(requestAndPayload).get()
        let response = try await withTimeout(connectResponse)
        #expect(response.getBytes(at: response.readerIndex, length: 2) == [0x05, 0x00])

        let payload = try await withTimeout(collector.next(on: loop))
        #expect(payload.getString(at: payload.readerIndex, length: payload.readableBytes) == "payload")

        try await client.close().get()
        try await socks.shutdown()
        try await origin.close().get()
        try await group.shutdownGracefully()
    }

    @Test func httpConnectRelaysPayloadWhenRequestAndPayloadShareARead() async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let origin = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(EchoHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let http = try await ServerBootstrap(group: group)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(HTTPInboundHandler())
            }
            .bind(host: "127.0.0.1", port: 0)
            .get()
        let originPort = try #require(origin.localAddress?.port)
        let httpPort = try #require(http.localAddress?.port)

        let collector = ReadCollector()
        let client = try await ClientBootstrap(group: group)
            .channelInitializer { channel in
                channel.pipeline.addHandler(collector)
            }
            .connect(host: "127.0.0.1", port: httpPort)
            .get()
        let loop = client.eventLoop

        var request = client.allocator.buffer(capacity: 128)
        request.writeString(
            "CONNECT 127.0.0.1:\(originPort) HTTP/1.1\r\n" +
            "Host: 127.0.0.1:\(originPort)\r\n\r\npayload"
        )
        let responseFuture = collector.next(on: loop)
        try await client.writeAndFlush(request).get()
        let response = try await withTimeout(responseFuture)
        #expect(response.getString(at: response.readerIndex, length: response.readableBytes) ==
            "HTTP/1.1 200 Connection Established\r\n\r\n")

        let payload = try await withTimeout(collector.next(on: loop))
        #expect(payload.getString(at: payload.readerIndex, length: payload.readableBytes) == "payload")

        try await client.close().get()
        try await http.close().get()
        try await origin.close().get()
        try await group.shutdownGracefully()
    }

}
