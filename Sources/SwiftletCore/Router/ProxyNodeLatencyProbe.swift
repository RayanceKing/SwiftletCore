//===----------------------------------------------------------------------===//
//
//  ProxyNodeLatencyProbe.swift
//  SwiftletCore — Real Proxy-Node Latency Measurement
//
//  Supplies `ProxyGroup` with a genuine latency probe.  The probe dials
//  the test URL *through* the candidate node using the same
//  `ProxyConnectionFactory` that carries production traffic, sends an
//  HTTP HEAD request and measures the time until the first response byte.
//
//  This replaces the previous `Int.random(in: 10...300)` placeholder:
//  url-test / fallback groups now make decisions from real network data,
//  and unmeasurable candidates are reported as unreachable (`Int.max`).
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import Foundation

// MARK: - Probe Errors

public enum ProxyNodeProbeError: Error, Sendable {
    case timeout
    case missingHost
}

// MARK: - First Byte Handler

/// Completes a promise as soon as the first decoded byte arrives.
private final class ProbeFirstByteHandler: ChannelInboundHandler,
                                            @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let promise: EventLoopPromise<Void>
    private var fired = false

    init(promise: EventLoopPromise<Void>) {
        self.promise = promise
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !fired else { return }
        fired = true
        promise.succeed(())
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        guard !fired else { return }
        fired = true
        promise.fail(error)
    }
}

// MARK: - Probe Factory

public enum ProxyNodeLatencyProbe {

    /// Builds a probe bound to an event-loop group and a name → node map.
    ///
    /// - Parameters:
    ///   - group: Event loop used for the dial and the HTTP HEAD exchange.
    ///   - namedNodes: Candidate node names resolved to configurations.
    ///   - timeoutSeconds: Per-probe timeout; failures return `Int.max`.
    public static func make(
        group: EventLoopGroup,
        namedNodes: [String: ProxyNodeConfiguration],
        timeoutSeconds: Int64 = 3
    ) -> ProxyNodeProbe {
        { candidate, url in
            guard let node = namedNodes[candidate],
                  let host = url.host,
                  !host.isEmpty
            else { return Int.max }

            let schemeIsHTTPS = url.scheme?.lowercased() == "https"
            let port = UInt16(url.port ?? (schemeIsHTTPS ? 443 : 80))
            let target = ProxyTarget(host: host, port: port)
            let loop = group.next()
            let started = Date()

            do {
                let channel = try await ProxyConnectionFactory(node: node)
                    .connect(on: loop, target: target)
                    .get()
                defer { channel.close(mode: .all, promise: nil) }

                let promise = loop.makePromise(of: Void.self)
                let timeout = loop.scheduleTask(in: .seconds(timeoutSeconds)) {
                    promise.fail(ProxyNodeProbeError.timeout)
                }

                try await channel.pipeline.addHandler(
                    ProbeFirstByteHandler(promise: promise)
                ).get()

                let path = url.path.isEmpty ? "/" : url.path
                var request = channel.allocator.buffer(capacity: 256)
                request.writeString(
                    "HEAD \(path) HTTP/1.1\r\n" +
                    "Host: \(host)\r\n" +
                    "Connection: close\r\n\r\n"
                )
                channel.writeAndFlush(request, promise: nil)

                try await promise.futureResult.get()
                timeout.cancel()

                let elapsed = Date().timeIntervalSince(started) * 1000
                return max(1, Int(elapsed.rounded()))
            } catch {
                return Int.max
            }
        }
    }
}
