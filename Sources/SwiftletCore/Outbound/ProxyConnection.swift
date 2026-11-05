@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import NIOSSL
import Foundation

/// A destination requested by a local proxy client.
public struct ProxyTarget: Sendable, Equatable {
    public let host: String
    public let port: UInt16

    public init(host: String, port: UInt16) {
        self.host = host
        self.port = port
    }
}

public enum ProxyConnectionError: Error, Sendable, CustomStringConvertible {
    case unsupportedNode(String)
    case invalidCipher(String)
    case blocked(String)
    case unsupportedTransport(String)
    /// The node needs a QUIC stack that this package does not ship.
    case quicTransportUnavailable(String)
    /// The node needs a real UDP datagram channel in the live connector.
    case udpTransportNotWired(String)
    /// A configured transport (ws / grpc / ...) has no live pipeline yet.
    case transportNotSupported(node: String, transport: String)
    /// The protocol's cipher layer exists but is not connected to a socket.
    case cipherLayerNotWired(String)
    /// WireGuard is an L3 packet tunnel and cannot serve a per-session TCP
    /// SOCKS / HTTP CONNECT dial.
    case wireGuardRequiresPacketTunnel(String)

    public var description: String {
        switch self {
        case .unsupportedNode(let label):
            return "Outbound node is not wired into the live connector: \(label)"
        case .invalidCipher(let cipher):
            return "Unsupported Shadowsocks cipher: \(cipher)"
        case .blocked(let host):
            return "Routing policy blocked destination \(host)"
        case .unsupportedTransport(let label):
            return "Outbound node requires a transport-specific connector: \(label)"
        case .quicTransportUnavailable(let label):
            return "\(label) requires a QUIC transport; only frame codecs are available in this package"
        case .udpTransportNotWired(let label):
            return "\(label) requires a UDP datagram transport; no live UDP channel is wired for TCP sessions"
        case .transportNotSupported(let node, let transport):
            return "\(node) transport '\(transport)' has no live pipeline (TCP is supported)"
        case .cipherLayerNotWired(let label):
            return "\(label) cipher layer is not connected to the live pipeline"
        case .wireGuardRequiresPacketTunnel(let label):
            return "\(label) is an L3 packet tunnel; configure it on SwiftletTunnelProvider.wireGuardNode instead of a per-session TCP connector"
        }
    }
}

/// Builds an upstream channel for a local proxy session.
///
/// The returned channel is already in raw streaming mode.  Protocol handlers
/// are installed before the socket becomes active, so their lifecycle hooks
/// are not skipped.
public final class ProxyConnectionFactory: @unchecked Sendable {
    private let node: ProxyNodeConfiguration?
    /// Injectable QUIC transport.  Production uses `NetworkQUICTransport`
    /// (Network.framework); tests can supply a deterministic in-process one.
    private let quicTransport: (any QUICTransport)?

    public init(
        node: ProxyNodeConfiguration? = nil,
        quicTransport: (any QUICTransport)? = nil
    ) {
        self.node = node
        self.quicTransport = quicTransport
    }

    public func connect(
        on eventLoop: EventLoop,
        target: ProxyTarget
    ) -> EventLoopFuture<Channel> {
        guard let node else {
            return connectDirect(on: eventLoop, target: target)
        }

        switch node {
        case .shadowsocks(
            let host, let port, let cipherName, let password,
            let obfsMode, let obfsHost
        ):
            guard let cipherType = ShadowsocksCipherType(rawValue: cipherName) else {
                return eventLoop.makeFailedFuture(
                    ProxyConnectionError.invalidCipher(cipherName)
                )
            }

            let cipher = ShadowsocksCipher(type: cipherType, password: password)
            let address = encodeShadowsocksAddress(target)

            // Simple-Obfs sits closest to the socket: it prepends the
            // masquerade header to the first encrypted Shadowsocks write
            // and strips the peer's dummy response before AEAD decoding.
            let obfs: ObfsMode? = {
                guard let mode = obfsMode?.lowercased() else { return nil }
                let host = obfsHost ?? host
                switch mode {
                case "http":        return .http(host: host)
                case "tls":         return .tls(host: host)
                default:            return nil
                }
            }()

            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(10))
                .channelInitializer { channel in
                    let base: EventLoopFuture<Void>
                    if let obfs {
                        base = channel.pipeline.addHandler(
                            SimpleObfsHandler(mode: obfs)
                        )
                    } else {
                        base = channel.eventLoop.makeSucceededVoidFuture()
                    }
                    return base.flatMap {
                        channel.pipeline.addHandler(
                            ShadowsocksOutboundHandler(cipher: cipher)
                        )
                    }
                }

            return bootstrap.connect(host: host, port: Int(port)).flatMap { channel in
                var buffer = channel.allocator.buffer(capacity: address.count)
                buffer.writeBytes(address)
                return channel.writeAndFlush(buffer).map { channel }
            }

        case .trojan(
            let host, let port, let password, let transport, let sni,
            _, _, _, _, _
        ) where transport.lowercased() == "tcp":
            return connectTLS(
                on: eventLoop,
                host: host,
                port: port,
                serverName: sni ?? host,
                protocolHandler: TrojanOutboundHandler(
                    password: password,
                    address: target.host,
                    port: target.port
                )
            )

        case .vmess(
            let host, let port, let uuid, _, let transport, let tlsEnabled,
            let sni, _, _, _, _
        ) where transport.lowercased() == "tcp":
            guard let uuid = UUID(uuidString: uuid) else {
                return eventLoop.makeFailedFuture(
                    ProxyConnectionError.unsupportedNode("VMess UUID")
                )
            }
            let handler = VMessOutboundHandler(
                uuid: uuid,
                address: target.host,
                port: target.port
            )
            if tlsEnabled {
                return connectTLS(
                    on: eventLoop,
                    host: host,
                    port: port,
                    serverName: sni ?? host,
                    protocolHandler: handler
                )
            }
            return connectPlain(
                on: eventLoop,
                host: host,
                port: port,
                protocolHandler: handler
            )

        case .vless(
            let host, let port, let uuid, _, _, let sni, let pbk,
            let transport, _, _, _, _, _, _, _
        ) where transport.lowercased() == "tcp":
            guard let uuid = UUID(uuidString: uuid),
                  let publicKey = pbk,
                  let authKey = Data(base64Encoded: publicKey)
            else {
                return eventLoop.makeFailedFuture(
                    ProxyConnectionError.unsupportedNode("VLESS UUID/REALITY key")
                )
            }
            let config = VLESSConfiguration(
                uuid: uuid,
                realityAuthKey: authKey,
                serverName: sni ?? host,
                destinationAddress: target.host,
                destinationPort: target.port
            )
            return connectPlain(
                on: eventLoop,
                host: host,
                port: port,
                protocolHandler: VLESSOutboundHandler(config: config)
            )

        case .snell(let host, let port, let psk, _):
            return connectPlain(
                on: eventLoop,
                host: host,
                port: port,
                protocolHandler: SnellOutboundHandler(
                    host: target.host,
                    port: target.port,
                    psk: psk
                )
            )

        case .hysteria2(
            let host, let port, let password, _, _, let sni, let insecure
        ):
            let transport = quicTransport ?? NetworkQUICTransport()
            let endpoint = QUICEndpoint(
                host: host,
                port: port,
                serverName: sni ?? host,
                alpn: [QUICALPN.hysteria2],
                isDatagram: true,
                allowInsecure: insecure
            )
            let handler = Hysteria2QUICStreamHandler(
                password: password,
                target: target
            )
            return QUICStreamBridge(transport: transport)
                .connect(on: eventLoop, endpoint: endpoint) { channel in
                    channel.pipeline.addHandler(handler)
                }

        case .tuic(
            let host, let port, let uuidString, _, _, let sni,
            let alpnRaw, let insecure
        ):
            guard let uuid = UUID(uuidString: uuidString) else {
                return eventLoop.makeFailedFuture(
                    ProxyConnectionError.unsupportedNode("TUIC UUID")
                )
            }
            var alpn = alpnRaw?
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty } ?? []
            if alpn.isEmpty { alpn = [QUICALPN.tuic] }

            let transport = quicTransport ?? NetworkQUICTransport()
            let endpoint = QUICEndpoint(
                host: host,
                port: port,
                serverName: sni ?? host,
                alpn: alpn,
                isDatagram: false,
                allowInsecure: insecure
            )
            let handler = TUICQUICStreamHandler(uuid: uuid, target: target)
            return QUICStreamBridge(transport: transport)
                .connect(on: eventLoop, endpoint: endpoint) { channel in
                    channel.pipeline.addHandler(handler)
                }

        case .wireguard:
            // WireGuard has been wired into SwiftletTunnelProvider at the raw
            // IP-packet level (Type-1/Type-2 handshake + Type-4 transport).
            // It cannot be dialled as a per-session TCP stream.
            return eventLoop.makeFailedFuture(
                ProxyConnectionError.wireGuardRequiresPacketTunnel(node.label)
            )

        case .shadowsocksr(
            let host, let port, let cipherName, let password,
            let protocolMode, let protocolParam, let obfsMode, let obfsParam
        ):
            // The full SSR chain is now wired: the stream cipher layer sits
            // closest to the relay, then the protocol plugin, then obfs at
            // the socket boundary.  Writes therefore flow
            // encrypt -> protocol header -> obfs -> socket.
            let address = encodeShadowsocksAddress(target)
            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(10))
                .channelInitializer { channel in
                    let result: EventLoopFuture<Void>
                    do {
                        let cipher = try SSRStreamCipherHandler(
                            cipher: cipherName, password: password
                        )
                        result = channel.pipeline
                            .addHandler(SSRObfsPluginHandler(
                                obfsMode: obfsMode, obfsParam: obfsParam
                            ))
                            .flatMap {
                                channel.pipeline.addHandler(
                                    SSRProtocolPluginHandler(
                                        protocolMode: protocolMode,
                                        protocolParam: protocolParam,
                                        password: password
                                    )
                                )
                            }
                            .flatMap {
                                channel.pipeline.addHandler(cipher)
                            }
                    } catch {
                        result = channel.eventLoop.makeFailedFuture(error)
                    }
                    return result
                }

            return bootstrap.connect(host: host, port: Int(port)).flatMap { channel in
                var buffer = channel.allocator.buffer(capacity: address.count)
                buffer.writeBytes(address)
                return channel.writeAndFlush(buffer).map { channel }
            }

        case .trojan, .vmess, .vless:
            return eventLoop.makeFailedFuture(
                ProxyConnectionError.transportNotSupported(
                    node: node.label, transport: "non-TCP"
                )
            )
        }
    }

    private func connectPlain<H: ChannelHandler>(
            on eventLoop: EventLoop,
            host: String,
            port: UInt16,
            protocolHandler: H
        ) -> EventLoopFuture<Channel> where H: Sendable {
            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(10))
                .channelInitializer { channel in
                    channel.pipeline.addHandler(protocolHandler)
                }
            return bootstrap.connect(host: host, port: Int(port))
        }

    private func connectTLS<H: ChannelHandler>(
            on eventLoop: EventLoop,
            host: String,
            port: UInt16,
            serverName: String,
            protocolHandler: H
        ) -> EventLoopFuture<Channel> where H: Sendable {
            do {
                let context = try NIOSSLContext(
                    configuration: TLSConfiguration.makeClientConfiguration()
                )
                let bootstrap = ClientBootstrap(group: eventLoop)
                    .connectTimeout(.seconds(10))
                    .channelInitializer { channel in
                        do {
                            let tls = try NIOSSLClientHandler(
                                context: context,
                                serverHostname: serverName
                            )
                            return channel.pipeline.addHandler(tls).flatMap {
                                channel.pipeline.addHandler(protocolHandler)
                            }
                        } catch {
                            return channel.eventLoop.makeFailedFuture(error)
                        }
                    }
                return bootstrap.connect(host: host, port: Int(port))
            } catch {
                return eventLoop.makeFailedFuture(error)
            }
        }

    private func connectDirect(
        on eventLoop: EventLoop,
        target: ProxyTarget
    ) -> EventLoopFuture<Channel> {
        let bootstrap = ClientBootstrap(group: eventLoop)
            .connectTimeout(.seconds(10))
        return bootstrap.connect(host: target.host, port: Int(target.port))
    }

    private func encodeShadowsocksAddress(_ target: ProxyTarget) -> [UInt8] {
        var result: [UInt8] = []
        if let address = try? CIDRParser.parseIPv4Address(target.host) {
            result.append(0x01)
            result.append(UInt8((address >> 24) & 0xFF))
            result.append(UInt8((address >> 16) & 0xFF))
            result.append(UInt8((address >> 8) & 0xFF))
            result.append(UInt8(address & 0xFF))
        } else {
            let name = Array(target.host.utf8)
            result.append(0x03)
            result.append(UInt8(min(name.count, 255)))
            result.append(contentsOf: name.prefix(255))
        }
        result.append(UInt8(target.port >> 8))
        result.append(UInt8(target.port & 0xFF))
        return result
    }
}
