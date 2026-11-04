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

    public init(node: ProxyNodeConfiguration? = nil) {
        self.node = node
    }

    public func connect(
        on eventLoop: EventLoop,
        target: ProxyTarget
    ) -> EventLoopFuture<Channel> {
        guard let node else {
            return connectDirect(on: eventLoop, target: target)
        }

        switch node {
        case .shadowsocks(let host, let port, let cipherName, let password, let obfsMode, _)
            where obfsMode == nil:
            guard let cipherType = ShadowsocksCipherType(rawValue: cipherName) else {
                return eventLoop.makeFailedFuture(
                    ProxyConnectionError.invalidCipher(cipherName)
                )
            }

            let cipher = ShadowsocksCipher(type: cipherType, password: password)
            let address = encodeShadowsocksAddress(target)
            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(10))
                .channelInitializer { channel in
                    channel.pipeline.addHandler(
                        ShadowsocksOutboundHandler(cipher: cipher)
                    )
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

        case .hysteria2, .tuic, .wireguard:
            return eventLoop.makeFailedFuture(
                ProxyConnectionError.unsupportedTransport(node.label)
            )

        case .trojan, .vmess, .vless:
            return eventLoop.makeFailedFuture(
                ProxyConnectionError.unsupportedTransport(node.label)
            )

        default:
            return eventLoop.makeFailedFuture(
                ProxyConnectionError.unsupportedNode(node.label)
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
