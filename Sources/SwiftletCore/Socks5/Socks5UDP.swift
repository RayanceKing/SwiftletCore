//===----------------------------------------------------------------------===//
//
//  Socks5UDP.swift
//  SwiftletCore — SOCKS5 UDP ASSOCIATE datagram codec + relay (RFC 1928 §7)
//
//  A SOCKS5 UDP request/response carries the following header in front of the
//  application payload:
//
//  ```
//  +----+------+-------+------+----------+----------+----------+
//  |RSV | FRAG | ATYP  | DST.ADDR | DST.PORT |   DATA   |
//  +----+------+-------+------+----------+----------+----------+
//  | 2  |  1   |   1   | Variable |    2     | Variable |
//  +----+------+-------+------+----------+----------+----------+
//  ```
//
//  This file provides a pure codec for that header plus a SwiftNIO
//  `ChannelInboundHandler` that drives a real `DatagramChannel` relay.
//
//===----------------------------------------------------------------------===//

import Foundation
@preconcurrency import NIOCore

// MARK: - Errors

/// Errors raised while parsing a SOCKS5 UDP datagram.
public enum Socks5UDPError: Error, Sendable, Equatable {
    /// The datagram ended before the fixed or variable-length header completed.
    case datagramTooShort
    /// The 2-byte RSV field was not `0x0000`.
    case invalidReserved(UInt16)
    /// FRAG was non-zero (fragmentation is not supported and is rejected).
    case fragmentationNotSupported(UInt8)
    /// The ATYP byte did not map to a known address type.
    case invalidAddressType(UInt8)
    /// A domain-name length byte was 0 or the name was not valid UTF-8.
    case invalidDomainLength(Int)
    /// The domain-name bytes could not be decoded as UTF-8.
    case invalidDomainEncoding
}

// MARK: - Parsed datagram

/// A parsed SOCKS5 UDP datagram.
public struct Socks5UDPDatagram: Sendable, Equatable {
    /// The FRAG field. `decode(_:)` rejects any non-zero value; this property
    /// exists so `encode(_:)` can emit arbitrary headers in unit tests.
    public let frag: UInt8
    /// Destination (client → target) or source (target → client) address.
    public let target: Socks5Target
    /// Application payload following the header.
    public let payload: Data

    public init(frag: UInt8 = 0, target: Socks5Target, payload: Data) {
        self.frag = frag
        self.target = target
        self.payload = payload
    }
}

// MARK: - Codec

/// Stateless encoder / decoder for the SOCKS5 UDP request header.
public enum Socks5UDPCodec {

    // MARK: Decoding

    /// Decodes a datagram from `Data`.
    public static func decode(_ data: Data) throws -> Socks5UDPDatagram {
        var buffer = ByteBuffer(bytes: [UInt8](data))
        return try decode(&buffer)
    }

    /// Decodes a datagram, consuming exactly the header bytes from `buffer`
    /// and returning the remaining bytes as the payload.
    public static func decode(_ buffer: inout ByteBuffer) throws -> Socks5UDPDatagram {
        // RSV(2) + FRAG(1) + ATYP(1) at minimum.
        guard buffer.readableBytes >= 4 else {
            throw Socks5UDPError.datagramTooShort
        }

        let reserved: UInt16 = buffer.readInteger()!      // network byte order
        guard reserved == 0 else {
            throw Socks5UDPError.invalidReserved(reserved)
        }
        let frag: UInt8 = buffer.readInteger()!
        let atypRaw: UInt8 = buffer.readInteger()!
        guard let atyp = Socks5AddressType(rawValue: atypRaw) else {
            throw Socks5UDPError.invalidAddressType(atypRaw)
        }
        // RFC 1928: FRAG other than 0x00 is unsupported — reject the datagram.
        guard frag == 0 else {
            throw Socks5UDPError.fragmentationNotSupported(frag)
        }

        let target: Socks5Target
        switch atyp {
        case .ipv4:
            guard buffer.readableBytes >= 6 else {
                throw Socks5UDPError.datagramTooShort
            }
            let octets = buffer.readBytes(length: 4)!
            let port = buffer.readInteger(as: UInt16.self)!
            target = .ipv4(
                address: octets.map(String.init).joined(separator: "."),
                port: Int(port)
            )

        case .domainName:
            guard let length: UInt8 = buffer.getInteger(at: buffer.readerIndex) else {
                throw Socks5UDPError.datagramTooShort
            }
            guard (1 ... 255).contains(length) else {
                throw Socks5UDPError.invalidDomainLength(Int(length))
            }
            let totalNeeded = 1 + Int(length) + 2
            guard buffer.readableBytes >= totalNeeded else {
                throw Socks5UDPError.datagramTooShort
            }
            buffer.moveReaderIndex(forwardBy: 1)             // length byte
            let nameBytes = buffer.readBytes(length: Int(length))!
            guard let name = String(bytes: nameBytes, encoding: .utf8) else {
                throw Socks5UDPError.invalidDomainEncoding
            }
            let port = buffer.readInteger(as: UInt16.self)!
            target = .domain(name: name, port: Int(port))

        case .ipv6:
            guard buffer.readableBytes >= 18 else {
                throw Socks5UDPError.datagramTooShort
            }
            let bytes = buffer.readBytes(length: 16)!
            let port = buffer.readInteger(as: UInt16.self)!
            target = .ipv6(
                address: Socks5AddressEncoder.formatIPv6(bytes),
                port: Int(port)
            )
        }

        let payloadBytes = buffer.readBytes(length: buffer.readableBytes) ?? []
        return Socks5UDPDatagram(frag: frag, target: target, payload: Data(payloadBytes))
    }

    // MARK: Encoding

    /// Encodes a datagram into a fresh `Data` value.
    public static func encode(_ datagram: Socks5UDPDatagram) -> Data {
        var buffer = ByteBuffer()
        encode(datagram, into: &buffer)
        return Data([UInt8](buffer.readableBytesView))
    }

    /// Encodes a datagram by appending the header + payload to `out`.
    public static func encode(_ datagram: Socks5UDPDatagram, into out: inout ByteBuffer) {
        out.writeInteger(UInt16(0), as: UInt16.self)         // RSV
        out.writeInteger(datagram.frag, as: UInt8.self)      // FRAG
        Socks5AddressEncoder.encode(target: datagram.target, into: &out)
        out.writeBytes([UInt8](datagram.payload))
    }

    /// Convenience: encode a target + payload with `FRAG = 0`.
    public static func encode(target: Socks5Target, payload: Data) -> Data {
        encode(Socks5UDPDatagram(target: target, payload: payload))
    }

    // MARK: Address conversion helpers

    /// Resolves a `Socks5Target` into a `SocketAddress` suitable for
    /// `sendto`. IP literals are parsed without DNS; hostnames fall back to
    /// the platform resolver.
    public static func socketAddress(for target: Socks5Target) -> SocketAddress? {
        let host: String
        let port: Int
        switch target {
        case .ipv4(let address, let p): host = address; port = p
        case .ipv6(let address, let p): host = address; port = p
        case .domain(let name, let p): host = name; port = p
        }
        if let literal = try? SocketAddress(ipAddress: host, port: port) {
            return literal
        }
        return try? SocketAddress.makeAddressResolvingHost(host, port: port)
    }

    /// Converts a `SocketAddress` (the source of a target's reply) into a
    /// `Socks5Target` so it can be written back into a UDP response header.
    public static func target(from address: SocketAddress) -> Socks5Target? {
        guard let ip = address.ipAddress, let port = address.port else {
            return nil
        }
        switch address.protocol {
        case .inet:
            return .ipv4(address: ip, port: port)
        case .inet6:
            return .ipv6(address: ip, port: port)
        default:
            return nil
        }
    }
}

// MARK: - Box helper

/// A tiny lock-protected box used to share state between the SOCKS5 handler
/// and the @Sendable bootstrap callbacks. All mutation goes through
/// `withValue(_:)`, which keeps `NSLock` out of async contexts.
final class Socks5StateBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

// MARK: - UDP relay handler

/// Drives a single `DatagramChannel` that acts as the SOCKS5 UDP relay.
///
/// The first valid SOCKS5-encapsulated datagram received establishes the
/// client's UDP address. Subsequent datagrams from that address are decapsulated
/// and forwarded to their destination; datagrams from any other address are
/// treated as target replies and are encapsulated back to the client.
final class Socks5UDPRelayHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>
    typealias OutboundOut = AddressedEnvelope<ByteBuffer>

    /// The client UDP address, learned from the first encapsulated datagram.
    private var clientAddress: SocketAddress?

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        let source = envelope.remoteAddress
        var inbound = envelope.data

        if let client = clientAddress {
            if source == client {
                forwardFromClient(&inbound, context: context)
            } else {
                sendReplyToClient(source: source, payload: &inbound, client: client, context: context)
            }
            return
        }

        // No client address yet: the very first packet must be a valid,
        // unfragmented SOCKS5 request from the client.
        guard let datagram = try? Socks5UDPCodec.decode(&inbound), datagram.frag == 0 else {
            return
        }
        clientAddress = source
        forward(datagram: datagram, context: context)
    }

    private func forwardFromClient(
        _ inbound: inout ByteBuffer,
        context: ChannelHandlerContext
    ) {
        guard let datagram = try? Socks5UDPCodec.decode(&inbound), datagram.frag == 0 else {
            return   // FRAG != 0 or malformed → drop
        }
        forward(datagram: datagram, context: context)
    }

    private func forward(
        datagram: Socks5UDPDatagram,
        context: ChannelHandlerContext
    ) {
        guard let address = Socks5UDPCodec.socketAddress(for: datagram.target) else {
            return
        }
        var payload = context.channel.allocator.buffer(capacity: datagram.payload.count)
        payload.writeBytes([UInt8](datagram.payload))
        let out = AddressedEnvelope<ByteBuffer>(remoteAddress: address, data: payload)
        context.writeAndFlush(wrapOutboundOut(out), promise: nil)
    }

    private func sendReplyToClient(
        source: SocketAddress,
        payload: inout ByteBuffer,
        client: SocketAddress,
        context: ChannelHandlerContext
    ) {
        guard let sourceTarget = Socks5UDPCodec.target(from: source) else {
            return
        }
        let body = Data(payload.readBytes(length: payload.readableBytes) ?? [])
        let response = Socks5UDPCodec.encode(target: sourceTarget, payload: body)
        var out = context.channel.allocator.buffer(capacity: response.count)
        out.writeBytes([UInt8](response))
        let envelope = AddressedEnvelope<ByteBuffer>(remoteAddress: client, data: out)
        context.writeAndFlush(wrapOutboundOut(envelope), promise: nil)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }
}
