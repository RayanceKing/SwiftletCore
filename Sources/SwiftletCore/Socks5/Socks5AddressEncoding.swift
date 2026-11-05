//===----------------------------------------------------------------------===//
//
//  Socks5AddressEncoding.swift
//  SwiftletCore — SOCKS5 address wire encoding (RFC 1928 §4–§5)
//
//  Shared helpers for serialising `ATYP | ADDR | PORT` triplets.  They are
//  used both by the SOCKS5 reply encoder (`BND.ADDR`) and by the UDP
//  datagram codec (`DST.ADDR` / response source address).
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Encodes SOCKS5 address fields into the `ATYP | ADDR | PORT` wire format.
///
/// IPv4 / IPv6 literals are detected with `inet_pton` so the emitted ATYP
/// reflects the actual address family; anything else is emitted as a
/// domain name (ATYP `0x03`).
public enum Socks5AddressEncoder {

    /// Encodes a full request reply:
    /// `VER | REP | RSV | ATYP | BND.ADDR | BND.PORT`.
    public static func encodeResponse(
        reply: Socks5Reply,
        bindHost: String,
        bindPort: UInt16,
        into out: inout ByteBuffer
    ) {
        out.writeInteger(Socks5Constants.version, as: UInt8.self)
        out.writeInteger(reply.rawValue, as: UInt8.self)
        out.writeInteger(Socks5Constants.reserved, as: UInt8.self)
        encode(host: bindHost, port: bindPort, into: &out)
    }

    /// Encodes a host string (IPv4, IPv6, or domain) and port.
    ///
    /// Used for `BND.ADDR` where only a human-readable host is available.
    public static func encode(host: String, port: UInt16, into out: inout ByteBuffer) {
        if let bytes = ipv4Bytes(host) {
            out.writeInteger(Socks5AddressType.ipv4.rawValue, as: UInt8.self)
            out.writeBytes(bytes)
            out.writeInteger(port, as: UInt16.self)
        } else if let bytes = ipv6Bytes(host) {
            out.writeInteger(Socks5AddressType.ipv6.rawValue, as: UInt8.self)
            out.writeBytes(bytes)
            out.writeInteger(port, as: UInt16.self)
        } else {
            let name = Array(host.utf8)
            let length = min(max(name.count, 1), 255)
            out.writeInteger(Socks5AddressType.domainName.rawValue, as: UInt8.self)
            out.writeInteger(UInt8(length), as: UInt8.self)
            out.writeBytes(name.prefix(length))
            out.writeInteger(port, as: UInt16.self)
        }
    }

    /// Encodes a `Socks5Target` without re-inferring its address family.
    ///
    /// Used by the UDP datagram codec, where the ATYP is already explicit in
    /// the parsed message and must be preserved on the way back to the client.
    public static func encode(target: Socks5Target, into out: inout ByteBuffer) {
        switch target {
        case .ipv4(let address, let port):
            out.writeInteger(Socks5AddressType.ipv4.rawValue, as: UInt8.self)
            out.writeBytes(ipv4Bytes(address) ?? [0, 0, 0, 0])
            out.writeInteger(UInt16(port), as: UInt16.self)

        case .ipv6(let address, let port):
            out.writeInteger(Socks5AddressType.ipv6.rawValue, as: UInt8.self)
            out.writeBytes(ipv6Bytes(address) ?? [UInt8](repeating: 0, count: 16))
            out.writeInteger(UInt16(port), as: UInt16.self)

        case .domain(let name, let port):
            let utf8 = Array(name.utf8)
            let length = min(max(utf8.count, 1), 255)
            out.writeInteger(Socks5AddressType.domainName.rawValue, as: UInt8.self)
            out.writeInteger(UInt8(length), as: UInt8.self)
            out.writeBytes(utf8.prefix(length))
            out.writeInteger(UInt16(port), as: UInt16.self)
        }
    }

    // MARK: - Address parsing helpers

    /// Returns the 4 network-order bytes of an IPv4 literal, or `nil`.
    public static func ipv4Bytes(_ host: String) -> [UInt8]? {
        var address = in_addr()
        let result: Int32 = host.withCString { cString in
            withUnsafeMutablePointer(to: &address) { pointer in
                inet_pton(AF_INET, cString, UnsafeMutableRawPointer(pointer))
            }
        }
        guard result == 1 else { return nil }
        return withUnsafeBytes(of: address.s_addr) { Array($0) }
    }

    /// Returns the 16 network-order bytes of an IPv6 literal, or `nil`.
    public static func ipv6Bytes(_ host: String) -> [UInt8]? {
        var address = in6_addr()
        let result: Int32 = host.withCString { cString in
            withUnsafeMutablePointer(to: &address) { pointer in
                inet_pton(AF_INET6, cString, UnsafeMutableRawPointer(pointer))
            }
        }
        guard result == 1 else { return nil }
        return withUnsafeBytes(of: address) { Array($0.prefix(16)) }
    }

    // MARK: - IPv6 formatting

    /// Converts 16 raw network-order bytes into a compressed, colon-separated
    /// IPv6 string (e.g. `"::1"`, `"fe80::1"`), per RFC 5952.
    public static func formatIPv6(_ bytes: [UInt8]) -> String {
        precondition(bytes.count == 16, "IPv6 address must be exactly 16 bytes")

        let groups: [UInt16] = stride(from: 0, to: 16, by: 2).map { index in
            (UInt16(bytes[index]) << 8) | UInt16(bytes[index + 1])
        }

        var bestStart = -1
        var bestLength = 0
        var currentStart = -1
        var currentLength = 0

        for (index, group) in groups.enumerated() {
            if group == 0 {
                if currentStart == -1 { currentStart = index }
                currentLength += 1
            } else {
                if currentLength > bestLength {
                    (bestStart, bestLength) = (currentStart, currentLength)
                }
                currentStart = -1
                currentLength = 0
            }
        }
        if currentLength > bestLength {
            (bestStart, bestLength) = (currentStart, currentLength)
        }

        if bestLength <= 1 {
            return groups.map { String(format: "%x", $0) }.joined(separator: ":")
        }

        // RFC 5952: the longest run of zero groups collapses to a literal
        // "::" separator between the head and tail hex groups.  Joining with
        // a single ":" (and appending one empty component) produces ":1"
        // instead of "::1" and "2001:db8:" instead of "2001:db8::".
        let head = groups[0 ..< bestStart]
            .map { String(format: "%x", $0) }
            .joined(separator: ":")
        let afterEnd = bestStart + bestLength
        let tail = groups[afterEnd ..< 8]
            .map { String(format: "%x", $0) }
            .joined(separator: ":")
        return head + "::" + tail
    }
}
