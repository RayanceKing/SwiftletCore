import Foundation

/// A QUIC server endpoint.  The ALPN is protocol specific: Hysteria2 and TUIC
/// use their own tokens, DNS-over-QUIC uses `doq` (RFC 9250).
public struct QUICEndpoint: Sendable, Equatable {
    public let host: String
    public let port: UInt16
    public let serverName: String?
    public let alpn: [String]
    public let isDatagram: Bool
    public let allowInsecure: Bool

    public init(
        host: String,
        port: UInt16,
        serverName: String? = nil,
        alpn: [String] = ["h3"],
        isDatagram: Bool = false,
        allowInsecure: Bool = false
    ) {
        self.host = host
        self.port = port
        self.serverName = serverName
        self.alpn = alpn
        self.isDatagram = isDatagram
        self.allowInsecure = allowInsecure
    }
}

public enum QUICTransportState: Sendable, Equatable {
    case idle
    case connecting
    case ready
    case failed(String)
    case closed
}

public enum QUICTransportError: Error, Sendable, CustomStringConvertible {
    case notConnected
    case connectionFailed(String)
    case sendFailed(String)
    case platformUnavailable
    case invalidEndpoint(String)
    case closed

    public var description: String {
        switch self {
        case .notConnected:
            return "QUIC transport is not connected"
        case .connectionFailed(let reason):
            return "QUIC handshake failed: \(reason)"
        case .sendFailed(let reason):
            return "QUIC send failed: \(reason)"
        case .platformUnavailable:
            return "QUIC is unavailable on this platform (requires Apple Network.framework)"
        case .invalidEndpoint(let reason):
            return "Invalid QUIC endpoint: \(reason)"
        case .closed:
            return "QUIC transport is closed"
        }
    }
}

/// A real QUIC byte pipe.  Implementations own exactly one QUIC connection;
/// `onData` delivers application bytes received from the peer and `onState`
/// reports lifecycle transitions.  The protocol is intentionally small so a
/// deterministic in-memory transport can be injected in tests while production
/// uses `NetworkQUICTransport`.
public protocol QUICTransport: AnyObject, Sendable {
    func connect(
        to endpoint: QUICEndpoint,
        onData: @escaping @Sendable (Data) -> Void,
        onState: @escaping @Sendable (QUICTransportState) -> Void
    ) async throws

    func send(_ data: Data) async throws
    func close() async
    func state() -> QUICTransportState
}

/// Well-known ALPN tokens used by the proxy protocols in this package.
public enum QUICALPN {
    public static let hysteria2 = "hysteria2"
    public static let tuic = "tuic"
    /// RFC 9250 DNS over QUIC.
    public static let doq = "doq"
}
