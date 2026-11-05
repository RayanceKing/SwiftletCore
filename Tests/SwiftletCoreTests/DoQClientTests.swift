//===----------------------------------------------------------------------===//
//
//  DoQClientTests.swift
//  SwiftletCore — RFC 9250 DNS-over-QUIC Client Tests
//
//  Exercises the real DoQ client entirely in-process using a deterministic
//  fake `QUICTransport`.  No network access is required.
//
//===----------------------------------------------------------------------===//

import Foundation
import Testing
@testable import SwiftletCore

// MARK: - Test Box

/// Lock-protected state container (all helpers have unique `DoQ`-prefixed
/// names so they cannot collide with private types in other test files).
private final class DoQTestBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

// MARK: - Loopback QUIC Transport

private enum DoQBehavior {
    /// On `send`, deliver these chunks through `onData` (possibly fragmented).
    case respond([Data])
    /// `connect` throws (handshake failure).
    case connectFails(String)
    /// `send` throws.
    case sendFails(String)
    /// After a successful connect, `send` reports `.failed` via `onState`.
    case stateFails(String)
    /// A successful connect/send that never delivers any response bytes.
    case silent
}

private final class DoQLoopbackTransport: QUICTransport, @unchecked Sendable {
    private struct State {
        var endpoint: QUICEndpoint?
        var onData: (@Sendable (Data) -> Void)?
        var onState: (@Sendable (QUICTransportState) -> Void)?
        var value: QUICTransportState = .idle
        var sent: [Data] = []
        var connectCount = 0
        var closeCount = 0
    }

    private let box = DoQTestBox(State())
    private let behavior: DoQBehavior

    init(behavior: DoQBehavior) { self.behavior = behavior }

    var sentBytes: [Data] { box.withValue { $0.sent } }
    var connectedEndpoint: QUICEndpoint? { box.withValue { $0.endpoint } }
    var connectCount: Int { box.withValue { $0.connectCount } }
    var closeCount: Int { box.withValue { $0.closeCount } }

    func connect(
        to endpoint: QUICEndpoint,
        onData: @escaping @Sendable (Data) -> Void,
        onState: @escaping @Sendable (QUICTransportState) -> Void
    ) async throws {
        box.withValue {
            $0.endpoint = endpoint
            $0.onData = onData
            $0.onState = onState
            $0.connectCount += 1
            $0.value = .connecting
        }
        onState(.connecting)

        if case .connectFails(let reason) = behavior {
            throw QUICTransportError.connectionFailed(reason)
        }

        box.withValue { $0.value = .ready }
        onState(.ready)
    }

    func send(_ data: Data) async throws {
        box.withValue { $0.sent.append(data) }

        switch behavior {
        case .respond(let chunks):
            let callback = box.withValue { $0.onData }
            for chunk in chunks { callback?(chunk) }
        case .sendFails(let reason):
            throw QUICTransportError.sendFailed(reason)
        case .stateFails(let reason):
            let callback = box.withValue { $0.onState }
            callback?(.failed(reason))
        case .silent, .connectFails:
            break
        }
    }

    func close() async {
        box.withValue { state in
            state.closeCount += 1
            state.value = .closed
        }
    }

    func state() -> QUICTransportState { box.withValue { $0.value } }
}

// MARK: - Wire Helpers

/// Wraps a DNS message with the RFC 9250 2-byte big-endian length prefix.
private func doqFrame(_ dns: Data) -> Data {
    var frame = Data([UInt8(dns.count >> 8), UInt8(dns.count & 0xFF)])
    frame.append(dns)
    return frame
}

/// Builds a minimal, parseable DNS A-record response.
private func makeDoQAResponse(ip: [UInt8]) -> Data {
    var d = Data()
    d.append(contentsOf: [0xAB, 0xCD])  // TXID
    d.append(contentsOf: [0x81, 0x80])  // QR=1, RD=1, RA=1, RCODE=0
    d.append(contentsOf: [0x00, 0x01])  // QDCOUNT=1
    d.append(contentsOf: [0x00, 0x01])  // ANCOUNT=1
    d.append(contentsOf: [0x00, 0x00])  // NSCOUNT=0
    d.append(contentsOf: [0x00, 0x00])  // ARCOUNT=0

    // Question: "example.com" + QTYPE=A + QCLASS=IN
    d.append(7); d.append(contentsOf: "example".utf8)
    d.append(3); d.append(contentsOf: "com".utf8)
    d.append(0x00)
    d.append(contentsOf: [0x00, 0x01, 0x00, 0x01])

    // Answer: compressed pointer, TYPE=A, CLASS=IN, TTL=300, RDLEN=4, IP.
    d.append(contentsOf: [0xC0, 0x0C])
    d.append(contentsOf: [0x00, 0x01])
    d.append(contentsOf: [0x00, 0x01])
    d.append(contentsOf: [0x00, 0x00, 0x01, 0x2C])
    d.append(contentsOf: [0x00, 0x04])
    d.append(contentsOf: ip)
    return d
}

/// Runs a throwing query and asserts an error whose type matches `matches`.
private func expectDoQQueryError(
    _ body: () async throws -> Data,
    matches: (any Error) -> Bool
) async {
    do {
        _ = try await body()
        Issue.record("Expected the DoQ query to throw")
    } catch {
        if !matches(error) {
            Issue.record("Unexpected error: \(error)")
        }
    }
}

// MARK: - DoH Fallback Detector

/// Counts any DoH request that the racing client might (incorrectly) issue.
private final class DoQDoHCallTracker: @unchecked Sendable {
    static let shared = DoQDoHCallTracker()
    private let lock = NSLock()
    private var count = 0

    func record() { lock.lock(); defer { lock.unlock() }; count += 1 }
    func read() -> Int { lock.lock(); defer { lock.unlock() }; return count }
    func reset() { lock.lock(); defer { lock.unlock() }; count = 0 }
}

/// A URLProtocol that records its invocation and fails immediately.  Used to
/// prove the `.doq` branch never falls back to a DoH HTTP request.
private final class DoQFailingDoHProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        DoQDoHCallTracker.shared.record()
        client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
    }
}

// MARK: - Tests

@Suite("DoQClient — RFC 9250")
struct DoQClientTests {

    @Test func sendsLengthPrefixedQueryAndParsesResponse() async throws {
        let query = DNSPacketBuilder.buildAQuery(for: "example.com")
        let response = makeDoQAResponse(ip: [0x5D, 0xB8, 0xD8, 0x22])
        let transport = DoQLoopbackTransport(behavior: .respond([doqFrame(response)]))
        let client = DoQClient(transport: transport)

        let result = try await client.query(
            host: "dns.example", port: 853,
            serverName: "dns.example", queryData: query
        )

        #expect(result == response)
        #expect(transport.sentBytes == [doqFrame(query)])
        #expect(transport.connectCount == 1)
        #expect(transport.closeCount == 1)

        let endpoint = transport.connectedEndpoint
        #expect(endpoint?.host == "dns.example")
        #expect(endpoint?.port == 853)
        #expect(endpoint?.serverName == "dns.example")
        #expect(endpoint?.alpn == [QUICALPN.doq])
        #expect(endpoint?.isDatagram == false)
        #expect(endpoint?.allowInsecure == false)
    }

    @Test func reassemblesFragmentedResponse() async throws {
        let query = DNSPacketBuilder.buildAQuery(for: "example.com")
        let response = makeDoQAResponse(ip: [1, 2, 3, 4])
        let bytes = [UInt8](doqFrame(response))
        let chunks: [Data] = [
            Data(bytes[0 ..< 1]),           // first prefix byte
            Data(bytes[1 ..< 9]),           // length byte + part of DNS
            Data(bytes[9 ..< bytes.count]), // remaining DNS bytes
        ]
        let transport = DoQLoopbackTransport(behavior: .respond(chunks))
        let client = DoQClient(transport: transport)

        let result = try await client.query(
            host: "h", port: 853, serverName: "h", queryData: query
        )

        #expect(result == response)
    }

    @Test func zeroLengthPrefixIsRejected() async {
        let transport = DoQLoopbackTransport(
            behavior: .respond([Data([0x00, 0x00])])
        )
        let client = DoQClient(transport: transport)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { error in
            if let e = error as? DoQError, case .invalidResponse = e { return true }
            return false
        })
        #expect(transport.closeCount == 1)
    }

    @Test func oversizeLengthPrefixIsRejected() async {
        // [0xFF, 0xFF] declares 65535 bytes, above the injected 512-byte cap.
        let transport = DoQLoopbackTransport(
            behavior: .respond([Data([0xFF, 0xFF])])
        )
        let client = DoQClient(transport: transport, maxResponseLength: 512)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { error in
            if let e = error as? DoQError, case .responseTooLarge = e { return true }
            return false
        })
        #expect(transport.closeCount == 1)
    }

    @Test func incompletePayloadTimesOut() async {
        // Prefix declares 16 bytes but only 2 arrive; must not hang.
        let transport = DoQLoopbackTransport(
            behavior: .respond([Data([0x00, 0x10, 0x01, 0x02])])
        )
        let client = DoQClient(transport: transport, timeout: 0.15)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { $0 as? DoQError == .timeout })
        #expect(transport.closeCount == 1)
    }

    @Test func silentServerTimesOut() async {
        let transport = DoQLoopbackTransport(behavior: .silent)
        let client = DoQClient(transport: transport, timeout: 0.15)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { $0 as? DoQError == .timeout })
        #expect(transport.closeCount == 1)
    }

    @Test func handshakeFailureThrows() async {
        let transport = DoQLoopbackTransport(
            behavior: .connectFails("handshake refused")
        )
        let client = DoQClient(transport: transport, timeout: 2.0)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { $0 is QUICTransportError || $0 is DoQError })
        #expect(transport.closeCount == 1)
    }

    @Test func failedStateThrows() async {
        let transport = DoQLoopbackTransport(
            behavior: .stateFails("connection reset")
        )
        let client = DoQClient(transport: transport, timeout: 2.0)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { error in
            if let e = error as? DoQError, case .connectionFailed = e { return true }
            return false
        })
        #expect(transport.closeCount == 1)
    }

    @Test func sendFailureThrows() async {
        let transport = DoQLoopbackTransport(
            behavior: .sendFails("broken pipe")
        )
        let client = DoQClient(transport: transport, timeout: 2.0)

        await expectDoQQueryError({
            try await client.query(host: "h", port: 853, serverName: "h",
                                   queryData: Data([1, 2, 3]))
        }, matches: { error in
            if let e = error as? QUICTransportError, case .sendFailed = e { return true }
            return false
        })
        #expect(transport.closeCount == 1)
    }
}

// MARK: - Racing Client Integration

@Suite("SecureDNSRacingClient — DoQ")
struct DoQRacingClientTests {

    @Test func doqBranchUsesDoQTransportNotDoH() async throws {
        let response = makeDoQAResponse(ip: [0x5D, 0xB8, 0xD8, 0x22])
        let transport = DoQLoopbackTransport(behavior: .respond([doqFrame(response)]))

        DoQDoHCallTracker.shared.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [DoQFailingDoHProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let client = SecureDNSRacingClient(
            servers: [
                .doq(host: "dns.example", port: 853, serverName: "dns.example")
            ],
            session: session,
            doqTransport: transport
        )

        let ip = try await client.resolveA(domain: "example.com")
        let expected: UInt32 = (UInt32(0x5D) << 24) | (UInt32(0xB8) << 16)
            | (UInt32(0xD8) << 8) | UInt32(0x22)

        #expect(ip == expected)
        #expect(transport.connectCount == 1)
        #expect(transport.connectedEndpoint?.alpn == [QUICALPN.doq])
        #expect(transport.connectedEndpoint?.host == "dns.example")
        #expect(transport.connectedEndpoint?.port == 853)
        #expect(transport.connectedEndpoint?.serverName == "dns.example")
        // No DoH HTTP request was issued: the .doq branch did not downgrade.
        #expect(DoQDoHCallTracker.shared.read() == 0)
    }
}
