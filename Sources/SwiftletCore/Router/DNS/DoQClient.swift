//===----------------------------------------------------------------------===//
//
//  DoQClient.swift
//  SwiftletCore — RFC 9250 DNS-over-QUIC Client
//
//  A real DoQ client built on the `QUICTransport` abstraction.  RFC 9250
//  carries each DNS message on a bidirectional QUIC stream, prefixed with a
//  2-byte big-endian length, and uses the `doq` ALPN (default UDP port 853).
//
//  `QUICTransport.connect` models one QUIC connection == one stream, so a
//  single `query` opens one connection, sends exactly one length-prefixed
//  DNS query, and waits for one length-prefixed DNS response.
//
//===----------------------------------------------------------------------===//

import Foundation

// MARK: - Errors

public enum DoQError: Error, Sendable, Equatable, CustomStringConvertible {
    /// The DNS query exceeds the 65535-byte ceiling of the 2-byte prefix.
    case queryTooLarge(Int)
    /// The peer sent a zero-length or otherwise malformed length prefix.
    case invalidResponse(String)
    /// The declared response length exceeds the configured ceiling.
    case responseTooLarge(Int)
    /// No complete response arrived before the deadline.
    case timeout
    /// The QUIC connection entered `.failed` while awaiting a response.
    case connectionFailed(String)

    public var description: String {
        switch self {
        case .queryTooLarge(let n):
            return "DoQ query too large (\(n) bytes)"
        case .invalidResponse(let reason):
            return "Malformed DoQ response: \(reason)"
        case .responseTooLarge(let n):
            return "DoQ response length \(n) exceeds limit"
        case .timeout:
            return "DoQ query timed out"
        case .connectionFailed(let reason):
            return "DoQ connection failed: \(reason)"
        }
    }
}

// MARK: - State Box

/// Lock-protected container.  Swift 6.4 forbids calling `NSLock.lock()`
/// directly from an `async` function, so every access goes through this
/// synchronous `withValue` helper.
private final class DoQStateBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

// MARK: - Response Waiter

/// Accumulates `onData` bytes (which may be fragmented or coalesced), parses
/// a single 2-byte length-prefixed DNS message, and resumes exactly one
/// waiter with the payload.  All state is funnelled through `DoQStateBox`;
/// continuations are resumed *outside* the lock.
private final class DoQResponseWaiter: @unchecked Sendable {
    private struct State {
        var buffer = Data()
        var continuation: CheckedContinuation<Data, any Error>?
        var resolvedError: (any Error)?
        var finished = false
        var timeoutWorkItem: DispatchWorkItem?
        let maxResponseLength: Int
    }

    private let box: DoQStateBox<State>

    init(maxResponseLength: Int) {
        self.box = DoQStateBox(State(maxResponseLength: maxResponseLength))
    }

    /// Called from the transport's `onData` callback (may be any thread).
    func receive(_ data: Data) {
        box.withValue { $0.buffer.append(data) }
        drainIfReady()
    }

    /// Record the first error (handshake / state / send / timeout / cancel).
    func fail(_ error: any Error) {
        box.withValue { state in
            if state.resolvedError == nil { state.resolvedError = error }
        }
        drainIfReady()
    }

    func cancel() {
        fail(CancellationError())
    }

    /// Install the continuation and arm the total deadline.  If a complete
    /// response or an error was already buffered, resolve immediately.
    func install(
        continuation: CheckedContinuation<Data, any Error>,
        timeout: TimeInterval
    ) {
        let workItem = DispatchWorkItem { [weak self] in
            self?.fail(DoQError.timeout)
        }
        box.withValue { state in
            state.continuation = continuation
            state.timeoutWorkItem = workItem
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: workItem)
        drainIfReady()
    }

    private func drainIfReady() {
        typealias Pending = (
            continuation: CheckedContinuation<Data, any Error>,
            result: Result<Data, any Error>,
            timeout: DispatchWorkItem?
        )
        let pending: Pending? = box.withValue { state in
            guard !state.finished, let cont = state.continuation else { return nil }

            var result: Result<Data, any Error>?
            if let error = state.resolvedError {
                // An error (including timeout / cancellation / .failed state)
                // takes priority over any buffered bytes.
                result = .failure(error)
            } else if state.buffer.count >= 2 {
                // 2-byte big-endian length prefix.
                let length = (Int(state.buffer[0]) << 8) | Int(state.buffer[1])
                if length == 0 {
                    result = .failure(
                        DoQError.invalidResponse("zero-length DNS message")
                    )
                } else if length > state.maxResponseLength {
                    result = .failure(DoQError.responseTooLarge(length))
                } else if state.buffer.count >= 2 + length {
                    result = .success(Data(state.buffer[2 ..< (2 + length)]))
                }
                // Fewer than 2 bytes, or an incomplete payload: keep waiting
                // for more `onData` (bounded by the timeout).
            }
            guard let result else { return nil }

            state.finished = true
            let workItem = state.timeoutWorkItem
            state.timeoutWorkItem = nil
            return (cont, result, workItem)
        }

        if let pending {
            pending.timeout?.cancel()
            pending.continuation.resume(with: pending.result)
        }
    }
}

// MARK: - DoQ Client

/// A real RFC 9250 DNS-over-QUIC client built on `QUICTransport`.
///
/// Each query opens a fresh bidirectional QUIC stream (one `QUICTransport`
/// connection), sends the DNS query as a 2-byte big-endian length-prefixed
/// message over ALPN `doq`, and returns the length-prefixed response payload.
public struct DoQClient: Sendable {
    private let makeTransport: @Sendable () -> any QUICTransport
    private let timeout: TimeInterval
    private let maxResponseLength: Int

    /// - Parameters:
    ///   - transport: An injected transport for testing.  When `nil`, a fresh
    ///     `NetworkQUICTransport` is created for each query (one QUIC
    ///     connection per stream, per RFC 9250).
    ///   - timeout: Total deadline covering connect + send + response.
    ///   - maxResponseLength: Ceiling for the declared response length.
    public init(
        transport: (any QUICTransport)? = nil,
        timeout: TimeInterval = 10.0,
        maxResponseLength: Int = 65535
    ) {
        if let transport {
            self.makeTransport = { transport }
        } else {
            self.makeTransport = { NetworkQUICTransport() }
        }
        self.timeout = timeout
        self.maxResponseLength = maxResponseLength
    }

    /// Performs a single DoQ query and returns the raw DNS response bytes.
    public func query(
        host: String,
        port: UInt16 = 853,
        serverName: String,
        queryData: Data,
        allowInsecure: Bool = false
    ) async throws -> Data {
        guard queryData.count <= 0xFFFF else {
            throw DoQError.queryTooLarge(queryData.count)
        }

        // 2-byte big-endian length prefix + DNS message.
        let length = queryData.count
        var frame = Data([UInt8(length >> 8), UInt8(length & 0xFF)])
        frame.append(queryData)

        let endpoint = QUICEndpoint(
            host: host,
            port: port,
            serverName: serverName,
            alpn: [QUICALPN.doq],
            isDatagram: false,
            allowInsecure: allowInsecure
        )

        let transport = makeTransport()
        let waiter = DoQResponseWaiter(maxResponseLength: maxResponseLength)
        let deadline = timeout

        do {
            let response: Data = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Data, any Error>) in
                    DoQClient.start(
                        transport: transport,
                        waiter: waiter,
                        endpoint: endpoint,
                        frame: frame,
                        continuation: continuation,
                        timeout: deadline
                    )
                }
            } onCancel: {
                waiter.cancel()
            }
            await transport.close()
            return response
        } catch {
            await transport.close()
            throw error
        }
    }

    /// Synchronous helper: install the waiter, arm the deadline, then kick
    /// off connect/send on a detached task.  Keeping this out of the
    /// continuation body keeps the checked-continuation expression
    /// diagnosable under Swift 6.4.
    private static func start(
        transport: any QUICTransport,
        waiter: DoQResponseWaiter,
        endpoint: QUICEndpoint,
        frame: Data,
        continuation: CheckedContinuation<Data, any Error>,
        timeout: TimeInterval
    ) {
        waiter.install(continuation: continuation, timeout: timeout)
        Task {
            do {
                try await transport.connect(
                    to: endpoint,
                    onData: { data in waiter.receive(data) },
                    onState: { state in
                        if case .failed(let reason) = state {
                            waiter.fail(DoQError.connectionFailed(reason))
                        }
                    }
                )
                try await transport.send(frame)
            } catch {
                waiter.fail(error)
            }
        }
    }
}
