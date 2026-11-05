import Foundation

#if canImport(Network)
import Network
import Security

/// Synchronous, lock-protected state container.  Swift 6.4 disallows calling
/// `NSLock.lock()` directly from an `async` context, so all mutable state is
/// funnelled through this non-async accessor instead.
private final class LockedState<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    func withValue<T>(_ body: (inout Value) -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

/// A production QUIC transport backed by Apple's `Network.framework`.
///
/// This is a real QUIC connection: TLS 1.3 is mandatory inside QUIC, the ALPN
/// is set from the protocol in use, and `NWProtocolQUIC` handles the handshake,
/// congestion control, loss recovery and (when requested) QUIC DATAGRAM frames.
/// Application bytes are exchanged with `send` / `receiveMessage`.
public final class NetworkQUICTransport: QUICTransport, @unchecked Sendable {
    private struct State {
        var connection: NWConnection?
        var dataHandler: (@Sendable (Data) -> Void)?
        var stateHandler: (@Sendable (QUICTransportState) -> Void)?
        var stateValue: QUICTransportState = .idle
        var connectContinuation: CheckedContinuation<Void, any Error>?
        var connectTimeout: DispatchWorkItem?
        var receiving = false
    }

    private let box = LockedState(State())
    private let queue = DispatchQueue(label: "swiftlet.core.quic")

    public init() {}

    public func state() -> QUICTransportState {
        box.withValue { $0.stateValue }
    }

    public func connect(
        to endpoint: QUICEndpoint,
        onData: @escaping @Sendable (Data) -> Void,
        onState: @escaping @Sendable (QUICTransportState) -> Void
    ) async throws {
        guard !endpoint.host.isEmpty, !endpoint.alpn.isEmpty else {
            throw QUICTransportError.invalidEndpoint("host and ALPN must be set")
        }
        guard let port = NWEndpoint.Port(rawValue: endpoint.port) else {
            throw QUICTransportError.invalidEndpoint("invalid port \(endpoint.port)")
        }

        let quicOptions = NWProtocolQUIC.Options(alpn: endpoint.alpn)
        quicOptions.direction = .bidirectional
        quicOptions.idleTimeout = 30
        if #available(macOS 13.0, iOS 16.0, tvOS 16.0, visionOS 1.0, *) {
            quicOptions.isDatagram = endpoint.isDatagram
        }
        if let sni = endpoint.serverName, !sni.isEmpty {
            sec_protocol_options_set_tls_server_name(
                quicOptions.securityProtocolOptions, sni
            )
        }
        if endpoint.allowInsecure {
            // Accept self-signed / mismatched peer certificates.  Nodes marked
            // `insecure = true` explicitly opt into this.
            sec_protocol_options_set_verify_block(
                quicOptions.securityProtocolOptions,
                { _, _, verifyComplete in verifyComplete(true) },
                queue
            )
        }

        let parameters = NWParameters(quic: quicOptions)
        let networkEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(endpoint.host),
            port: port
        )
        let connection = NWConnection(to: networkEndpoint, using: parameters)

        box.withValue {
            $0.connection = connection
            $0.dataHandler = onData
            $0.stateHandler = onState
            $0.stateValue = .connecting
            $0.receiving = false
        }
        onState(.connecting)

        let timeout = DispatchWorkItem { [weak self] in
            self?.expireConnect()
        }
        // QUIC can sit in `.waiting` while the network path is evaluated;
        // bound that wait so a dead endpoint cannot hang the caller.
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, any Error>) in
            self.startHandshake(
                connection: connection,
                timeout: timeout,
                continuation: continuation
            )
        }
    }

    private func startHandshake(
        connection: NWConnection,
        timeout: DispatchWorkItem,
        continuation: CheckedContinuation<Void, any Error>
    ) {
        box.withValue {
            $0.connectContinuation = continuation
            $0.connectTimeout = timeout
        }
        queue.asyncAfter(deadline: .now() + 10, execute: timeout)
        connection.stateUpdateHandler = { [weak self] state in
            self?.handle(state)
        }
        connection.start(queue: queue)
    }

    public func send(_ data: Data) async throws {
        let snapshot = box.withValue {
            (connection: $0.connection, state: $0.stateValue)
        }
        guard let connection = snapshot.connection else {
            throw QUICTransportError.notConnected
        }
        guard case .ready = snapshot.state else {
            throw QUICTransportError.notConnected
        }

        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, any Error>) in
            self.performSend(
                connection: connection,
                data: data,
                continuation: continuation
            )
        }
    }

    private func performSend(
        connection: NWConnection,
        data: Data,
        continuation: CheckedContinuation<Void, any Error>
    ) {
        let completion = NWConnection.SendCompletion.contentProcessed { error in
            if let error {
                continuation.resume(
                    throwing: QUICTransportError.sendFailed("\(error)")
                )
            } else {
                continuation.resume()
            }
        }
        connection.send(
            content: data,
            contentContext: NWConnection.ContentContext.defaultMessage,
            isComplete: false,
            completion: completion
        )
    }

    public func close() async {
        let snapshot = box.withValue { state -> (NWConnection?, (@Sendable (QUICTransportState) -> Void)?) in
            let result = (state.connection, state.stateHandler)
            state.connection = nil
            state.dataHandler = nil
            state.connectContinuation = nil
            state.connectTimeout?.cancel()
            state.connectTimeout = nil
            state.receiving = false
            state.stateValue = .closed
            return result
        }
        snapshot.0?.cancel()
        snapshot.1?(.closed)
    }

    // MARK: - Internals

    private func handle(_ state: NWConnection.State) {
        switch state {
        case .ready:
            box.withValue {
                $0.connectTimeout?.cancel()
                $0.connectTimeout = nil
            }
            setState(.ready)
            resumeConnect(with: .success(()))
            beginReceiving()
        case .waiting:
            // Transient: QUIC is still evaluating the network path.  The
            // connect timeout installed above is the backstop.
            break
        case .failed(let error):
            setState(.failed("\(error)"))
            resumeConnect(with: .failure(
                QUICTransportError.connectionFailed("\(error)")
            ))
        case .cancelled:
            setState(.closed)
            resumeConnect(with: .failure(QUICTransportError.closed))
        case .setup, .preparing:
            break
        @unknown default:
            break
        }
    }

    private func beginReceiving() {
        let connection = box.withValue { state -> NWConnection? in
            guard !state.receiving else { return nil }
            state.receiving = true
            return state.connection
        }
        guard let connection else { return }
        receiveNext(on: connection)
    }

    private func receiveNext(on connection: NWConnection) {
        connection.receiveMessage { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let error {
                self.setState(.failed("\(error)"))
                return
            }
            if let data, !data.isEmpty {
                let handler = self.box.withValue { $0.dataHandler }
                handler?(data)
            }
            if isComplete {
                self.setState(.closed)
                return
            }
            self.receiveNext(on: connection)
        }
    }

    private func setState(_ newState: QUICTransportState) {
        let callback = box.withValue { state -> (@Sendable (QUICTransportState) -> Void)? in
            state.stateValue = newState
            return state.stateHandler
        }
        callback?(newState)
    }

    private func resumeConnect(with result: Result<Void, Error>) {
        let continuation = box.withValue { state -> CheckedContinuation<Void, any Error>? in
            let pending = state.connectContinuation
            state.connectContinuation = nil
            state.connectTimeout?.cancel()
            state.connectTimeout = nil
            return pending
        }
        continuation?.resume(with: result)
    }

    private func expireConnect() {
        let pending = box.withValue { state -> CheckedContinuation<Void, any Error>? in
            let value = state.connectContinuation
            state.connectContinuation = nil
            state.connectTimeout = nil
            return value
        }
        guard let pending else { return }
        setState(.failed("QUIC handshake timed out"))
        pending.resume(throwing: QUICTransportError.connectionFailed(
            "handshake timed out after 10s"
        ))
    }
}

#else

/// Fallback for platforms without `Network.framework`.  It never pretends a
/// QUIC session exists; callers get an explicit error instead of a silent
/// DoH downgrade or a fake codec-only path.
public final class NetworkQUICTransport: QUICTransport, @unchecked Sendable {
    public init() {}

    public func state() -> QUICTransportState { .idle }

    public func connect(
        to endpoint: QUICEndpoint,
        onData: @escaping @Sendable (Data) -> Void,
        onState: @escaping @Sendable (QUICTransportState) -> Void
    ) async throws {
        onState(.failed("Network.framework unavailable"))
        throw QUICTransportError.platformUnavailable
    }

    public func send(_ data: Data) async throws {
        throw QUICTransportError.platformUnavailable
    }

    public func close() async {}
}

#endif
