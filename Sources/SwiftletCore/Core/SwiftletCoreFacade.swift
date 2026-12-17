import Foundation

/// Stable public facade for applications and Network Extension targets.
public actor SwiftletCore: ProxyEngineProtocol {
    private let engine: SwiftletEngine
    private var configuration: ProxyConfiguration?
    private var operationInProgress = false

    public init() { self.engine = SwiftletEngine() }

    public func configure(_ configuration: ProxyConfiguration) async throws {
        guard !operationInProgress else { throw SwiftletEngineError.operationInProgress }
        try configuration.validate()
        self.configuration = configuration
    }

    public func configure(configurationRawText: String,
                          localSocksPort: UInt16 = 1080,
                          localHttpPort: UInt16 = 8080) async throws {
        try await configure(ProxyConfiguration(
            configurationRawText: configurationRawText,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        ))
    }

    public func configure(subscriptionURIs: [String],
                          localSocksPort: UInt16 = 1080,
                          localHttpPort: UInt16 = 8080) async throws {
        try await configure(ProxyConfiguration(
            subscriptionURIs: subscriptionURIs,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        ))
    }

    public func start() async throws {
        guard !operationInProgress else { throw SwiftletEngineError.operationInProgress }
        guard let configuration else {
            throw SwiftletEngineError.invalidConfiguration("configure(_:) must be called before start()")
        }
        operationInProgress = true
        defer { operationInProgress = false }
        try await engine.start(configuration: configuration)
    }

    public func stop() async {
        guard !operationInProgress else { return }
        operationInProgress = true
        defer { operationInProgress = false }
        try? await engine.shutdown()
    }

    public func reload() async throws {
        guard let configuration else {
            throw SwiftletEngineError.invalidConfiguration("no staged configuration")
        }
        try await reload(configuration: configuration)
    }

    public func reload(configuration: ProxyConfiguration) async throws {
        guard !operationInProgress else { throw SwiftletEngineError.operationInProgress }
        try configuration.validate()
        operationInProgress = true
        defer { operationInProgress = false }
        try await engine.reload(configuration: configuration)
        self.configuration = configuration
    }

    public func status() async -> EngineStatus { await engine.status() }
    public func getStatus() async -> EngineStatus { await status() }
    public func getConnections() async -> [SessionSnapshot] {
        await engine.activeConnections()
    }
    public func getStatistics() async -> TrafficStatistics {
        await engine.trafficStatistics()
    }
}
