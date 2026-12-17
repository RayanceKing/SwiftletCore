import Foundation

public typealias ConnectionInfo = SessionSnapshot

public struct EngineStatus: Sendable, Equatable {
    public let state: SwiftletEngineState
    public let nodeCount: Int
    public let ruleCount: Int
    public let activeConnections: Int
    public let totalConnections: UInt64
    public let localSocksPort: UInt16
    public let localHttpPort: UInt16
    public let startedAt: Date?

    public init(state: SwiftletEngineState,
                nodeCount: Int = 0,
                ruleCount: Int = 0,
                activeConnections: Int = 0,
                totalConnections: UInt64 = 0,
                localSocksPort: UInt16 = 0,
                localHttpPort: UInt16 = 0,
                startedAt: Date? = nil) {
        self.state = state
        self.nodeCount = nodeCount
        self.ruleCount = ruleCount
        self.activeConnections = activeConnections
        self.totalConnections = totalConnections
        self.localSocksPort = localSocksPort
        self.localHttpPort = localHttpPort
        self.startedAt = startedAt
    }
}

public struct TrafficStatistics: Sendable, Equatable {
    public let uploadBytes: UInt64
    public let downloadBytes: UInt64
    public let activeConnections: Int
    public let totalConnections: UInt64

    public init(uploadBytes: UInt64 = 0,
                downloadBytes: UInt64 = 0,
                activeConnections: Int = 0,
                totalConnections: UInt64 = 0) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.activeConnections = activeConnections
        self.totalConnections = totalConnections
    }
}

public protocol ProxyEngineProtocol: Sendable {
    func start() async throws
    func stop() async
    func reload(configuration: ProxyConfiguration) async throws
    func status() async -> EngineStatus
}

