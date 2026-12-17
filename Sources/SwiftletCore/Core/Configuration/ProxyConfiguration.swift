import Foundation

/// The platform independent configuration consumed by the proxy engine.
public struct ProxyConfiguration: Sendable {
    public var nodes: [ProxyNodeConfiguration]
    public var namedNodes: [String: ProxyNodeConfiguration]
    public var rules: [RoutingRule]
    public var proxyGroups: [ProxyGroup]
    public var policyBindings: [RoutingPolicyBinding]
    public var defaultGroupName: String?
    public var fakeIPManager: FakeIPPoolManager?
    public var localSocksPort: UInt16
    public var localHttpPort: UInt16

    public init(
        nodes: [ProxyNodeConfiguration] = [],
        namedNodes: [String: ProxyNodeConfiguration] = [:],
        rules: [RoutingRule] = [],
        proxyGroups: [ProxyGroup] = [],
        policyBindings: [RoutingPolicyBinding] = [],
        defaultGroupName: String? = nil,
        fakeIPManager: FakeIPPoolManager? = nil,
        localSocksPort: UInt16 = 1080,
        localHttpPort: UInt16 = 8080
    ) {
        self.nodes = nodes
        self.namedNodes = namedNodes
        self.rules = rules
        self.proxyGroups = proxyGroups
        self.policyBindings = policyBindings
        self.defaultGroupName = defaultGroupName
        self.fakeIPManager = fakeIPManager
        self.localSocksPort = localSocksPort
        self.localHttpPort = localHttpPort
    }

    public init(manifest: UnifiedConfigurationResult,
                localSocksPort: UInt16 = 1080,
                localHttpPort: UInt16 = 8080) {
        self.init(
            nodes: manifest.nodes,
            namedNodes: manifest.namedNodes,
            rules: manifest.rules,
            proxyGroups: manifest.makeProxyGroups(),
            policyBindings: manifest.policyBindings,
            defaultGroupName: manifest.defaultGroupName,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        )
    }

    public init(configurationRawText: String,
                localSocksPort: UInt16 = 1080,
                localHttpPort: UInt16 = 8080) throws {
        self.init(
            manifest: UnifiedConfigurationParser.parse(configurationRawText),
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        )
        try validate()
    }

    public init(subscriptionURIs: [String],
                localSocksPort: UInt16 = 1080,
                localHttpPort: UInt16 = 8080) throws {
        let parsed = subscriptionURIs.compactMap { SubscriptionParser.parse(uri: $0) }
        guard !parsed.isEmpty else {
            throw SwiftletEngineError.invalidConfiguration("no valid subscription nodes")
        }
        self.init(
            nodes: parsed,
            localSocksPort: localSocksPort,
            localHttpPort: localHttpPort
        )
        try validate()
    }

    public var isEmpty: Bool { nodes.isEmpty }

    public func validate() throws {
        guard localSocksPort == 0 || localSocksPort != localHttpPort else {
            throw SwiftletEngineError.invalidConfiguration(
                "SOCKS5 and HTTP listeners must use different ports"
            )
        }
        for (index, node) in nodes.enumerated() {
            if case .wireguard = node { continue }
            guard !node.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  node.port > 0 else {
                throw SwiftletEngineError.invalidConfiguration(
                    "nodes[\(index)] requires a host and port"
                )
            }
        }
        let groupNames = proxyGroups.map(\.name)
        guard Set(groupNames).count == groupNames.count else {
            throw SwiftletEngineError.invalidConfiguration("duplicate proxy group name")
        }
        let knownPolicies = Set(namedNodes.keys)
            .union(groupNames)
            .union(["DIRECT", "REJECT", "PROXY"])
        for binding in policyBindings where !knownPolicies.contains(binding.groupName) {
            throw SwiftletEngineError.invalidConfiguration(
                "unknown policy \(binding.groupName)"
            )
        }
        if let defaultGroupName, !knownPolicies.contains(defaultGroupName) {
            throw SwiftletEngineError.invalidConfiguration(
                "unknown default policy \(defaultGroupName)"
            )
        }
    }
}

