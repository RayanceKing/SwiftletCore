//===----------------------------------------------------------------------===//
//
//  UnifiedConfigurationParser.swift
//  SwiftletCore — Unified INI/CONF Configuration Lexer & Parser
//
//  Parses Surge / Loon / Shadowrocket‑style `.conf` text profiles into
//  SwiftletCore's type‑safe internal models (`ProxyNodeConfiguration`,
//  `RoutingRule`, and MITM contexts).
//
//  Block Structure
//  ---------------
//  ```
//  [General]     → dns-server, skip-proxy, bypass-tun
//  [Proxy]       → comma‑delimited node definitions
//  [Rule]        → DOMAIN-SUFFIX, IP-CIDR, GEOIP, FINAL, etc.
//  [Host]        → host‑name ↔ IP mappings (future)
//  [MITM]        → hostname listings for TLS interception
//  ```
//
//  Usage
//  -----
//  ```swift
//  let result = UnifiedConfigurationParser.parse(configText)
//  // result.nodes: [ProxyNodeConfiguration]
//  // result.rules: [RoutingRule]
//  // result.mitmHostnames: [String]
//  ```
//
//  Resilience
//  ----------
//  • Leading/trailing whitespace trimmed on every token.
//  • Comments (`#` and `;`) stripped inline and at line start.
//  • Missing block headers default to graceful skip.
//  • Unquoted parameter values parsed safely without dead loops.
//  • Empty lines and blank blocks are silently ignored.
//
//===----------------------------------------------------------------------===//

import Foundation

// MARK: - Parse Result

/// The structured output of parsing a configuration profile.
public struct UnifiedConfigurationResult: Sendable, CustomStringConvertible {
    /// All parsed proxy node configurations, in declaration order.
    public var nodes: [ProxyNodeConfiguration] = []

    /// Node name → configuration.  `[Proxy Group]` options and `[Rule]`
    /// policy targets refer to nodes by name, so the parser must retain
    /// the names that `ProxyNodeConfiguration` itself does not carry.
    public var namedNodes: [String: ProxyNodeConfiguration] = [:]

    /// All parsed routing rules.
    public var rules: [RoutingRule] = []

    /// Parsed proxy groups (for dynamic routing).
    public var proxyGroups: [ParsedProxyGroup] = []

    /// Rule → policy group bindings.  Preserves the group name written as
    /// the third column of a `[Rule]` line, which `RoutingDecision` cannot
    /// represent.
    public var policyBindings: [RoutingPolicyBinding] = []

    /// The group used for `.proxy` decisions when no rule names one.
    public var defaultGroupName: String?

    /// Static host‑name → IP address mappings (from `[Host]` block).
    public var hosts: [String: String] = [:]

    /// Dumb metadata dictionaries for L7 / cron script declarations.
    public var scriptConfigs: [[String: String]] = []

    /// DNS server override (from `[General] dns-server`).
    public var dnsServers: [String] = []

    /// Bypass / skip‑proxy domain patterns.
    public var bypassDomains: [String] = []

    /// MITM hostname patterns for TLS interception.
    public var mitmHostnames: [String] = []

    /// The parser's diagnostic log (warnings, skipped lines).
    public var diagnostics: [String] = []

    public var description: String {
        "nodes=\(nodes.count) rules=\(rules.count) groups=\(proxyGroups.count) hosts=\(hosts.count) scripts=\(scriptConfigs.count)"
    }

    /// Adds a diagnostic message.
    internal mutating func warn(_ message: String) {
        diagnostics.append("[Parser] \(message)")
    }

    /// Materialises the parsed `[Proxy Group]` blocks into actor instances
    /// that can be registered with `RoutingEngine`.
    ///
    /// `url-test` groups with a usable test URL become `.urlTest`; groups
    /// with a missing/invalid URL and the not-yet-implemented `fallback` /
    /// `load-balance` strategies degrade to `.select` (manual selection)
    /// rather than silently fabricating latency data.
    public func makeProxyGroups() -> [ProxyGroup] {
        proxyGroups.compactMap { parsed in
            guard !parsed.options.isEmpty else { return nil }

            let groupType: ProxyGroupType
            if parsed.type == "url-test",
               let urlString = parsed.url,
               let url = URL(string: urlString),
               url.scheme != nil, url.host != nil {
                groupType = .urlTest(
                    url: url,
                    interval: parsed.interval,
                    tolerance: parsed.tolerance
                )
            } else {
                groupType = .select
            }

            return ProxyGroup(
                name: parsed.name,
                type: groupType,
                options: parsed.options
            )
        }
    }
}

/// Convenience typealias for the parsed configuration manifest.
public typealias ParsedConfigurationManifest = UnifiedConfigurationResult

// MARK: - Parsed Proxy Group

/// An intermediate representation of a proxy group before it is
/// materialised into a `ProxyGroup` actor.
public struct ParsedProxyGroup: Sendable, CustomStringConvertible {
    public let name: String
    public let type: String          // "select" or "url-test"
    public let options: [String]
    public let url: String?
    public let interval: TimeInterval
    public let tolerance: Int

    public var description: String {
        "\(name)=\(type) → \(options.joined(separator: ","))"
    }
}

// MARK: - Parser

/// A stateless one‑shot parser for Surge/Loon‑style configuration text.
///
/// All methods are `static` — no instance state is ever created.
public enum UnifiedConfigurationParser {

    // MARK: - Public Entry Point

    /// Parses a complete configuration string into a structured result.
    ///
    /// - Parameter text: The raw `.conf` file content.
    /// - Returns: A `UnifiedConfigurationResult` with parsed nodes,
    ///   rules, and metadata.
    public static func parse(_ text: String) -> UnifiedConfigurationResult {
        var result = UnifiedConfigurationResult()
        var currentBlock: String? = nil

        let lines = text.components(separatedBy: .newlines)
        var blockLines: [String] = []

        /// Flushes accumulated lines for the current block.
        func flushBlock() {
            guard let block = currentBlock, !blockLines.isEmpty else {
                blockLines.removeAll(); return
            }
            parseBlock(block, lines: blockLines, into: &result)
            blockLines.removeAll()
        }

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            // Skip blank lines and full‑line comments.
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") {
                continue
            }

            // Inline comment stripping (keep everything before `#` or `;`
            // provided the character is preceded by whitespace).
            var content = trimmed
            if let hashIdx = content.range(of: " #")?.lowerBound {
                content = String(content[..<hashIdx]).trimmingCharacters(in: .whitespaces)
            } else if let semiIdx = content.range(of: " ;")?.lowerBound {
                content = String(content[..<semiIdx]).trimmingCharacters(in: .whitespaces)
            }

            if content.isEmpty { continue }

            // Block header detection.
            if content.hasPrefix("[") && content.hasSuffix("]") {
                flushBlock()
                currentBlock = String(content.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                continue
            }

            blockLines.append(content)
        }

        flushBlock()
        result.defaultGroupName = Self.defaultGroup(from: result.proxyGroups)
        return result
    }

    /// Picks the group consulted for `.proxy` decisions that no rule bound
    /// to a specific group.  Common profile conventions win first, then
    /// the first dynamic group, then plain declaration order.
    private static func defaultGroup(from groups: [ParsedProxyGroup]) -> String? {
        guard !groups.isEmpty else { return nil }
        let conventional = ["proxy", "default", "auto", "select"]
        if let match = groups.first(where: {
            conventional.contains($0.name.lowercased())
        }) { return match.name }
        if let dynamic = groups.first(where: {
            $0.type == "url-test" || $0.type == "fallback"
        }) { return dynamic.name }
        return groups.first?.name
    }

    // MARK: - Plugin Parser

    /// Parses a Loon‑style plugin text payload as a mini‑config profile.
    ///
    /// Plugin text uses the same INI/CONF syntax as the main config,
    /// supporting `[Script]`, `[MITM]`, `[Host]`, and other blocks.
    public static func parsePlugin(_ rawText: String) -> UnifiedConfigurationResult {
        parse(rawText)
    }

    // MARK: - Block Dispatcher

    /// Routes a block's lines to the appropriate handler.
    private static func parseBlock(
        _ block: String,
        lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        switch block.lowercased() {
        case "general":
            parseGeneralBlock(lines, into: &result)
        case "proxy":
            parseProxyBlock(lines, into: &result)
        case "rule":
            parseRuleBlock(lines, into: &result)
        case "host":
            parseHostBlock(lines, into: &result)
        case "mitm":
            parseMitmBlock(lines, into: &result)
        case "proxy group":
            parseProxyGroupBlock(lines, into: &result)
        case "script":
            parseScriptBlock(lines, into: &result)
        default:
            // Unknown block — skip gracefully.
            result.warn("Skipping unknown block: [\(block)]")
        }
    }

    // MARK: - [General] Block

    private static func parseGeneralBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)

            switch key {
            case "dns-server":
                result.dnsServers = splitCommaSeparated(String(value))
            case "skip-proxy", "bypass-tun":
                result.bypassDomains.append(contentsOf: splitCommaSeparated(String(value)))
            default:
                break
            }
        }
    }

    // MARK: - [Proxy] Block

    private static func parseProxyBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else {
                // Could be a direct protocol definition line.
                continue
            }

            let name = line[..<eq].trimmingCharacters(in: .whitespaces)
            let valueStr = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let parts = splitCommaSeparated(String(valueStr))

            guard parts.count >= 2 else {
                result.warn("Skipping malformed proxy line: \(name)")
                continue
            }

            if let node = parseProxyNode(name: String(name), parts: parts, into: &result) {
                result.nodes.append(node)
                // Keep the declared name: policy groups and rule targets
                // address nodes by this name.
                result.namedNodes[String(name)] = node
            }
        }
    }

    /// Parses a single proxy node definition from comma‑delimited parts.
    private static func parseProxyNode(
        name: String,
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        let proto = parts[0].lowercased()

        switch proto {
        case "ss", "shadowsocks":
            return parseShadowsocksNode(parts: parts, into: &result)
        case "snell":
            return parseSnellNode(parts: parts, into: &result)
        case "ssr", "shadowsocksr":
            return parseShadowsocksRNode(parts: parts, into: &result)
        case "vmess":
            return parseVMessNode(parts: parts, into: &result)
        case "trojan":
            return parseTrojanNode(parts: parts, into: &result)
        case "vless":
            return parseVLESSNode(parts: parts, into: &result)
        case "hysteria2", "hy2":
            return parseHysteria2Node(parts: parts, into: &result)
        case "tuic":
            return parseTUICNode(parts: parts, into: &result)
        case "wireguard", "wg":
            return parseWireGuardNode(parts: parts, into: &result)
        case "http", "https":
            return parseHTTPNode(parts: parts, into: &result)
        default:
            result.warn("Unknown proxy protocol: \(proto) for \(name)")
            return nil
        }
    }

    // MARK: - Shadowsocks Parser

    /// `Name = ss, host, port, encrypt-method, password, [obfs=..., obfs-host=...]`
    private static func parseShadowsocksNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 5 else {
            result.warn("Shadowsocks node requires at least 5 parts: ss,host,port,cipher,password")
            return nil
        }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else {
            result.warn("Invalid port for Shadowsocks: \(parts[2])")
            return nil
        }
        let cipher = parts[3]
        let password = parts[4]

        var obfsMode: String?
        var obfsHost: String?

        // Parse remaining key=value parameters.
        for i in 5 ..< parts.count {
            let kv = parts[i].trimmingCharacters(in: .whitespaces)
            if kv.hasPrefix("obfs=") {
                obfsMode = String(kv.dropFirst(5)).trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("obfs-host=") {
                obfsHost = String(kv.dropFirst(10)).trimmingCharacters(in: .whitespaces)
            }
        }

        return .shadowsocks(
            host: host,
            port: port,
            cipher: cipher,
            password: password,
            obfsMode: obfsMode,
            obfsHost: obfsHost
        )
    }

    // MARK: - Snell Parser

    /// `Name = snell, host, port, psk=..., version=4, ...`
    private static func parseSnellNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else {
            result.warn("Snell node requires at least 3 parts: snell,host,port")
            return nil
        }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else {
            result.warn("Invalid port for Snell: \(parts[2])")
            return nil
        }

        var psk = ""
        var version = 4

        for i in 3 ..< parts.count {
            let kv = parts[i].trimmingCharacters(in: .whitespaces)
            if kv.hasPrefix("psk=") {
                psk = String(kv.dropFirst(4)).trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("version=") {
                version = Int(String(kv.dropFirst(8)).trimmingCharacters(in: .whitespaces)) ?? 4
            }
        }

        guard !psk.isEmpty else {
            result.warn("Snell node missing psk parameter")
            return nil
        }

        return .snell(host: host, port: port, psk: psk, version: version)
    }

    // MARK: - ShadowsocksR Parser

    /// `Name = ssr, host, port, protocol=..., obfs=..., encrypt-method=..., password=..., ...`
    private static func parseShadowsocksRNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else { return nil }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else { return nil }

        var cipher = "aes-128-cfb"
        var password = ""
        var protocolMode = "origin"
        var obfsMode = "plain"
        var protocolParam: String?
        var obfsParam: String?

        for i in 3 ..< parts.count {
            let kv = parts[i].trimmingCharacters(in: .whitespaces)
            if kv.hasPrefix("encrypt-method=") || kv.hasPrefix("method=") {
                cipher = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("password=") {
                password = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("protocol=") {
                protocolMode = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("protocol-param=") || kv.hasPrefix("protoparam=") {
                protocolParam = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("obfs=") {
                obfsMode = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            } else if kv.hasPrefix("obfs-param=") || kv.hasPrefix("obfsparam=") {
                obfsParam = String(kv.split(separator: "=", maxSplits: 1).last ?? "").trimmingCharacters(in: .whitespaces)
            }
        }

        return .shadowsocksr(
            host: host, port: port, cipher: cipher, password: password,
            protocolMode: protocolMode, protocolParam: protocolParam,
            obfsMode: obfsMode, obfsParam: obfsParam
        )
    }

    // MARK: - VMess Parser

    /// `Name = vmess, host, port, uuid=..., alterId=0, tls=true, ws-path=..., ...`
    private static func parseVMessNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else { return nil }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else { return nil }

        var uuid = ""
        var alterId = 0
        var transport = "tcp"
        var tlsEnabled = false
        var sni: String?
        var wsPath: String?
        var wsHost: String?
        var serviceName: String?
        var authority: String?

        for i in 3 ..< parts.count {
            let kv = parts[i].trimmingCharacters(in: .whitespaces)
            let pair = kv.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = String(pair[0]).trimmingCharacters(in: .whitespaces).lowercased()
            let val = String(pair[1]).trimmingCharacters(in: .whitespaces)

            switch key {
            case "uuid", "id": uuid = val
            case "alterid": alterId = Int(val) ?? 0
            case "transport", "net": transport = val
            case "tls": tlsEnabled = (val == "true" || val == "tls" || val == "1")
            case "sni": sni = val
            case "ws-path", "path": wsPath = val
            case "ws-host", "host": wsHost = val
            case "servicename": serviceName = val
            case "authority": authority = val
            default: break
            }
        }

        guard !uuid.isEmpty else { result.warn("VMess node missing uuid"); return nil }

        return .vmess(
            host: host, port: port, uuid: uuid, alterId: alterId,
            transport: transport, tlsEnabled: tlsEnabled, sni: sni,
            wsPath: wsPath, wsHost: wsHost,
            serviceName: serviceName, authority: authority
        )
    }

    // MARK: - Trojan Parser

    /// `Name = trojan, host, port, password=..., sni=..., ...`
    private static func parseTrojanNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else { return nil }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else { return nil }

        var password = ""
        var transport = "tcp"
        var sni: String?
        var wsPath: String?
        var wsHost: String?
        var fingerprint: String?

        for i in 3 ..< parts.count {
            let kv = parts[i]
            let pair = kv.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = String(pair[0]).trimmingCharacters(in: .whitespaces).lowercased()
            let val = String(pair[1]).trimmingCharacters(in: .whitespaces)

            switch key {
            case "password": password = val
            case "transport", "network": transport = val
            case "sni": sni = val
            case "ws-path", "path": wsPath = val
            case "ws-host": wsHost = val
            case "fingerprint", "fp": fingerprint = val
            default: break
            }
        }

        guard !password.isEmpty else { result.warn("Trojan node missing password"); return nil }

        return .trojan(
            host: host, port: port, password: password,
            transport: transport, sni: sni,
            wsPath: wsPath, wsHost: wsHost, fingerprint: fingerprint,
            serviceName: nil, authority: nil
        )
    }

    // MARK: - VLESS Parser

    private static func parseVLESSNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else { return nil }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else { return nil }

        var uuid = ""
        var flow: String?
        var xtls = false
        var sni: String?
        var pbk: String?
        var transport = "tcp"
        var wsPath: String?
        var wsHost: String?
        var fingerprint: String?
        var shortId: String?
        var spiderX: String?

        for i in 3 ..< parts.count {
            let kv = parts[i]
            let pair = kv.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = String(pair[0]).trimmingCharacters(in: .whitespaces).lowercased()
            let val = String(pair[1]).trimmingCharacters(in: .whitespaces)

            switch key {
            case "uuid", "id": uuid = val
            case "flow": flow = val
            case "security": xtls = (val == "reality" || val == "xtls")
            case "sni": sni = val
            case "pbk": pbk = val
            case "transport", "type", "net": transport = val
            case "ws-path", "path": wsPath = val
            case "ws-host": wsHost = val
            case "fingerprint", "fp": fingerprint = val
            case "sid", "shortid": shortId = val
            case "spx", "spiderx": spiderX = val
            default: break
            }
        }

        guard !uuid.isEmpty else { result.warn("VLESS node missing uuid"); return nil }

        return .vless(
            host: host, port: port, uuid: uuid,
            flow: flow, xtls: xtls, sni: sni, pbk: pbk,
            transport: transport, wsPath: wsPath, wsHost: wsHost,
            fingerprint: fingerprint, shortId: shortId, spiderX: spiderX,
            serviceName: nil, authority: nil
        )
    }

    // MARK: - Hysteria 2 / TUIC / WireGuard Parsers

    private static func parseHysteria2Node(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3, let port = UInt16(parts[2]) else { return nil }
        let values = namedValues(parts.dropFirst(3))
        guard let password = values["password"], !password.isEmpty else {
            result.warn("Hysteria2 node missing password")
            return nil
        }
        return .hysteria2(
            host: parts[1], port: port, password: password,
            obfsOption: values["obfs"], obfsPassword: values["obfs-password"],
            sni: values["sni"], insecure: boolValue(values["insecure"])
        )
    }

    private static func parseTUICNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3, let port = UInt16(parts[2]) else { return nil }
        let values = namedValues(parts.dropFirst(3))
        guard let uuid = values["uuid"], !uuid.isEmpty,
              let password = values["password"], !password.isEmpty else {
            result.warn("TUIC node requires uuid and password")
            return nil
        }
        return .tuic(
            host: parts[1], port: port, uuid: uuid, password: password,
            congestionControl: values["congestion-control"] ?? "cubic",
            sni: values["sni"], alpn: values["alpn"],
            insecure: boolValue(values["insecure"])
        )
    }

    private static func parseWireGuardNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        let values = namedValues(parts.dropFirst())
        guard let privateKey = values["private-key"], !privateKey.isEmpty,
              let peerPublicKey = values["peer-public-key"], !peerPublicKey.isEmpty,
              let endpoint = values["endpoint"], !endpoint.isEmpty else {
            result.warn("WireGuard node requires endpoint, private-key, and peer-public-key")
            return nil
        }
        let reservedBytes = values["reserved"]?.split(separator: ":").compactMap {
            UInt8($0)
        }
        let addresses = values["addresses"]?.split(separator: "|").map(String.init)
        return .wireguard(
            privateKey: privateKey, peerPublicKey: peerPublicKey, endpoint: endpoint,
            presharedKey: values["preshared-key"], reservedBytes: reservedBytes,
            addresses: addresses, mtu: values["mtu"].flatMap(Int.init)
        )
    }

    private static func namedValues<S: Sequence>(_ tokens: S) -> [String: String]
    where S.Element == String {
        Dictionary(uniqueKeysWithValues: tokens.compactMap { token in
            let pair = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { return nil }
            return (
                String(pair[0]).trimmingCharacters(in: .whitespaces).lowercased(),
                String(pair[1]).trimmingCharacters(in: .whitespaces)
            )
        })
    }

    private static func boolValue(_ value: String?) -> Bool {
        guard let value else { return false }
        return ["true", "1", "yes"].contains(value.lowercased())
    }

    // MARK: - HTTP Proxy Parser

    private static func parseHTTPNode(
        parts: [String],
        into result: inout UnifiedConfigurationResult
    ) -> ProxyNodeConfiguration? {
        guard parts.count >= 3 else { return nil }

        let host = parts[1]
        guard let port = UInt16(parts[2]) else { return nil }

        // HTTP proxies map to a Shadowsocks‑like config with no encryption.
        return .shadowsocks(
            host: host, port: port,
            cipher: "none", password: "http",
            obfsMode: nil, obfsHost: nil
        )
    }

    // MARK: - [Rule] Block

    private static func parseRuleBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        // Built-in verdict keywords.  Any other target is a policy group
        // (or bare node) name and must survive into `policyBindings`.
        let reservedTargets: Set<String> = [
            "DIRECT", "REJECT", "BLOCK", "PROXY", "FINAL", "MATCH", ""
        ]

        for line in lines {
            let parts = splitCommaSeparated(line)

            guard parts.count >= 2 else {
                result.warn("Skipping malformed rule: \(line)")
                continue
            }

            let ruleType = parts[0].uppercased()
            let isFinal = ruleType == "FINAL" || ruleType == "MATCH"

            // FINAL / MATCH carry the target in the *second* column; all
            // other rules use the third.  Previously FINAL,DIRECT was
            // silently misread as the default PROXY verdict.
            let rawTarget: String = isFinal
                ? parts[1].trimmingCharacters(in: .whitespaces)
                : (parts.count >= 3
                    ? parts[2].trimmingCharacters(in: .whitespaces)
                    : "PROXY")
            let targetStr = rawTarget.uppercased()

            let decision: RoutingDecision = targetStr == "DIRECT" ? .direct
                : targetStr == "REJECT" || targetStr == "BLOCK" ? .block
                : .proxy

            switch ruleType {
            case "DOMAIN-SUFFIX":
                let pattern = parts[1].trimmingCharacters(in: .whitespaces)
                result.rules.append(.domainSuffix(pattern, decision: decision))

            case "DOMAIN-KEYWORD":
                let pattern = parts[1].trimmingCharacters(in: .whitespaces)
                result.rules.append(.domainKeyword(pattern, decision: decision))

            case "DOMAIN":
                let pattern = parts[1].trimmingCharacters(in: .whitespaces)
                result.rules.append(.domainSuffix(pattern, decision: decision))

            case "IP-CIDR", "IP-CIDR6":
                let cidr = parts[1].trimmingCharacters(in: .whitespaces)
                let parts = cidr.split(separator: "/", maxSplits: 1)
                if parts.count == 2,
                   let prefixLen = Int(parts[1]),
                   let network = parseIPv4ToUInt32(String(parts[0])) {
                    result.rules.append(.ipv4CIDR(
                        network: network, prefixLength: prefixLen,
                        decision: decision
                    ))
                } else {
                    result.warn("Failed to parse CIDR: \(cidr)")
                }

            case "GEOIP":
                let country = parts[1].trimmingCharacters(in: .whitespaces)
                result.rules.append(.domainKeyword(
                    country.lowercased(), decision: decision
                ))

            case "USER-AGENT":
                let pattern = parts[1].trimmingCharacters(in: .whitespaces)
                result.rules.append(.userAgent(pattern: pattern, decision: decision))

            case "FINAL", "MATCH":
                result.rules.append(.domainSuffix("", decision: decision))

            default:
                result.warn("Unknown rule type: \(ruleType)")
            }

            // Preserve the policy group (or bare node) name selected by
            // this rule.  `RoutingDecision` has no slot for it, so without
            // this binding every proxy decision would collapse onto one
            // global default group.
            guard !reservedTargets.contains(targetStr) else { continue }
            let bindingKind: RoutingPolicyBinding.MatchKind?
            switch ruleType {
            case "DOMAIN-SUFFIX", "DOMAIN":  bindingKind = .domainSuffix
            case "DOMAIN-KEYWORD", "GEOIP": bindingKind = .domainKeyword
            case "FINAL", "MATCH":          bindingKind = .final
            default:                        bindingKind = nil
            }
            if let bindingKind {
                result.policyBindings.append(RoutingPolicyBinding(
                    kind: bindingKind,
                    pattern: bindingKind == .final
                        ? "" : parts[1].trimmingCharacters(in: .whitespaces),
                    groupName: rawTarget
                ))
            }
        }
    }

    // MARK: - [Host] Block

    private static func parseHostBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let host = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let ip   = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            guard !host.isEmpty, !ip.isEmpty else { continue }
            result.hosts[host] = ip
        }
    }

    // MARK: - [Script] Block

    /// Parses `[Script]` sections into dumb metadata dictionaries.
    ///
    /// Each line contains a script path and key=value attributes
    /// (e.g. `type=cron, cronexpr="0 8 * * *"`).
    private static func parseScriptBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            // Script lines: path, key=value, key=value, ...
            // e.g.: "MyScript.js, type=cron, cronexpr=0 8 * * *"
            let tokens = splitCommaSeparated(line)
            guard let path = tokens.first, !path.isEmpty else { continue }

            var entry: [String: String] = ["path": path]
            for i in 1 ..< tokens.count {
                let token = tokens[i]
                if let eq = token.firstIndex(of: "=") {
                    let k = String(token[..<eq]).trimmingCharacters(in: .whitespaces)
                    let v = String(token[token.index(after: eq)...])
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                        .trimmingCharacters(in: .whitespaces)
                    if !k.isEmpty { entry[k] = v }
                }
            }
            if entry.count > 1 { result.scriptConfigs.append(entry) }
        }
    }

    // MARK: - [Proxy Group] Block

    /// Parses `[Proxy Group]` sections for dynamic routing groups.
    ///
    /// Format:
    /// ```
    /// [Proxy Group]
    /// AutoGroup = url-test, NodeA, NodeB, NodeC, url=http://cp.cloudflare.com/, interval=300, tolerance=50
    /// ManualGroup = select, NodeA, NodeB
    /// ```
    private static func parseProxyGroupBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else { continue }

            let name = line[..<eq].trimmingCharacters(in: .whitespaces)
            let valueStr = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            let parts = splitCommaSeparated(String(valueStr))

            guard parts.count >= 2 else {
                result.warn("Skipping malformed proxy group: \(name)")
                continue
            }

            let type = parts[0].lowercased()

            // Collect options (node/group names) and key=value params.
            var options: [String] = []
            var urlStr: String?
            var interval: TimeInterval = 300
            var tolerance = 100

            for i in 1 ..< parts.count {
                let token = parts[i].trimmingCharacters(in: .whitespaces)
                if token.hasPrefix("url=") {
                    urlStr = String(token.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                } else if token.hasPrefix("interval=") {
                    interval = TimeInterval(
                        String(token.dropFirst(9)).trimmingCharacters(in: .whitespaces)
                    ) ?? 300
                } else if token.hasPrefix("tolerance=") {
                    tolerance = Int(
                        String(token.dropFirst(10)).trimmingCharacters(in: .whitespaces)
                    ) ?? 100
                } else if !token.isEmpty {
                    options.append(token)
                }
            }

            guard !options.isEmpty else {
                result.warn("Proxy group '\(name)' has no options")
                continue
            }

            result.proxyGroups.append(ParsedProxyGroup(
                name: String(name),
                type: type,
                options: options,
                url: urlStr,
                interval: interval,
                tolerance: tolerance
            ))
        }
    }

    // MARK: - [MITM] Block

    private static func parseMitmBlock(
        _ lines: [String],
        into result: inout UnifiedConfigurationResult
    ) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)

            if key == "hostname" {
                result.mitmHostnames = splitCommaSeparated(String(value))
            }
        }
    }

    // MARK: - Helpers

    /// Parses an IPv4 address string into a host‑byte‑order `UInt32`.
    internal static func parseIPv4ToUInt32(_ string: String) -> UInt32? {
        let octets = string.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var result: UInt32 = 0
        for (i, octet) in octets.enumerated() {
            guard let val = UInt8(octet), String(val) == String(octet) else { return nil }
            result |= UInt32(val) << ((3 - i) * 8)
        }
        return result
    }

    /// Splits a comma‑separated string, trimming whitespace from each element.
    internal static func splitCommaSeparated(_ string: String) -> [String] {
        string.components(separatedBy: ",").map {
            $0.trimmingCharacters(in: .whitespaces)
        }.filter { !$0.isEmpty }
    }
}

// MARK: - Manifest Merging

extension UnifiedConfigurationResult {

    /// Merges another manifest into this one, aggregating all
    /// collections without dropping any data.
    ///
    /// Rules, nodes, groups, hosts, scripts, DNS servers, bypass
    /// domains, and MITM hostnames are all appended.
    public func merging(_ other: UnifiedConfigurationResult) -> UnifiedConfigurationResult {
        var merged = self
        merged.nodes.append(contentsOf: other.nodes)
        merged.namedNodes.merge(other.namedNodes) { _, new in new }
        merged.rules.append(contentsOf: other.rules)
        merged.proxyGroups.append(contentsOf: other.proxyGroups)
        merged.policyBindings.append(contentsOf: other.policyBindings)
        if merged.defaultGroupName == nil {
            merged.defaultGroupName = other.defaultGroupName
        }
        merged.hosts.merge(other.hosts) { _, new in new }
        merged.scriptConfigs.append(contentsOf: other.scriptConfigs)
        merged.dnsServers.append(contentsOf: other.dnsServers)
        merged.bypassDomains.append(contentsOf: other.bypassDomains)
        merged.mitmHostnames.append(contentsOf: other.mitmHostnames)
        merged.diagnostics.append(contentsOf: other.diagnostics)
        return merged
    }
}
