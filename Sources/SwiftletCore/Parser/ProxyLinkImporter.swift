import Foundation

/// Imports proxy share links into the configuration format consumed by
/// `UnifiedConfigurationParser`.
public enum ProxyLinkImporter {
    public struct Result: Sendable, Equatable {
        public let proxyLines: [String]
        public let rejectedCount: Int

        public init(proxyLines: [String], rejectedCount: Int) {
            self.proxyLines = proxyLines
            self.rejectedCount = rejectedCount
        }
    }

    /// Parses one or more share links.  A Base64-encoded subscription body is
    /// decoded once and then processed as newline-delimited links.
    public static func `import`(_ text: String) -> Result {
        let links = extractLinks(from: text)
        var lines: [String] = []
        var rejected = 0
        var usedNames = Set<String>()

        for (index, link) in links.enumerated() {
            guard let node = SubscriptionParser.parse(uri: link) else {
                rejected += 1
                continue
            }

            let name = uniqueName(
                preferredName(from: link, fallback: "\(node.label) \(index + 1)"),
                usedNames: &usedNames
            )
            lines.append(node.configurationLine(named: name))
        }

        return Result(proxyLines: lines, rejectedCount: rejected)
    }

    /// Inserts generated proxy lines into an existing Surge/Loon-style
    /// configuration.  The operation is deliberately textual so comments and
    /// unrelated sections remain untouched.
    public static func appending(_ proxyLines: [String], to configuration: String) -> String {
        guard !proxyLines.isEmpty else { return configuration }

        var lines = configuration.components(separatedBy: .newlines)
        let insertion = proxyLines + [""]
        if let proxyIndex = lines.firstIndex(where: {
            $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "[proxy]"
        }) {
            let nextSection = lines[(proxyIndex + 1)...].firstIndex(where: {
                let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.hasPrefix("[") && trimmed.hasSuffix("]")
            }) ?? lines.endIndex
            lines.insert(contentsOf: insertion, at: nextSection)
        } else {
            if !lines.isEmpty, !lines.last!.isEmpty { lines.append("") }
            lines.append("[Proxy]")
            lines.append(contentsOf: insertion)
        }
        return lines.joined(separator: "\n")
    }

    private static func extractLinks(from text: String) -> [String] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        let directLinks = trimmed
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { isProxyLink($0) }
        if !directLinks.isEmpty { return directLinks }

        guard let decoded = decodeBase64(trimmed) else { return [trimmed] }
        return decoded
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { isProxyLink($0) }
    }

    private static func isProxyLink(_ value: String) -> Bool {
        let lowercased = value.lowercased()
        return ["ss://", "ssr://", "vmess://", "vless://", "trojan://",
                "hysteria2://", "hy2://", "tuic://", "snell://",
                "wireguard://", "wg://"].contains { lowercased.hasPrefix($0) }
    }

    private static func decodeBase64(_ value: String) -> String? {
        var padded = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder > 0 { padded += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: padded) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func preferredName(from link: String, fallback: String) -> String {
        guard let fragment = link.split(separator: "#", maxSplits: 1).dropFirst().first else {
            return fallback
        }
        let decoded = String(fragment).removingPercentEncoding ?? String(fragment)
        let sanitized = decoded
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "=", with: "-")
            .replacingOccurrences(of: ",", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return sanitized.isEmpty ? fallback : sanitized
    }

    private static func uniqueName(_ base: String, usedNames: inout Set<String>) -> String {
        guard usedNames.contains(base) else {
            usedNames.insert(base)
            return base
        }
        var number = 2
        while usedNames.contains("\(base) \(number)") { number += 1 }
        let name = "\(base) \(number)"
        usedNames.insert(name)
        return name
    }
}

private extension ProxyNodeConfiguration {
    func configurationLine(named name: String) -> String {
        func optional(_ key: String, _ value: String?) -> [String] {
            value.map { ["\(key)=\($0)"] } ?? []
        }

        let fields: [String]
        switch self {
        case let .shadowsocks(host, port, cipher, password, obfsMode, obfsHost):
            fields = ["ss", host, "\(port)", cipher, password]
                + optional("obfs", obfsMode) + optional("obfs-host", obfsHost)
        case let .shadowsocksr(host, port, cipher, password, protocolMode, protocolParam, obfsMode, obfsParam):
            fields = ["ssr", host, "\(port)", "encrypt-method=\(cipher)", "password=\(password)", "protocol=\(protocolMode)", "obfs=\(obfsMode)"]
                + optional("protocol-param", protocolParam) + optional("obfs-param", obfsParam)
        case let .vmess(host, port, uuid, alterId, transport, tls, sni, wsPath, wsHost, serviceName, authority):
            fields = ["vmess", host, "\(port)", "uuid=\(uuid)", "alterId=\(alterId)", "transport=\(transport)", "tls=\(tls)"]
                + optional("sni", sni) + optional("ws-path", wsPath) + optional("ws-host", wsHost)
                + optional("serviceName", serviceName) + optional("authority", authority)
        case let .vless(host, port, uuid, flow, xtls, sni, pbk, transport, wsPath, wsHost, fingerprint, shortId, spiderX, serviceName, authority):
            fields = ["vless", host, "\(port)", "uuid=\(uuid)", "transport=\(transport)", "security=\(xtls ? "reality" : "none")"]
                + optional("flow", flow) + optional("sni", sni) + optional("pbk", pbk)
                + optional("ws-path", wsPath) + optional("ws-host", wsHost) + optional("fingerprint", fingerprint)
                + optional("sid", shortId) + optional("spx", spiderX) + optional("serviceName", serviceName) + optional("authority", authority)
        case let .trojan(host, port, password, transport, sni, wsPath, wsHost, fingerprint, serviceName, authority):
            fields = ["trojan", host, "\(port)", "password=\(password)", "transport=\(transport)"]
                + optional("sni", sni) + optional("ws-path", wsPath) + optional("ws-host", wsHost)
                + optional("fingerprint", fingerprint) + optional("serviceName", serviceName) + optional("authority", authority)
        case let .hysteria2(host, port, password, obfsOption, obfsPassword, sni, insecure):
            fields = ["hysteria2", host, "\(port)", "password=\(password)", "insecure=\(insecure)"]
                + optional("obfs", obfsOption) + optional("obfs-password", obfsPassword) + optional("sni", sni)
        case let .tuic(host, port, uuid, password, congestionControl, sni, alpn, insecure):
            fields = ["tuic", host, "\(port)", "uuid=\(uuid)", "password=\(password)", "congestion-control=\(congestionControl)", "insecure=\(insecure)"]
                + optional("sni", sni) + optional("alpn", alpn)
        case let .snell(host, port, psk, version):
            fields = ["snell", host, "\(port)", "psk=\(psk)", "version=\(version)"]
        case let .wireguard(privateKey, peerPublicKey, endpoint, presharedKey, reservedBytes, addresses, mtu):
            fields = ["wireguard", "endpoint=\(endpoint)", "private-key=\(privateKey)", "peer-public-key=\(peerPublicKey)"]
                + optional("preshared-key", presharedKey)
                + optional("reserved", reservedBytes?.map(String.init).joined(separator: ":"))
                + optional("addresses", addresses?.joined(separator: "|"))
                + optional("mtu", mtu.map(String.init))
        }
        return "\(name) = \(fields.joined(separator: ", "))"
    }
}
