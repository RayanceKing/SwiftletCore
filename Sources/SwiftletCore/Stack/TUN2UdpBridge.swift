import Foundation

public struct UdpEIMEndpoint: Sendable, Hashable, CustomStringConvertible {
    public let sourceAddress: IPAddress
    public var sourceIP: IPv4Address? { sourceAddress.ipv4Address }
    public var sourceIPv6: IPv6Address? { sourceAddress.ipv6Address }
    public let sourcePort: UInt16

    public init(sourceIP: IPv4Address, sourcePort: UInt16) {
        self.sourceAddress = .ipv4(sourceIP)
        self.sourcePort = sourcePort
    }

    public init(sourceIPv6: IPv6Address, sourcePort: UInt16) {
        self.sourceAddress = .ipv6(sourceIPv6)
        self.sourcePort = sourcePort
    }

    public var description: String { "\(sourceAddress):\(sourcePort)" }
}

public struct UdpBridgeSessionKey: Sendable, Hashable, CustomStringConvertible {
    public let sourceAddress: IPAddress
    public let sourcePort: UInt16
    public let destinationAddress: IPAddress
    public let destinationPort: UInt16

    public var sourceIP: IPv4Address? { sourceAddress.ipv4Address }
    public var destinationIP: IPv4Address? { destinationAddress.ipv4Address }
    public var sourceIPv6: IPv6Address? { sourceAddress.ipv6Address }
    public var destinationIPv6: IPv6Address? { destinationAddress.ipv6Address }

    public init(sourceIP: IPv4Address, sourcePort: UInt16,
                destinationIP: IPv4Address, destinationPort: UInt16) {
        self.init(sourceAddress: .ipv4(sourceIP), sourcePort: sourcePort,
                  destinationAddress: .ipv4(destinationIP), destinationPort: destinationPort)
    }

    public init(sourceIPv6: IPv6Address, sourcePort: UInt16,
                destinationIPv6: IPv6Address, destinationPort: UInt16) {
        self.init(sourceAddress: .ipv6(sourceIPv6), sourcePort: sourcePort,
                  destinationAddress: .ipv6(destinationIPv6), destinationPort: destinationPort)
    }

    public init(sourceAddress: IPAddress, sourcePort: UInt16,
                destinationAddress: IPAddress, destinationPort: UInt16) {
        self.sourceAddress = sourceAddress
        self.sourcePort = sourcePort
        self.destinationAddress = destinationAddress
        self.destinationPort = destinationPort
    }

    public var eim: UdpEIMEndpoint {
        switch sourceAddress {
        case .ipv4(let address): UdpEIMEndpoint(sourceIP: address, sourcePort: sourcePort)
        case .ipv6(let address): UdpEIMEndpoint(sourceIPv6: address, sourcePort: sourcePort)
        }
    }

    public var reversed: UdpBridgeSessionKey {
        UdpBridgeSessionKey(sourceAddress: destinationAddress, sourcePort: destinationPort,
                            destinationAddress: sourceAddress, destinationPort: sourcePort)
    }

    public var description: String {
        "\(sourceAddress):\(sourcePort) → \(destinationAddress):\(destinationPort)"
    }
}

public final class UdpBridgeSession: @unchecked Sendable {
    public let eim: UdpEIMEndpoint
    public let createdAt = Date()
    public private(set) var lastActivity = Date()
    public var flows: Set<UdpBridgeSessionKey> = []
    public var outboundChannelID: String?

    public init(eim: UdpEIMEndpoint) { self.eim = eim }

    public convenience init(key: UdpBridgeSessionKey) {
        self.init(eim: key.eim)
        self.flows = [key]
    }

    public func markActivity() { lastActivity = Date() }
    public func registerFlow(_ key: UdpBridgeSessionKey) { flows.insert(key) }
}

public final class UdpBridgeSessionRegistry: @unchecked Sendable {
    private var eimStorage: [UdpEIMEndpoint: UdpBridgeSession] = [:]
    private var eifIndex: [UdpBridgeSessionKey: UdpEIMEndpoint] = [:]
    private let lock = NSRecursiveLock()

    public init() {}

    public func lookup(eim: UdpEIMEndpoint) -> UdpBridgeSession? {
        lock.lock(); defer { lock.unlock() }
        return eimStorage[eim]
    }

    public func lookup(_ key: UdpBridgeSessionKey) -> UdpBridgeSession? {
        lookup(eim: key.eim)
    }

    public func lookup(reverseOf key: UdpBridgeSessionKey) -> UdpBridgeSession? {
        lookup(key.reversed)
    }

    public func lookupUnsolicited(dstIP: IPv4Address, dstPort: UInt16) -> UdpBridgeSession? {
        lookupUnsolicited(dstAddress: .ipv4(dstIP), dstPort: dstPort)
    }

    public func lookupUnsolicited(dstAddress: IPAddress, dstPort: UInt16) -> UdpBridgeSession? {
        lock.lock(); defer { lock.unlock() }
        for (key, eim) in eifIndex where key.destinationAddress == dstAddress && key.destinationPort == dstPort {
            return eimStorage[eim]
        }
        return nil
    }

    @discardableResult
    public func register(_ session: UdpBridgeSession) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let isNew = eimStorage[session.eim] == nil
        eimStorage[session.eim] = session
        for flow in session.flows { eifIndex[flow] = session.eim }
        return isNew
    }

    @discardableResult
    public func registerFlow(_ key: UdpBridgeSessionKey, in session: UdpBridgeSession) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let isNew = session.flows.insert(key).inserted
        eifIndex[key] = session.eim
        return isNew
    }

    @discardableResult
    public func remove(eim: UdpEIMEndpoint) -> UdpBridgeSession? {
        lock.lock(); defer { lock.unlock() }
        guard let session = eimStorage.removeValue(forKey: eim) else { return nil }
        for flow in session.flows { eifIndex.removeValue(forKey: flow) }
        return session
    }

    @discardableResult
    public func remove(_ key: UdpBridgeSessionKey) -> UdpBridgeSession? {
        lock.lock(); defer { lock.unlock() }
        guard let session = eimStorage[key.eim] else { return nil }
        session.flows.remove(key)
        eifIndex.removeValue(forKey: key)
        if session.flows.isEmpty { eimStorage.removeValue(forKey: key.eim) }
        return session
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return eimStorage.count
    }

    public var totalFlows: Int {
        lock.lock(); defer { lock.unlock() }
        return eifIndex.count
    }

    public var isEmpty: Bool { count == 0 }

    public func removeAll() {
        lock.lock(); defer { lock.unlock() }
        eimStorage.removeAll()
        eifIndex.removeAll()
    }

    @discardableResult
    public func purgeIdle(olderThan cutoff: Date) -> Int {
        lock.lock(); defer { lock.unlock() }
        let stale = eimStorage.filter { $0.value.lastActivity < cutoff }
        for (eim, session) in stale {
            for flow in session.flows { eifIndex.removeValue(forKey: flow) }
            eimStorage.removeValue(forKey: eim)
        }
        return stale.count
    }
}

public struct UDPHeader: Sendable, Equatable {
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let length: UInt16
    public let checksum: UInt16
    public let payload: Data
    public static let headerSize = 8
}

public enum UDPParser {
    public enum ParseError: Error, Sendable, Equatable {
        case insufficientData(needed: Int, available: Int)
        case invalidLength(Int)
        case lengthMismatch(declared: Int, actual: Int)
    }

    public static func parse(_ data: Data) throws -> UDPHeader {
        guard data.count >= UDPHeader.headerSize else {
            throw ParseError.insufficientData(needed: UDPHeader.headerSize, available: data.count)
        }
        let sourcePort = UInt16(data[0]) << 8 | UInt16(data[1])
        let destinationPort = UInt16(data[2]) << 8 | UInt16(data[3])
        let length = UInt16(data[4]) << 8 | UInt16(data[5])
        let checksum = UInt16(data[6]) << 8 | UInt16(data[7])
        guard length >= UInt16(UDPHeader.headerSize) else {
            throw ParseError.invalidLength(Int(length))
        }
        guard Int(length) == data.count else {
            throw ParseError.lengthMismatch(declared: Int(length), actual: data.count)
        }
        return UDPHeader(sourcePort: sourcePort, destinationPort: destinationPort,
                         length: length, checksum: checksum,
                         payload: data.subdata(in: UDPHeader.headerSize ..< data.count))
    }
}

private struct ChecksumAccumulator {
    private var value: UInt32 = 0
    mutating func add(_ word: UInt16) { value &+= UInt32(word) }
    mutating func add(bytes: [UInt8]) {
        var index = 0
        while index + 1 < bytes.count {
            value &+= (UInt32(bytes[index]) << 8) | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { value &+= UInt32(bytes[index]) << 8 }
    }
    mutating func finalize() -> UInt16 {
        while (value >> 16) != 0 { value = (value & 0xffff) + (value >> 16) }
        return ~UInt16(truncatingIfNeeded: value)
    }
}

public enum UDPChecksum {
    public static func computeIPv4(sourceAddr: IPv4Address, destAddr: IPv4Address,
                                   udpSegment: [UInt8]) -> UInt16 {
        var sum = ChecksumAccumulator()
        sum.add(bytes: sourceAddr.bytes)
        sum.add(bytes: destAddr.bytes)
        sum.add(17)
        sum.add(UInt16(truncatingIfNeeded: udpSegment.count))
        sum.add(bytes: udpSegment)
        let checksum = sum.finalize()
        return checksum == 0 ? UInt16.max : checksum
    }

    public static func computeIPv6(sourceAddr: IPv6Address, destAddr: IPv6Address,
                                   udpSegment: [UInt8]) -> UInt16 {
        var sum = ChecksumAccumulator()
        sum.add(bytes: sourceAddr.bytes)
        sum.add(bytes: destAddr.bytes)
        let length = UInt32(udpSegment.count)
        sum.add(UInt16(truncatingIfNeeded: length >> 16))
        sum.add(UInt16(truncatingIfNeeded: length))
        sum.add(0)
        sum.add(17)
        sum.add(bytes: udpSegment)
        let checksum = sum.finalize()
        return checksum == 0 ? UInt16.max : checksum
    }
}

public enum UDPPacketBuilder {
    public static func buildInboundUdpPacket(srcIP: IPv4Address, srcPort: UInt16,
        dstIP: IPv4Address, dstPort: UInt16, payload: Data) -> Data {
        buildInboundUdpPacket(source: .ipv4(srcIP), sourcePort: srcPort,
                              destination: .ipv4(dstIP), destinationPort: dstPort, payload: payload)
    }

    public static func buildInboundUdpPacket(srcIPv6: IPv6Address, srcPort: UInt16,
        dstIPv6: IPv6Address, dstPort: UInt16, payload: Data) -> Data {
        buildInboundUdpPacket(source: .ipv6(srcIPv6), sourcePort: srcPort,
                              destination: .ipv6(dstIPv6), destinationPort: dstPort, payload: payload)
    }

    public static func buildInboundUdpPacket(source: IPAddress, sourcePort: UInt16,
        destination: IPAddress, destinationPort: UInt16, payload: Data) -> Data {
        let udpLength = UDPHeader.headerSize + payload.count
        precondition(udpLength <= Int(UInt16.max))
        var udp = [UInt8](repeating: 0, count: udpLength)
        udp[0] = UInt8(sourcePort >> 8); udp[1] = UInt8(truncatingIfNeeded: sourcePort)
        udp[2] = UInt8(destinationPort >> 8); udp[3] = UInt8(truncatingIfNeeded: destinationPort)
        udp[4] = UInt8(udpLength >> 8); udp[5] = UInt8(truncatingIfNeeded: udpLength)
        udp.replaceSubrange(8 ..< udpLength, with: payload)

        switch (source, destination) {
        case (.ipv4(let src), .ipv4(let dst)):
            let checksum = UDPChecksum.computeIPv4(sourceAddr: src, destAddr: dst, udpSegment: udp)
            udp[6] = UInt8(checksum >> 8); udp[7] = UInt8(truncatingIfNeeded: checksum)
            let totalLength = 20 + udpLength
            var packet = [UInt8](repeating: 0, count: totalLength)
            packet[0] = 0x45; packet[2] = UInt8(totalLength >> 8)
            packet[3] = UInt8(truncatingIfNeeded: totalLength); packet[8] = 64; packet[9] = 17
            packet.replaceSubrange(12 ..< 16, with: src.bytes)
            packet.replaceSubrange(16 ..< 20, with: dst.bytes)
            packet.replaceSubrange(20 ..< totalLength, with: udp)
            return Data(packet)
        case (.ipv6(let src), .ipv6(let dst)):
            let checksum = UDPChecksum.computeIPv6(sourceAddr: src, destAddr: dst, udpSegment: udp)
            udp[6] = UInt8(checksum >> 8); udp[7] = UInt8(truncatingIfNeeded: checksum)
            var packet = [UInt8](repeating: 0, count: 40 + udpLength)
            packet[0] = 0x60; packet[4] = UInt8(udpLength >> 8)
            packet[5] = UInt8(truncatingIfNeeded: udpLength); packet[6] = 17; packet[7] = 64
            packet.replaceSubrange(8 ..< 24, with: src.bytes)
            packet.replaceSubrange(24 ..< 40, with: dst.bytes)
            packet.replaceSubrange(40 ..< packet.count, with: udp)
            return Data(packet)
        default:
            preconditionFailure("Address family mismatch")
        }
    }
}

public final class TUN2UdpBridge: @unchecked Sendable {
    public enum ProcessResult: Sendable {
        case forward(eim: UdpEIMEndpoint, session: UdpBridgeSessionKey, payload: Data, isNewMapping: Bool)
        case reply(Data)
        case none
    }

    public let registry = UdpBridgeSessionRegistry()
    public var idleTimeout: TimeInterval = 30
    public init() {}

    @discardableResult
    public func processInbound(_ data: Data) throws -> ProcessResult {
        let packet = try IPPacketParser.parse(data)
        guard packet.protocolNumber == .udp else { return .none }
        let (source, destination) = extractAddresses(from: packet)
        var buffer = packet.payload
        guard let bytes = buffer.readBytes(length: buffer.readableBytes) else { return .none }
        let udp = try UDPParser.parse(Data(bytes))
        let key = UdpBridgeSessionKey(sourceAddress: source, sourcePort: udp.sourcePort,
                                      destinationAddress: destination, destinationPort: udp.destinationPort)
        let eim = key.eim
        let session: UdpBridgeSession
        let isNewMapping: Bool
        if let existing = registry.lookup(eim: eim) {
            session = existing; isNewMapping = false; registry.registerFlow(key, in: session)
        } else {
            session = UdpBridgeSession(key: key); isNewMapping = true; registry.register(session)
        }
        session.markActivity()
        return .forward(eim: eim, session: key, payload: udp.payload, isNewMapping: isNewMapping)
    }

    public func processUnsolicitedInbound(fromRemoteIP srcIP: IPv4Address, fromRemotePort srcPort: UInt16,
        toProxyIP dstIP: IPv4Address, toProxyPort dstPort: UInt16, payload: Data) -> ProcessResult {
        processUnsolicitedInbound(from: .ipv4(srcIP), fromPort: srcPort, to: .ipv4(dstIP), toPort: dstPort, payload: payload)
    }

    public func processUnsolicitedInbound(fromRemoteIPv6 srcIP: IPv6Address, fromRemotePort srcPort: UInt16,
        toProxyIPv6 dstIP: IPv6Address, toProxyPort dstPort: UInt16, payload: Data) -> ProcessResult {
        processUnsolicitedInbound(from: .ipv6(srcIP), fromPort: srcPort, to: .ipv6(dstIP), toPort: dstPort, payload: payload)
    }

    private func processUnsolicitedInbound(from src: IPAddress, fromPort srcPort: UInt16,
        to dst: IPAddress, toPort dstPort: UInt16, payload: Data) -> ProcessResult {
        guard let session = registry.lookupUnsolicited(dstAddress: dst, dstPort: dstPort) else { return .none }
        session.markActivity()
        return .reply(UDPPacketBuilder.buildInboundUdpPacket(source: src, sourcePort: srcPort,
            destination: session.eim.sourceAddress, destinationPort: session.eim.sourcePort, payload: payload))
    }

    public func buildReply(for key: UdpBridgeSessionKey, payload: Data) -> Data {
        UDPPacketBuilder.buildInboundUdpPacket(source: key.destinationAddress, sourcePort: key.destinationPort,
            destination: key.sourceAddress, destinationPort: key.sourcePort, payload: payload)
    }

    public static func buildInboundUdpPacket(srcIP: IPv4Address, srcPort: UInt16,
        dstIP: IPv4Address, dstPort: UInt16, payload: Data) -> Data {
        UDPPacketBuilder.buildInboundUdpPacket(srcIP: srcIP, srcPort: srcPort,
                                               dstIP: dstIP, dstPort: dstPort, payload: payload)
    }

    @discardableResult
    public func purgeIdle() -> Int {
        registry.purgeIdle(olderThan: Date().addingTimeInterval(-idleTimeout))
    }

    private func extractAddresses(from packet: IPPacket) -> (IPAddress, IPAddress) {
        switch packet {
        case .ipv4(let header): (.ipv4(header.sourceAddress), .ipv4(header.destinationAddress))
        case .ipv6(let header): (.ipv6(header.sourceAddress), .ipv6(header.destinationAddress))
        }
    }
}
