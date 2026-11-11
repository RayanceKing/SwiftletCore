import Foundation

public enum WireGuardMessageType: UInt32, Sendable {
    case initiation = 1
    case response = 2
    case cookieReply = 3
    case transport = 4
}

public enum WireGuardMessages {
    public static let initiationSize = 148
    public static let responseSize = 92
    public static let keySize = 32
    public static let macSize = 16
    public static let aeadTagSize = 16
    public static let encryptedTimestampSize = 28
    public static let encryptedStaticSize = 48
    public static let encryptedNothingSize = 16
    public static let transportHeaderSize = 16

    public struct ParsedInitiation: Sendable {
        public let senderIndex: UInt32
        public let ephemeralPubKey: Data
        public let encryptedStatic: Data
        public let encryptedTimestamp: Data
        public let mac1: Data
        public let mac2: Data
    }

    public struct ParsedResponse: Sendable {
        public let senderIndex: UInt32
        public let receiverIndex: UInt32
        public let ephemeralPubKey: Data
        public let encryptedNothing: Data
        public let mac1: Data
        public let mac2: Data
    }

    public struct ParsedTransport: Sendable {
        public let receiverIndex: UInt32
        public let counter: UInt64
        public let encryptedPayload: Data
    }

    public static func buildInitiation(
        senderIndex: UInt32,
        ephemeralPubKey: Data,
        encryptedStatic: Data,
        encryptedTimestamp: Data,
        mac1: Data = Data(repeating: 0, count: macSize),
        mac2: Data = Data(repeating: 0, count: macSize)
    ) -> Data {
        precondition(ephemeralPubKey.count == keySize)
        precondition(encryptedStatic.count == encryptedStaticSize)
        precondition(encryptedTimestamp.count == encryptedTimestampSize)
        precondition(mac1.count == macSize && mac2.count == macSize)
        var data = Data(capacity: initiationSize)
        data.appendLE(WireGuardMessageType.initiation.rawValue)
        data.appendLE(senderIndex)
        data.append(ephemeralPubKey)
        data.append(encryptedStatic)
        data.append(encryptedTimestamp)
        data.append(mac1)
        data.append(mac2)
        return data
    }

    public static func buildResponse(
        senderIndex: UInt32,
        receiverIndex: UInt32,
        ephemeralPubKey: Data,
        encryptedNothing: Data,
        mac1: Data = Data(repeating: 0, count: macSize),
        mac2: Data = Data(repeating: 0, count: macSize)
    ) -> Data {
        precondition(ephemeralPubKey.count == keySize)
        precondition(encryptedNothing.count == encryptedNothingSize)
        precondition(mac1.count == macSize && mac2.count == macSize)
        var data = Data(capacity: responseSize)
        data.appendLE(WireGuardMessageType.response.rawValue)
        data.appendLE(senderIndex)
        data.appendLE(receiverIndex)
        data.append(ephemeralPubKey)
        data.append(encryptedNothing)
        data.append(mac1)
        data.append(mac2)
        return data
    }

    public static func messageType(from data: Data) -> WireGuardMessageType? {
        guard data.count >= 4 else { return nil }
        return WireGuardMessageType(rawValue: data.readUInt32LE(at: 0))
    }

    public static func parseInitiation(_ data: Data) -> ParsedInitiation? {
        guard data.count == initiationSize, messageType(from: data) == .initiation else { return nil }
        var offset = 4
        let sender = data.readUInt32LE(at: offset); offset += 4
        let ephemeral = data.subdata(in: offset ..< offset + keySize); offset += keySize
        let encryptedStatic = data.subdata(in: offset ..< offset + encryptedStaticSize); offset += encryptedStaticSize
        let encryptedTimestamp = data.subdata(in: offset ..< offset + encryptedTimestampSize); offset += encryptedTimestampSize
        let mac1 = data.subdata(in: offset ..< offset + macSize); offset += macSize
        let mac2 = data.subdata(in: offset ..< offset + macSize)
        return ParsedInitiation(senderIndex: sender, ephemeralPubKey: ephemeral,
                                encryptedStatic: encryptedStatic, encryptedTimestamp: encryptedTimestamp,
                                mac1: mac1, mac2: mac2)
    }

    public static func parseResponse(_ data: Data) -> ParsedResponse? {
        guard data.count == responseSize, messageType(from: data) == .response else { return nil }
        var offset = 4
        let sender = data.readUInt32LE(at: offset); offset += 4
        let receiver = data.readUInt32LE(at: offset); offset += 4
        let ephemeral = data.subdata(in: offset ..< offset + keySize); offset += keySize
        let encryptedNothing = data.subdata(in: offset ..< offset + encryptedNothingSize); offset += encryptedNothingSize
        let mac1 = data.subdata(in: offset ..< offset + macSize); offset += macSize
        let mac2 = data.subdata(in: offset ..< offset + macSize)
        return ParsedResponse(senderIndex: sender, receiverIndex: receiver,
                              ephemeralPubKey: ephemeral, encryptedNothing: encryptedNothing,
                              mac1: mac1, mac2: mac2)
    }

    public static func buildTransportData(
        receiverIndex: UInt32,
        counter: UInt64,
        encryptedPayload: Data
    ) -> Data {
        var data = Data(capacity: transportHeaderSize + encryptedPayload.count)
        data.appendLE(WireGuardMessageType.transport.rawValue)
        data.appendLE(receiverIndex)
        data.appendLE(counter)
        data.append(encryptedPayload)
        return data
    }

    public static func parseTransportData(_ data: Data) -> ParsedTransport? {
        guard data.count >= transportHeaderSize + aeadTagSize,
              messageType(from: data) == .transport else { return nil }
        return ParsedTransport(
            receiverIndex: data.readUInt32LE(at: 4),
            counter: data.readUInt64LE(at: 8),
            encryptedPayload: data.subdata(in: transportHeaderSize ..< data.count)
        )
    }
}

private extension Data {
    mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
        var littleEndian = value.littleEndian
        append(Swift.withUnsafeBytes(of: &littleEndian) { Data($0) })
    }

    func readUInt32LE(at offset: Int) -> UInt32 {
        UInt32(self[offset])
            | (UInt32(self[offset + 1]) << 8)
            | (UInt32(self[offset + 2]) << 16)
            | (UInt32(self[offset + 3]) << 24)
    }

    func readUInt64LE(at offset: Int) -> UInt64 {
        UInt64(readUInt32LE(at: offset))
            | (UInt64(readUInt32LE(at: offset + 4)) << 32)
    }
}
