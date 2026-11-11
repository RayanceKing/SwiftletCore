import Foundation
import CryptoKit

/// Implements the initiator side of WireGuard's Noise_IKpsk2 handshake.
public actor WireGuardNoiseMachine {
    public struct SessionKeys: Sendable {
        public let sendKey: SymmetricKey
        public let receiveKey: SymmetricKey
        public let peerSenderIndex: UInt32
    }

    private static let protocolName = Data(
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8
    )
    private static let tai64EpochOffset: UInt64 = 0x4000_0000_0000_000A

    private let staticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let peerStaticPublic: Curve25519.KeyAgreement.PublicKey
    private let presharedKey: Data
    private var ephemeralPrivate: Curve25519.KeyAgreement.PrivateKey?
    private var handshakeHash = Data()
    private var chainingKey = Data()

    public private(set) var sendKey: SymmetricKey?
    public private(set) var receiveKey: SymmetricKey?
    public private(set) var senderIndex: UInt32 = 0
    public private(set) var peerSenderIndex: UInt32?

    public init(
        staticPrivate: Curve25519.KeyAgreement.PrivateKey,
        peerStaticPublic: Curve25519.KeyAgreement.PublicKey,
        presharedKey: SymmetricKey? = nil
    ) {
        self.staticPrivate = staticPrivate
        self.peerStaticPublic = peerStaticPublic
        self.presharedKey = presharedKey.map { key in
            key.withUnsafeBytes { Data($0) }
        } ?? Data(repeating: 0, count: 32)
    }

    public func generateInitiationComponents() throws -> (
        senderIndex: UInt32,
        ephemeralPubKey: Data,
        encryptedStatic: Data,
        encryptedTimestamp: Data
    ) {
        try beginHandshake()
        guard let ephemeralPrivate else {
            throw WireGuardNoiseError.invalidState
        }

        let encryptedStatic = try encryptAndHash(
            Data(staticPrivate.publicKey.rawRepresentation),
            key: currentCipherKey,
            nonceCounter: 0
        )
        let sharedStatic = try staticPrivate.sharedSecretFromKeyAgreement(
            with: peerStaticPublic
        )
        currentCipherKey = try mixKey(sharedStatic)

        let encryptedTimestamp = try encryptAndHash(
            Self.tai64nNow(), key: currentCipherKey, nonceCounter: 0
        )
        _ = ephemeralPrivate
        return (
            senderIndex: senderIndex,
            ephemeralPubKey: Data(ephemeralPrivate.publicKey.rawRepresentation),
            encryptedStatic: encryptedStatic,
            encryptedTimestamp: encryptedTimestamp
        )
    }

    private var currentCipherKey = Data()

    public func buildInitiationMessage() throws -> Data {
        let components = try generateInitiationComponents()
        var message = WireGuardMessages.buildInitiation(
            senderIndex: components.senderIndex,
            ephemeralPubKey: components.ephemeralPubKey,
            encryptedStatic: components.encryptedStatic,
            encryptedTimestamp: components.encryptedTimestamp
        )
        let mac1Key = try BLAKE2s.hash(
            Data("mac1----".utf8) + Data(peerStaticPublic.rawRepresentation)
        )
        let mac1 = try BLAKE2s.hash(
            Data(message.prefix(116)), key: mac1Key, outputLength: 16
        )
        message.replaceSubrange(116 ..< 132, with: mac1)
        return message
    }

    public func processResponse(_ datagram: Data) throws -> SessionKeys {
        guard datagram.count == WireGuardMessages.responseSize,
              WireGuardMessages.messageType(from: datagram) == .response,
              let response = WireGuardMessages.parseResponse(datagram),
              response.receiverIndex == senderIndex,
              let ephemeralPrivate
        else {
            throw WireGuardNoiseError.invalidResponse
        }

        let mac1Key = try BLAKE2s.hash(
            Data("mac1----".utf8) + Data(staticPrivate.publicKey.rawRepresentation)
        )
        let expectedMAC1 = try BLAKE2s.hash(
            Data(datagram.prefix(60)), key: mac1Key, outputLength: 16
        )
        guard constantTimeEqual(response.mac1, expectedMAC1) else {
            throw WireGuardNoiseError.invalidMAC1
        }

        let responderEphemeral = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: response.ephemeralPubKey
        )
        try mixHash(response.ephemeralPubKey)
        currentCipherKey = try mixKey(
            ephemeralPrivate.sharedSecretFromKeyAgreement(with: responderEphemeral)
        )
        currentCipherKey = try mixKey(
            staticPrivate.sharedSecretFromKeyAgreement(with: responderEphemeral)
        )

        let responseOutputs = kdf(
            chainingKey: chainingKey, input: presharedKey, outputCount: 3
        )
        chainingKey = responseOutputs[0]
        try mixHash(responseOutputs[1])
        let plaintext = try decryptAndHash(
            response.encryptedNothing, key: responseOutputs[2], nonceCounter: 0
        )
        guard plaintext.isEmpty else { throw WireGuardNoiseError.invalidResponse }

        let split = kdf(chainingKey: chainingKey, input: Data(), outputCount: 2)
        let keys = SessionKeys(
            sendKey: SymmetricKey(data: split[0]),
            receiveKey: SymmetricKey(data: split[1]),
            peerSenderIndex: response.senderIndex
        )
        sendKey = keys.sendKey
        receiveKey = keys.receiveKey
        peerSenderIndex = response.senderIndex
        return keys
    }

    private func beginHandshake() throws {
        let protocolHash = try BLAKE2s.hash(Self.protocolName)
        chainingKey = protocolHash
        handshakeHash = try BLAKE2s.hash(
            protocolHash + Data("WireGuard v1 zx2c4 2020-05-26".utf8)
        )
        try mixHash(Data(peerStaticPublic.rawRepresentation))

        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        ephemeralPrivate = ephemeral
        senderIndex = UInt32.random(in: 1 ... UInt32.max)

        let ephemeralPublic = Data(ephemeral.publicKey.rawRepresentation)
        try mixHash(ephemeralPublic)
        currentCipherKey = try mixKey(
            ephemeral.sharedSecretFromKeyAgreement(with: peerStaticPublic)
        )
    }

    private func mixKey(_ secret: SharedSecret) throws -> Data {
        let input = secret.withUnsafeBytes { Data($0) }
        let outputs = kdf(chainingKey: chainingKey, input: input, outputCount: 2)
        chainingKey = outputs[0]
        return outputs[1]
    }

    private func mixHash(_ data: Data) throws {
        handshakeHash = try BLAKE2s.hash(handshakeHash + data)
    }

    private func encryptAndHash(
        _ plaintext: Data,
        key: Data,
        nonceCounter: UInt64
    ) throws -> Data {
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: WireGuardOutboundHandler.makeNonce(counter: nonceCounter),
            authenticating: handshakeHash
        )
        let ciphertext = box.ciphertext + box.tag
        try mixHash(ciphertext)
        return ciphertext
    }

    private func decryptAndHash(
        _ ciphertextAndTag: Data,
        key: Data,
        nonceCounter: UInt64
    ) throws -> Data {
        guard ciphertextAndTag.count >= 16 else {
            throw WireGuardNoiseError.invalidResponse
        }
        let split = ciphertextAndTag.count - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: WireGuardOutboundHandler.makeNonce(counter: nonceCounter),
            ciphertext: ciphertextAndTag.prefix(split),
            tag: ciphertextAndTag.suffix(16)
        )
        let plaintext = try ChaChaPoly.open(
            box, using: SymmetricKey(data: key), authenticating: handshakeHash
        )
        try mixHash(ciphertextAndTag)
        return plaintext
    }

    private func kdf(
        chainingKey: Data,
        input: Data,
        outputCount: Int
    ) -> [Data] {
        let temporaryKey = hmac(key: chainingKey, message: input)
        var outputs: [Data] = []
        var previous = Data()
        for counter in 1 ... outputCount {
            previous = hmac(
                key: temporaryKey,
                message: previous + Data([UInt8(counter)])
            )
            outputs.append(previous)
        }
        return outputs
    }

    private func hmac(key: Data, message: Data) -> Data {
        var normalized = key
        if normalized.count > 64 {
            normalized = (try? BLAKE2s.hash(normalized)) ?? Data()
        }
        normalized.append(contentsOf: repeatElement(0, count: 64 - normalized.count))
        let innerPad = Data(normalized.map { $0 ^ 0x36 })
        let outerPad = Data(normalized.map { $0 ^ 0x5c })
        let inner = (try? BLAKE2s.hash(innerPad + message)) ?? Data()
        return (try? BLAKE2s.hash(outerPad + inner)) ?? Data()
    }

    private func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in lhs.indices { difference |= lhs[index] ^ rhs[index] }
        return difference == 0
    }

    private static func tai64nNow() -> Data {
        let now = Date().timeIntervalSince1970
        let seconds = UInt64(now.rounded(.down)) &+ tai64EpochOffset
        let nanoseconds = UInt32((now - floor(now)) * 1_000_000_000)
        var result = Data()
        for shift in stride(from: 56, through: 0, by: -8) {
            result.append(UInt8(truncatingIfNeeded: seconds >> UInt64(shift)))
        }
        for shift in stride(from: 24, through: 0, by: -8) {
            result.append(UInt8(truncatingIfNeeded: nanoseconds >> UInt32(shift)))
        }
        return result
    }

    public static func generateStaticKeyPair() -> Curve25519.KeyAgreement.PrivateKey {
        Curve25519.KeyAgreement.PrivateKey()
    }

    public static func publicKeyData(
        from privateKey: Curve25519.KeyAgreement.PrivateKey
    ) -> Data {
        Data(privateKey.publicKey.rawRepresentation)
    }

    public static func publicKey(
        from data: Data
    ) throws -> Curve25519.KeyAgreement.PublicKey {
        try Curve25519.KeyAgreement.PublicKey(rawRepresentation: data)
    }
}

public enum WireGuardNoiseError: Error, Equatable {
    case invalidState
    case invalidResponse
    case invalidMAC1
}
