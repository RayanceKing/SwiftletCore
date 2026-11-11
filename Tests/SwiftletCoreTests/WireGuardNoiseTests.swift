//===----------------------------------------------------------------------===//
//
//  WireGuardNoiseTests.swift
//  SwiftletCore — WireGuard Noise Protocol Unit Tests
//
//  Validates:
//  • Handshake Initiation message is exactly 148 bytes
//  • Handshake Response message is exactly 92 bytes
//  • Type field encodes correctly in little‑endian
//  • Noise machine produces valid Curve25519 ephemeral keys
//  • Noise machine derivation produces non‑zero session keys
//  • Message parsing round‑trips correctly
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
import CryptoKit
@testable import SwiftletCore

// MARK: - Message Sizes

@Suite("WireGuardMessages — Sizes")
struct WireGuardMessageSizeTests {

    @Test func initiationSizeConstant() {
        #expect(WireGuardMessages.initiationSize == 148)
    }

    @Test func responseSizeConstant() {
        #expect(WireGuardMessages.responseSize == 92)
    }

    @Test func keySizeConstant() {
        #expect(WireGuardMessages.keySize == 32)
    }

    @Test func macSizeConstant() {
        #expect(WireGuardMessages.macSize == 16)
    }
}

// MARK: - Build Initiation

@Suite("WireGuardMessages — Initiation")
struct WireGuardInitiationTests {

    @Test func buildInitiationProduces148Bytes() {
        let msg = WireGuardMessages.buildInitiation(
            senderIndex: 0x12345678,
            ephemeralPubKey: Data(repeating: 0x01, count: 32),
            encryptedStatic: Data(repeating: 0x02, count: 48),
            encryptedTimestamp: Data(repeating: 0x03, count: 28)
        )

        #expect(msg.count == 148)
    }

    @Test func typeFieldEncodesAsLittleEndian1() {
        let msg = WireGuardMessages.buildInitiation(
            senderIndex: 1,
            ephemeralPubKey: Data(repeating: 0xAA, count: 32),
            encryptedStatic: Data(repeating: 0xBB, count: 48),
            encryptedTimestamp: Data(repeating: 0xCC, count: 28)
        )

        // First 4 bytes = UInt32(1) in little‑endian = [0x01, 0x00, 0x00, 0x00]
        #expect(msg[0] == 0x01)
        #expect(msg[1] == 0x00)
        #expect(msg[2] == 0x00)
        #expect(msg[3] == 0x00)
    }

    @Test func messageTypeDetection() {
        let msg = WireGuardMessages.buildInitiation(
            senderIndex: 1,
            ephemeralPubKey: Data(repeating: 0, count: 32),
            encryptedStatic: Data(repeating: 0, count: 48),
            encryptedTimestamp: Data(repeating: 0, count: 28)
        )

        let type = WireGuardMessages.messageType(from: msg)
        #expect(type == .initiation)
    }

    @Test func senderIndexFieldCorrect() {
        let msg = WireGuardMessages.buildInitiation(
            senderIndex: 0xDEAD_BEEF,
            ephemeralPubKey: Data(repeating: 0, count: 32),
            encryptedStatic: Data(repeating: 0, count: 48),
            encryptedTimestamp: Data(repeating: 0, count: 28)
        )

        // Bytes 4–7: sender index in little‑endian.
        #expect(msg[4] == 0xEF)
        #expect(msg[5] == 0xBE)
        #expect(msg[6] == 0xAD)
        #expect(msg[7] == 0xDE)
    }

    @Test func ephemeralPubKeyFieldCorrectStartOffset() {
        let msg = WireGuardMessages.buildInitiation(
            senderIndex: 0,
            ephemeralPubKey: Data(repeating: 0x42, count: 32),
            encryptedStatic: Data(repeating: 0, count: 48),
            encryptedTimestamp: Data(repeating: 0, count: 28)
        )

        // Ephemeral key starts at byte 8 (after type + sender).
        #expect(msg[8] == 0x42)
        #expect(msg[8 + 31] == 0x42)
    }

    @Test func parseInitiationRoundTrip() {
        let original = WireGuardMessages.buildInitiation(
            senderIndex: 42,
            ephemeralPubKey: Data(repeating: 0xAB, count: 32),
            encryptedStatic: Data(repeating: 0xCD, count: 48),
            encryptedTimestamp: Data(repeating: 0xEF, count: 28)
        )

        guard let parsed = WireGuardMessages.parseInitiation(original) else {
            Issue.record("parseInitiation returned nil")
            return
        }

        #expect(parsed.senderIndex == 42)
        #expect(parsed.ephemeralPubKey == Data(repeating: 0xAB, count: 32))
        #expect(parsed.encryptedStatic == Data(repeating: 0xCD, count: 48))
        #expect(parsed.encryptedTimestamp == Data(repeating: 0xEF, count: 28))
        #expect(parsed.mac1.count == 16)
        #expect(parsed.mac2.count == 16)
    }
}

// MARK: - Build Response

@Suite("WireGuardMessages — Response")
struct WireGuardResponseTests {

    @Test func buildResponseProduces92Bytes() {
        let msg = WireGuardMessages.buildResponse(
            senderIndex: 1,
            receiverIndex: 2,
            ephemeralPubKey: Data(repeating: 0x01, count: 32),
            encryptedNothing: Data(repeating: 0x02, count: 16)
        )

        #expect(msg.count == 92)
    }

    @Test func responseTypeFieldEncodesCorrectly() {
        let msg = WireGuardMessages.buildResponse(
            senderIndex: 1, receiverIndex: 2,
            ephemeralPubKey: Data(repeating: 0, count: 32),
            encryptedNothing: Data(repeating: 0, count: 16)
        )

        let type = WireGuardMessages.messageType(from: msg)
        #expect(type == .response)
    }

    @Test func parseResponseRoundTrip() {
        let original = WireGuardMessages.buildResponse(
            senderIndex: 100,
            receiverIndex: 200,
            ephemeralPubKey: Data(repeating: 0x11, count: 32),
            encryptedNothing: Data(repeating: 0x22, count: 16)
        )

        guard let parsed = WireGuardMessages.parseResponse(original) else {
            Issue.record("parseResponse returned nil")
            return
        }

        #expect(parsed.senderIndex == 100)
        #expect(parsed.receiverIndex == 200)
        #expect(parsed.ephemeralPubKey == Data(repeating: 0x11, count: 32))
        #expect(parsed.encryptedNothing == Data(repeating: 0x22, count: 16))
        #expect(parsed.mac1.count == 16)
        #expect(parsed.mac2.count == 16)
    }
}

// MARK: - Noise Machine

@Suite("WireGuardNoiseMachine")
struct WireGuardNoiseMachineTests {

    @Test func generateStaticKeyPairProduces32BytePublicKey() {
        let privateKey = WireGuardNoiseMachine.generateStaticKeyPair()
        let pubKeyData = WireGuardNoiseMachine.publicKeyData(from: privateKey)
        #expect(pubKeyData.count == 32)
    }

    @Test func publicKeyFromDataRoundTrip() throws {
        let privateKey = WireGuardNoiseMachine.generateStaticKeyPair()
        let pubKeyData = WireGuardNoiseMachine.publicKeyData(from: privateKey)

        let publicKey = try WireGuardNoiseMachine.publicKey(from: pubKeyData)
        #expect(publicKey.rawRepresentation == privateKey.publicKey.rawRepresentation)
    }

    @Test func noiseMachineInitialization() throws {
        let localStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerStatic  = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic  = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )

        _ = WireGuardNoiseMachine(
            staticPrivate: localStatic,
            peerStaticPublic: peerPublic
        )

        // Should initialise without error.
        #expect(true) // machine initialised
    }

    @Test func generateInitiationComponentsProducesNonZeroKeys() async throws {
        let localStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerStatic  = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic  = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )

        let machine = WireGuardNoiseMachine(
            staticPrivate: localStatic,
            peerStaticPublic: peerPublic
        )

        let comps = try await machine.generateInitiationComponents()

        // Ephemeral public key must be non‑zero.
        #expect(comps.ephemeralPubKey.count == 32)
        #expect(comps.ephemeralPubKey != Data(repeating: 0, count: 32))

        // Sender index must be non‑zero.
        #expect(comps.senderIndex != 0)

        // Encrypted static must be 48 bytes.
        #expect(comps.encryptedStatic.count == 48)

        // Encrypted timestamp must be 28 bytes.
        #expect(comps.encryptedTimestamp.count == 28)
    }

    @Test func buildInitiationMessageIs148Bytes() async throws {
        let localStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerStatic  = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic  = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )

        let machine = WireGuardNoiseMachine(
            staticPrivate: localStatic,
            peerStaticPublic: peerPublic
        )

        let msg = try await machine.buildInitiationMessage()
        #expect(msg.count == 148)

        // Verify the type field.
        let type = WireGuardMessages.messageType(from: msg)
        #expect(type == .initiation)
    }

    @Test func transportKeysAreUnavailableUntilResponseIsAuthenticated() async throws {
        let localStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )
        let machine = WireGuardNoiseMachine(
            staticPrivate: localStatic,
            peerStaticPublic: peerPublic
        )

        _ = try await machine.buildInitiationMessage()

        #expect(await machine.sendKey == nil)
        #expect(await machine.receiveKey == nil)
        #expect(await machine.peerSenderIndex == nil)
    }

    @Test func messageParsersRejectTrailingBytes() {
        let message = WireGuardMessages.buildInitiation(
            senderIndex: 1,
            ephemeralPubKey: Data(repeating: 1, count: 32),
            encryptedStatic: Data(repeating: 2, count: 48),
            encryptedTimestamp: Data(repeating: 3, count: 28)
        )
        #expect(WireGuardMessages.parseInitiation(message + Data([0])) == nil)
        #expect(WireGuardMessages.parseResponse(
            WireGuardMessages.buildResponse(
                senderIndex: 1,
                receiverIndex: 2,
                ephemeralPubKey: Data(repeating: 1, count: 32),
                encryptedNothing: Data(repeating: 2, count: 16)
            ) + Data([0])
        ) == nil)
    }

    @Test func transportParserRequiresAuthenticationTag() {
        var header = Data([4, 0, 0, 0])
        header.append(contentsOf: repeatElement(0, count: 12))
        #expect(WireGuardMessages.parseTransportData(header) == nil)
    }

    @Test func messageTypeParsingDoesNotRequireAlignedData() {
        let bytes = Data([0xff, 1, 0, 0, 0])
        #expect(WireGuardMessages.messageType(from: Data(bytes.dropFirst())) == .initiation)
    }

    @Test func replayWindowAcceptsReorderingButRejectsDuplicatesAndOldPackets() {
        var window = WireGuardReplayWindow()
        let first = window.accept(5)
        let reordered = window.accept(3)
        let duplicate = window.accept(3)
        let advanced = window.accept(2054)
        let stale = window.accept(5)
        let recent = window.accept(2053)
        let recentDuplicate = window.accept(2053)
        #expect(first)
        #expect(reordered)
        #expect(!duplicate)
        #expect(advanced)
        #expect(!stale)
        #expect(recent)
        #expect(!recentDuplicate)
    }

    @Test func replayWindowAcceptsCounterZeroExactlyOnce() {
        var window = WireGuardReplayWindow()
        let first = window.accept(0)
        let duplicate = window.accept(0)
        #expect(first)
        #expect(!duplicate)
    }

    @Test func currentTimestampHasTAI64NLength() async throws {
        let localStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )
        let machine = WireGuardNoiseMachine(
            staticPrivate: localStatic,
            peerStaticPublic: peerPublic
        )
        let components = try await machine.generateInitiationComponents()
        #expect(components.encryptedTimestamp.count == 28)
        #expect(components.encryptedTimestamp != Data(repeating: 0, count: 28))
    }


    @Test func responderAndInitiatorDeriveMatchingKeys() async throws {
        let initiatorStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let responderStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let responderPublic = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: responderStatic)
        )
        let machine = WireGuardNoiseMachine(
            staticPrivate: initiatorStatic,
            peerStaticPublic: responderPublic
        )
        let initiation = try await machine.buildInitiationMessage()
        let response = try standardResponse(
            to: initiation,
            initiatorStatic: initiatorStatic,
            responderStatic: responderStatic,
            responderIndex: 0x10203040
        )

        let keys = try await machine.processResponse(response.message)
        let initiatorSend = keys.sendKey.withUnsafeBytes { Data($0) }
        let initiatorReceive = keys.receiveKey.withUnsafeBytes { Data($0) }
        #expect(initiatorSend == response.receiveKey)
        #expect(initiatorReceive == response.sendKey)
        #expect(keys.peerSenderIndex == 0x10203040)
        #expect(await machine.peerSenderIndex == 0x10203040)
    }

    @Test func responseMAC1IsVerifiedBeforeKeysAreInstalled() async throws {
        let initiatorStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let responderStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let responderPublic = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: responderStatic)
        )
        let machine = WireGuardNoiseMachine(
            staticPrivate: initiatorStatic,
            peerStaticPublic: responderPublic
        )
        let initiation = try await machine.buildInitiationMessage()
        var response = try standardResponse(
            to: initiation,
            initiatorStatic: initiatorStatic,
            responderStatic: responderStatic,
            responderIndex: 7
        ).message
        response[60] ^= 1

        do {
            _ = try await machine.processResponse(response)
            Issue.record("Expected invalid MAC1 to fail")
        } catch let error as WireGuardNoiseError {
            #expect(error == .invalidMAC1)
        }
        #expect(await machine.sendKey == nil)
        #expect(await machine.receiveKey == nil)
    }

    private func standardResponse(
        to initiation: Data,
        initiatorStatic: Curve25519.KeyAgreement.PrivateKey,
        responderStatic: Curve25519.KeyAgreement.PrivateKey,
        responderIndex: UInt32
    ) throws -> (message: Data, sendKey: Data, receiveKey: Data) {
        guard let parsed = WireGuardMessages.parseInitiation(initiation) else {
            throw WireGuardNoiseError.invalidResponse
        }
        let initiatorEphemeral = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: parsed.ephemeralPubKey
        )
        let initiatorPublic = initiatorStatic.publicKey
        let protocolName = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
        let protocolHash = try BLAKE2s.hash(protocolName)
        var chainingKey = protocolHash
        var handshakeHash = try BLAKE2s.hash(
            protocolHash + Data("WireGuard v1 zx2c4 2020-05-26".utf8)
        )
        handshakeHash = try BLAKE2s.hash(
            handshakeHash + Data(responderStatic.publicKey.rawRepresentation)
        )
        handshakeHash = try BLAKE2s.hash(handshakeHash + parsed.ephemeralPubKey)

        let es = try responderStatic.sharedSecretFromKeyAgreement(with: initiatorEphemeral)
        var cipherKey = mixKey(&chainingKey, es)[1]
        let clientStaticBytes = try open(
            parsed.encryptedStatic, key: cipherKey, transcript: handshakeHash
        )
        handshakeHash = try BLAKE2s.hash(handshakeHash + parsed.encryptedStatic)
        let clientStatic = try Curve25519.KeyAgreement.PublicKey(
            rawRepresentation: clientStaticBytes
        )
        let ss = try responderStatic.sharedSecretFromKeyAgreement(with: clientStatic)
        cipherKey = mixKey(&chainingKey, ss)[1]
        let encryptedTimestamp = parsed.encryptedTimestamp
        _ = try open(encryptedTimestamp, key: cipherKey, transcript: handshakeHash)
        handshakeHash = try BLAKE2s.hash(handshakeHash + encryptedTimestamp)

        let responderEphemeral = Curve25519.KeyAgreement.PrivateKey()
        let responderEphemeralPublic = Data(responderEphemeral.publicKey.rawRepresentation)
        handshakeHash = try BLAKE2s.hash(handshakeHash + responderEphemeralPublic)
        let ee = try responderEphemeral.sharedSecretFromKeyAgreement(with: initiatorEphemeral)
        _ = mixKey(&chainingKey, ee)
        let se = try responderEphemeral.sharedSecretFromKeyAgreement(with: initiatorPublic)
        _ = mixKey(&chainingKey, se)
        let pskMix = kdf(chainingKey: chainingKey, input: Data(repeating: 0, count: 32), count: 3)
        chainingKey = pskMix[0]
        handshakeHash = try BLAKE2s.hash(handshakeHash + pskMix[1])
        let encryptedNothing = try seal(
            Data(), key: pskMix[2], transcript: handshakeHash
        )
        handshakeHash = try BLAKE2s.hash(handshakeHash + encryptedNothing)
        let split = kdf(chainingKey: chainingKey, input: Data(), count: 2)

        var message = WireGuardMessages.buildResponse(
            senderIndex: responderIndex,
            receiverIndex: parsed.senderIndex,
            ephemeralPubKey: responderEphemeralPublic,
            encryptedNothing: encryptedNothing
        )
        let macKey = try BLAKE2s.hash(
            Data("mac1----".utf8) + Data(initiatorPublic.rawRepresentation)
        )
        let mac = try BLAKE2s.hash(Data(message.prefix(60)), key: macKey, outputLength: 16)
        message.replaceSubrange(60 ..< 76, with: mac)
        return (message, split[1], split[0])
    }

    private func mixKey(
        _ chainingKey: inout Data,
        _ secret: SharedSecret
    ) -> [Data] {
        let bytes = secret.withUnsafeBytes { Data($0) }
        let outputs = kdf(chainingKey: chainingKey, input: bytes, count: 2)
        chainingKey = outputs[0]
        return outputs
    }

    private func kdf(chainingKey: Data, input: Data, count: Int) -> [Data] {
        let temporary = hmac(key: chainingKey, message: input)
        var previous = Data()
        return (1 ... count).map { counter in
            previous = hmac(key: temporary, message: previous + Data([UInt8(counter)]))
            return previous
        }
    }

    private func hmac(key: Data, message: Data) -> Data {
        var block = key
        block.append(contentsOf: repeatElement(0, count: 64 - block.count))
        let inner = Data(block.map { $0 ^ 0x36 }) + message
        let outer = Data(block.map { $0 ^ 0x5c })
        let innerHash = try! BLAKE2s.hash(inner)
        return try! BLAKE2s.hash(outer + innerHash)
    }

    private func seal(_ plaintext: Data, key: Data, transcript: Data) throws -> Data {
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: WireGuardOutboundHandler.makeNonce(counter: 0),
            authenticating: transcript
        )
        return box.ciphertext + box.tag
    }

    private func open(_ encrypted: Data, key: Data, transcript: Data) throws -> Data {
        let split = encrypted.count - 16
        let box = try ChaChaPoly.SealedBox(
            nonce: WireGuardOutboundHandler.makeNonce(counter: 0),
            ciphertext: encrypted.prefix(split),
            tag: encrypted.suffix(16)
        )
        return try ChaChaPoly.open(
            box, using: SymmetricKey(data: key), authenticating: transcript
        )
    }

    @Test func twoMachinesProduceDifferentEphemeralKeys() async throws {
        let peerStatic = WireGuardNoiseMachine.generateStaticKeyPair()
        let peerPublic = try WireGuardNoiseMachine.publicKey(
            from: WireGuardNoiseMachine.publicKeyData(from: peerStatic)
        )

        let machine1 = WireGuardNoiseMachine(
            staticPrivate: WireGuardNoiseMachine.generateStaticKeyPair(),
            peerStaticPublic: peerPublic
        )
        let machine2 = WireGuardNoiseMachine(
            staticPrivate: WireGuardNoiseMachine.generateStaticKeyPair(),
            peerStaticPublic: peerPublic
        )

        let comps1 = try await machine1.generateInitiationComponents()
        let comps2 = try await machine2.generateInitiationComponents()

        #expect(comps1.ephemeralPubKey != comps2.ephemeralPubKey)
        #expect(comps1.senderIndex != comps2.senderIndex)
    }
}

// MARK: - Message Type

@Suite("WireGuardMessageType")
struct WireGuardMessageTypeTests {

    @Test func rawValues() {
        #expect(WireGuardMessageType.initiation.rawValue == 1)
        #expect(WireGuardMessageType.response.rawValue == 2)
        #expect(WireGuardMessageType.cookieReply.rawValue == 3)
        #expect(WireGuardMessageType.transport.rawValue == 4)
    }
}
