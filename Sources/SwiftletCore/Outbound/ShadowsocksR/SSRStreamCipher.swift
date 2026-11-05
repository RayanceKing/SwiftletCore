//===----------------------------------------------------------------------===//
//
//  SSRStreamCipher.swift
//  SwiftletCore — ShadowsocksR stream cipher layer
//
//  SSR uses the *legacy* Shadowsocks stream ciphers, not AEAD.  The existing
//  `ShadowsocksCipher` only implements AEAD-2017 (AES-GCM / ChaChaPoly), so a
//  `.shadowsocksr` node could never be dialled: `ProxyConnectionFactory`
//  returned `cipherLayerNotWired`.  This file supplies the missing layer.
//
//  Implemented ciphers
//  -------------------
//    • aes-128-cfb / aes-192-cfb / aes-256-cfb  (CFB128, CommonCrypto AES-ECB)
//    • rc4-md5                                  (RC4 with MD5(key || iv))
//    • chacha20 / chacha20-ietf                 (pure-Swift ChaCha20)
//    • none                                    (identity, obfs-only links)
//
//  Key derivation is OpenSSL's `EVP_BytesToKey` with MD5, matching the
//  original Shadowsocks/SSR implementations:
//
//      D_1 = MD5(password)
//      D_i = MD5(D_(i-1) || password)
//      key = D_1 || D_2 || ... truncated to keyLength
//
//  A stream cipher is *continuous* across TCP reads: the client and the peer
//  each keep their own independent encrypt/decrypt keystream state, seeded by
//  their own random IV.  Both IVs travel in cleartext at the head of each
//  direction's first write (exactly like legacy Shadowsocks).
//
//===----------------------------------------------------------------------===//

import Foundation
import CryptoKit
#if canImport(CommonCrypto)
import CommonCrypto
#endif

// MARK: - Cipher identifier

/// Stream ciphers accepted by an `ssr://` / `shadowsocksr` node.
public enum SSRStreamCipherType: String, Sendable, CaseIterable {
    case aes128CFB    = "aes-128-cfb"
    case aes192CFB    = "aes-192-cfb"
    case aes256CFB    = "aes-256-cfb"
    case rc4MD5       = "rc4-md5"
    case chacha20     = "chacha20"
    case chacha20IETF = "chacha20-ietf"
    case none         = "none"

    /// Master key length in bytes.
    public var keyLength: Int {
        switch self {
        case .aes128CFB:    return 16
        case .aes192CFB:    return 24
        case .aes256CFB:    return 32
        case .rc4MD5:       return 16
        case .chacha20:     return 32
        case .chacha20IETF: return 32
        case .none:         return 0
        }
    }

    /// IV (salt) length sent in cleartext at the start of each direction.
    public var ivLength: Int {
        switch self {
        case .aes128CFB, .aes192CFB, .aes256CFB: return 16
        case .rc4MD5:       return 16
        case .chacha20:     return 8
        case .chacha20IETF: return 12
        case .none:         return 0
        }
    }
}

public enum SSRStreamCipherError: Error, Sendable, Equatable {
    case unsupportedCipher(String)
    case invalidPassword
    case invalidIV(expected: Int, actual: Int)
    case cryptoUnavailable(String)
    case stateNotInitialised(String)
}

// MARK: - Key derivation

/// MD5-based `EVP_BytesToKey` used by legacy Shadowsocks / SSR.
public enum SSRKeyDerivation {
    public static func evpBytesToKey(password: String, length: Int) -> [UInt8] {
        let passwordBytes = Array(password.utf8)
        var material: [UInt8] = []
        var previous = Data()
        while material.count < length {
            var input = previous
            input.append(contentsOf: passwordBytes)
            let digest = Insecure.MD5.hash(data: input)
            previous = Data(digest)
            material.append(contentsOf: previous)
        }
        return Array(material.prefix(length))
    }

    public static func generateIV(length: Int) -> [UInt8] {
        guard length > 0 else { return [] }
        var bytes = [UInt8](repeating: 0, count: length)
        _ = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
        return bytes
    }
}

// MARK: - Continuous keystream state

/// One direction of one cipher session.  `xor(_:)` is symmetric: both
/// encryption and decryption XOR with the same keystream bytes.  Only the CFB
/// feedback source differs (ciphertext output for encryption, ciphertext
/// input for decryption).
private final class SSRStreamState {
    private enum Algorithm {
        case cfb(key: [UInt8], encrypting: Bool)
        case rc4
        case chacha(key: [UInt8], nonce: [UInt8], ietf: Bool)
        case none
    }

    private var algorithm: Algorithm
    private var cfbKeystream: [UInt8] = []
    private var cfbOffset = 0
    private var cfbFeedback: [UInt8] = []
    private var rc4S = (0 ..< 256).map(UInt8.init)
    private var rc4I = 0
    private var rc4J = 0
    private var chachaCounter: UInt64 = 0
    private var chachaBytes: [UInt8] = []
    private var chachaOffset = 0

    init(
        type: SSRStreamCipherType,
        key: [UInt8],
        iv: [UInt8],
        encrypting: Bool
    ) throws {
        switch type {
        case .aes128CFB, .aes192CFB, .aes256CFB:
            cfbRegister = iv
            algorithm = .cfb(key: key, encrypting: encrypting)
        case .rc4MD5:
            var mixed = key
            mixed.append(contentsOf: iv)
            let digest = Insecure.MD5.hash(data: mixed)
            algorithm = .rc4
            var s = (0 ..< 256).map(UInt8.init)
            var j = 0
            let rc4Key = Array(digest)
            for i in 0 ..< 256 {
                j = (j + Int(s[i]) + Int(rc4Key[i % rc4Key.count])) & 0xFF
                s.swapAt(i, j)
            }
            rc4S = s
        case .chacha20, .chacha20IETF:
            algorithm = .chacha(
                key: key, nonce: iv, ietf: type == .chacha20IETF
            )
        case .none:
            algorithm = .none
        }
    }

    /// XOR `input` with the running keystream and return the result.
    func xor(_ input: [UInt8]) throws -> [UInt8] {
        switch algorithm {
        case .none:
            return input
        case .cfb(let key, let encrypting):
            return try xorCFB(input, key: key, encrypting: encrypting)
        case .rc4:
            return xorRC4(input)
        case .chacha(let key, let nonce, let ietf):
            return xorChaCha(input, key: key, nonce: nonce, ietf: ietf)
        }
    }

    // MARK: AES-CFB128

    private func xorCFB(
        _ input: [UInt8],
        key: [UInt8],
        encrypting: Bool
    ) throws -> [UInt8] {
        var output: [UInt8] = []
        output.reserveCapacity(input.count)
        for byte in input {
            if cfbOffset == 0 {
                guard let block = aesECBEncrypt(cfbRegister, key: key) else {
                    throw SSRStreamCipherError.cryptoUnavailable("AES-ECB")
                }
                cfbKeystream = block
            }
            let result = byte ^ cfbKeystream[cfbOffset]
            output.append(result)
            // CFB feeds back the *ciphertext* block in both directions.
            cfbFeedback.append(encrypting ? result : byte)
            cfbOffset += 1
            if cfbOffset == 16 {
                cfbRegister = cfbFeedback
                cfbFeedback = []
                cfbOffset = 0
            }
        }
        return output
    }

    private func aesECBEncrypt(_ block: [UInt8], key: [UInt8]) -> [UInt8]? {
        #if canImport(CommonCrypto)
        var out = [UInt8](repeating: 0, count: 16)
        var outLength = 0
        let status = out.withUnsafeMutableBytes { outPtr -> CCCryptorStatus in
            key.withUnsafeBytes { keyPtr -> CCCryptorStatus in
                block.withUnsafeBytes { inPtr -> CCCryptorStatus in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES128),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, key.count,
                        nil,
                        inPtr.baseAddress, 16,
                        outPtr.baseAddress, 16,
                        &outLength
                    )
                }
            }
        }
        guard status == kCCSuccess, outLength == 16 else { return nil }
        return out
        #else
        return nil
        #endif
    }

    // Stored separately so `Algorithm.cfb`'s register stays immutable in the
    // pattern match above while the feedback register evolves.
    private var cfbRegister: [UInt8] = []

    // MARK: RC4

    private func xorRC4(_ input: [UInt8]) -> [UInt8] {
        var output: [UInt8] = []
        output.reserveCapacity(input.count)
        for byte in input {
            rc4I = (rc4I + 1) & 0xFF
            rc4J = (rc4J + Int(rc4S[rc4I])) & 0xFF
            rc4S.swapAt(rc4I, rc4J)
            let k = rc4S[(Int(rc4S[rc4I]) + Int(rc4S[rc4J])) & 0xFF]
            output.append(byte ^ k)
        }
        return output
    }

    // MARK: ChaCha20

    private func xorChaCha(
        _ input: [UInt8],
        key: [UInt8],
        nonce: [UInt8],
        ietf: Bool
    ) -> [UInt8] {
        var output: [UInt8] = []
        output.reserveCapacity(input.count)
        for byte in input {
            if chachaOffset >= chachaBytes.count {
                chachaBytes = SSRChaCha20.block(
                    key: key, nonce: nonce, counter: chachaCounter, ietf: ietf
                )
                chachaOffset = 0
                chachaCounter &+= 1
            }
            output.append(byte ^ chachaBytes[chachaOffset])
            chachaOffset += 1
        }
        return output
    }
}

// MARK: - ChaCha20 block function (pure Swift)

/// Implements the ChaCha20 quarter-round core.  CryptoKit only exposes
/// ChaCha20-Poly1305 (AEAD), not the raw stream cipher SSR needs.
public enum SSRChaCha20 {
    private static func rotateLeft(_ value: UInt32, by n: UInt32) -> UInt32 {
        (value << n) | (value >> (32 - n))
    }

    private static func quarterRound(
        _ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int
    ) {
        s[a] = s[a] &+ s[b]; s[d] = rotateLeft(s[d] ^ s[a], by: 16)
        s[c] = s[c] &+ s[d]; s[b] = rotateLeft(s[b] ^ s[c], by: 12)
        s[a] = s[a] &+ s[b]; s[d] = rotateLeft(s[d] ^ s[a], by: 8)
        s[c] = s[c] &+ s[d]; s[b] = rotateLeft(s[b] ^ s[c], by: 7)
    }

    private static func littleEndianUInt32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    /// Produces one 64-byte keystream block.
    public static func block(
        key: [UInt8], nonce: [UInt8], counter: UInt64, ietf: Bool
    ) -> [UInt8] {
        var state = [UInt32](repeating: 0, count: 16)
        state[0] = 0x6170_7865
        state[1] = 0x3320_646E
        state[2] = 0x7962_2D32
        state[3] = 0x6B20_6574
        for i in 0 ..< 8 {
            state[4 + i] = littleEndianUInt32(key, at: i * 4)
        }
        if ietf {
            state[12] = UInt32(truncatingIfNeeded: counter)
            state[13] = littleEndianUInt32(nonce, at: 0)
            state[14] = littleEndianUInt32(nonce, at: 4)
            state[15] = littleEndianUInt32(nonce, at: 8)
        } else {
            state[12] = UInt32(truncatingIfNeeded: counter)
            state[13] = UInt32(truncatingIfNeeded: counter >> 32)
            state[14] = littleEndianUInt32(nonce, at: 0)
            state[15] = littleEndianUInt32(nonce, at: 4)
        }

        var working = state
        for _ in 0 ..< 10 {
            quarterRound(&working, 0, 4, 8, 12)
            quarterRound(&working, 1, 5, 9, 13)
            quarterRound(&working, 2, 6, 10, 14)
            quarterRound(&working, 3, 7, 11, 15)
            quarterRound(&working, 0, 5, 10, 15)
            quarterRound(&working, 1, 6, 11, 12)
            quarterRound(&working, 2, 7, 8, 13)
            quarterRound(&working, 3, 4, 9, 14)
        }
        var words = [UInt32](repeating: 0, count: 16)
        for i in 0 ..< 16 { words[i] = working[i] &+ state[i] }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(64)
        for word in words {
            bytes.append(UInt8(truncatingIfNeeded: word))
            bytes.append(UInt8(truncatingIfNeeded: word >> 8))
            bytes.append(UInt8(truncatingIfNeeded: word >> 16))
            bytes.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return bytes
    }
}

// MARK: - Engine

/// A two-direction SSR stream cipher session.
///
/// Call `startOutbound(iv:)` before the first `encrypt`, and
/// `startInbound(iv:)` once the peer's IV has been consumed from the wire.
/// The engine is intentionally NOT `Sendable`: it is owned by exactly one
/// SwiftNIO channel handler and mutated only on that channel's event loop.
public final class SSRStreamCipherEngine {
    public let type: SSRStreamCipherType
    private let masterKey: [UInt8]
    private var encryptor: SSRStreamState?
    private var decryptor: SSRStreamState?

    public convenience init(type: SSRStreamCipherType, password: String) throws {
        guard !password.isEmpty || type == .none else {
            throw SSRStreamCipherError.invalidPassword
        }
        try self.init(
            type: type,
            key: SSRKeyDerivation.evpBytesToKey(
                password: password, length: type.keyLength
            )
        )
    }

    /// Initialises with an explicit key.  Used by conformance tests (NIST
    /// AES-CFB vectors) and by peers that store the derived key material
    /// instead of the password.
    public init(type: SSRStreamCipherType, key: [UInt8]) throws {
        #if !canImport(CommonCrypto)
        switch type {
        case .aes128CFB, .aes192CFB, .aes256CFB:
            throw SSRStreamCipherError.cryptoUnavailable("CommonCrypto")
        default:
            break
        }
        #endif
        guard key.count == type.keyLength else {
            throw SSRStreamCipherError.invalidIV(
                expected: type.keyLength, actual: key.count
            )
        }
        self.type = type
        self.masterKey = key
    }

    public var ivLength: Int { type.ivLength }

    public func startOutbound(iv: [UInt8]) throws {
        guard iv.count == type.ivLength else {
            throw SSRStreamCipherError.invalidIV(
                expected: type.ivLength, actual: iv.count
            )
        }
        encryptor = try SSRStreamState(
            type: type, key: masterKey, iv: iv, encrypting: true
        )
    }

    public func startInbound(iv: [UInt8]) throws {
        guard iv.count == type.ivLength else {
            throw SSRStreamCipherError.invalidIV(
                expected: type.ivLength, actual: iv.count
            )
        }
        decryptor = try SSRStreamState(
            type: type, key: masterKey, iv: iv, encrypting: false
        )
    }

    public func encrypt(_ plaintext: Data) throws -> Data {
        guard let encryptor else {
            throw SSRStreamCipherError.stateNotInitialised("outbound IV")
        }
        return Data(try encryptor.xor(Array(plaintext)))
    }

    public func decrypt(_ ciphertext: Data) throws -> Data {
        guard let decryptor else {
            throw SSRStreamCipherError.stateNotInitialised("inbound IV")
        }
        return Data(try decryptor.xor(Array(ciphertext)))
    }
}
