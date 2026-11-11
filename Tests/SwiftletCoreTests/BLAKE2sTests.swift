import Foundation
import Testing
@testable import SwiftletCore

@Suite("BLAKE2s")
struct BLAKE2sTests {
    @Test func rfc7693EmptyVector() throws {
        let digest = try BLAKE2s.hash(Data())
        #expect(hex(digest) == "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
    }

    @Test func abcVector() throws {
        let digest = try BLAKE2s.hash(Data("abc".utf8))
        #expect(hex(digest) == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    }

    @Test func keyedVector() throws {
        let key = Data((0 ..< 32).map(UInt8.init))
        let digest = try BLAKE2s.hash(Data("abc".utf8), key: key)
        #expect(hex(digest) == "a281f725754969a702f6fe36fc591b7def866e4b70173ece402fc01c064d6b65")
    }

    @Test func variableDigestLengthVector() throws {
        let digest = try BLAKE2s.hash(Data("wireguard".utf8), outputLength: 16)
        #expect(hex(digest) == "f63395e6393f7d8e4ea545c2aed61596")
    }

    @Test func rejectsUnsupportedLengths() {
        #expect(throws: BLAKE2s.Failure.invalidKeyLength) {
            _ = try BLAKE2s.hash(Data(), key: Data(repeating: 0, count: 33))
        }
        #expect(throws: BLAKE2s.Failure.invalidDigestLength) {
            _ = try BLAKE2s.hash(Data(), outputLength: 0)
        }
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
