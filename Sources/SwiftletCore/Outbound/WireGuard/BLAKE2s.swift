import Foundation

enum BLAKE2s {
    enum Failure: Error, Equatable {
        case invalidKeyLength
        case invalidDigestLength
    }

    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]

    private static let sigma: [[UInt8]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    static func hash(
        _ input: Data,
        key: Data = Data(),
        outputLength: Int = 32
    ) throws -> Data {
        guard key.count <= 32 else { throw Failure.invalidKeyLength }
        guard (1 ... 32).contains(outputLength) else {
            throw Failure.invalidDigestLength
        }

        var state = iv
        state[0] ^= 0x0101_0000 ^ (UInt32(key.count) << 8) ^ UInt32(outputLength)
        var count: UInt64 = 0
        var remaining = input

        if !key.isEmpty {
            var keyBlock = [UInt8](repeating: 0, count: 64)
            keyBlock.replaceSubrange(0 ..< key.count, with: key)
            count = 64
            compress(&state, block: keyBlock, byteCount: count, final: input.isEmpty)
            if input.isEmpty { return serialize(state, outputLength: outputLength) }
        }

        while remaining.count > 64 {
            let block = Array(remaining.prefix(64))
            count += 64
            compress(&state, block: block, byteCount: count, final: false)
            remaining.removeFirst(64)
        }

        let finalBlock = Array(remaining) + [UInt8](repeating: 0, count: 64 - remaining.count)
        count += UInt64(remaining.count)
        compress(&state, block: finalBlock, byteCount: count, final: true)
        return serialize(state, outputLength: outputLength)
    }

    private static func compress(
        _ state: inout [UInt32],
        block: [UInt8],
        byteCount: UInt64,
        final: Bool
    ) {
        var message = [UInt32](repeating: 0, count: 16)
        for index in 0 ..< 16 {
            let offset = index * 4
            message[index] = UInt32(block[offset])
                | (UInt32(block[offset + 1]) << 8)
                | (UInt32(block[offset + 2]) << 16)
                | (UInt32(block[offset + 3]) << 24)
        }

        var v = state + iv
        v[12] ^= UInt32(truncatingIfNeeded: byteCount)
        v[13] ^= UInt32(truncatingIfNeeded: byteCount >> 32)
        if final { v[14] = ~v[14] }

        for round in 0 ..< 10 {
            let s = sigma[round]
            mix(&v, 0, 4, 8, 12, message[Int(s[0])], message[Int(s[1])])
            mix(&v, 1, 5, 9, 13, message[Int(s[2])], message[Int(s[3])])
            mix(&v, 2, 6, 10, 14, message[Int(s[4])], message[Int(s[5])])
            mix(&v, 3, 7, 11, 15, message[Int(s[6])], message[Int(s[7])])
            mix(&v, 0, 5, 10, 15, message[Int(s[8])], message[Int(s[9])])
            mix(&v, 1, 6, 11, 12, message[Int(s[10])], message[Int(s[11])])
            mix(&v, 2, 7, 8, 13, message[Int(s[12])], message[Int(s[13])])
            mix(&v, 3, 4, 9, 14, message[Int(s[14])], message[Int(s[15])])
        }

        for index in 0 ..< 8 {
            state[index] ^= v[index] ^ v[index + 8]
        }
    }

    private static func mix(
        _ v: inout [UInt32],
        _ a: Int, _ b: Int, _ c: Int, _ d: Int,
        _ x: UInt32, _ y: UInt32
    ) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotateRight(v[d] ^ v[a], by: 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], by: 12)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotateRight(v[d] ^ v[a], by: 8)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], by: 7)
    }

    private static func rotateRight(_ value: UInt32, by amount: UInt32) -> UInt32 {
        (value >> amount) | (value << (32 - amount))
    }

    private static func serialize(_ state: [UInt32], outputLength: Int) -> Data {
        var bytes = [UInt8]()
        bytes.reserveCapacity(32)
        for word in state {
            bytes.append(UInt8(truncatingIfNeeded: word))
            bytes.append(UInt8(truncatingIfNeeded: word >> 8))
            bytes.append(UInt8(truncatingIfNeeded: word >> 16))
            bytes.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return Data(bytes.prefix(outputLength))
    }
}
