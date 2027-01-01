import Foundation

// Ciphers that TLS no longer uses, for reading old captures. They must not protect anything.

/// DES and Triple DES (FIPS 46-3).
struct DESBlockCipher: Sendable {
    /// Two words of six-bit groups for each of 16 rounds, in the order of decryption.
    private let keys: [UInt32]

    /// The key has 8, 16 or 24 bytes. Every eighth bit is ignored.
    init?(_ key: some Collection<UInt8>) {
        guard [8, 16, 24].contains(key.count) else { return nil }
        let bytes = Array(key)
        func part(_ index: Int) -> UInt64 { bytes[(8 * index)..<(8 * index + 8)].reduce(0) { $0 << 8 | UInt64($1) } }
        let schedule = Self.schedule(part(0))
        if bytes.count == 8 {
            keys = Self.reversed(schedule)
        } else {
            // Encryption is E(k3, D(k2, E(k1, x))), so this undoes k3 first.
            let third = bytes.count == 24 ? Self.schedule(part(2)) : schedule
            keys = Self.reversed(third) + Self.schedule(part(1)) + Self.reversed(schedule)
        }
    }

    /// Undoes CBC mode. The padding stays. `nil` if `data` is not whole blocks.
    func decryptCBC(_ data: some Collection<UInt8>, initial: some Collection<UInt8>) -> [UInt8]? {
        guard data.count % 8 == 0, initial.count == 8 else { return nil }
        let input = Array(data)
        var last = initial.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        var output = [UInt8]()
        output.reserveCapacity(input.count)
        input.withUnsafeBytes { input in
            keys.withUnsafeBufferPointer { keys in
                Self.boxes.withUnsafeBufferPointer { boxes in
                    for start in stride(from: 0, to: input.count, by: 8) {
                        let coded = UInt64(bigEndian: input.loadUnaligned(fromByteOffset: start, as: UInt64.self))
                        let plain = Self.apply(keys, boxes, coded) ^ last
                        withUnsafeBytes(of: plain.bigEndian) { output.append(contentsOf: $0) }
                        last = coded
                    }
                }
            }
        }
        return output
    }

    private static func apply(
        _ keys: UnsafeBufferPointer<UInt32>, _ boxes: UnsafeBufferPointer<UInt32>, _ block: UInt64
    ) -> UInt64 {
        var (left, right) = (UInt32(truncatingIfNeeded: block >> 32), UInt32(truncatingIfNeeded: block))
        initial(&left, &right)
        for stage in stride(from: 0, to: keys.count, by: 32) {
            for round in stride(from: stage, to: stage + 32, by: 2) {
                // The expansion repeats the outer bits of each group of four, so two rotations show
                // the odd and the even groups of six.
                let odd = (right >> 1 | right << 31) >> 2 ^ keys[round]
                let even = (right << 3 | right >> 29) >> 2 ^ keys[round + 1]
                var mixed = boxes[Int(odd >> 24 & 63)] ^ boxes[128 + Int(odd >> 16 & 63)]
                mixed ^= boxes[256 + Int(odd >> 8 & 63)] ^ boxes[384 + Int(odd & 63)]
                mixed ^= boxes[64 + Int(even >> 24 & 63)] ^ boxes[192 + Int(even >> 16 & 63)]
                mixed ^= boxes[320 + Int(even >> 8 & 63)] ^ boxes[448 + Int(even & 63)]
                (left, right) = (right, left ^ mixed)
            }
            // The last round does not change sides.
            (left, right) = (right, left)
        }
        final(&left, &right)
        return UInt64(left) << 32 | UInt64(right)
    }

    private static func exchange(_ a: inout UInt32, _ b: inout UInt32, _ shift: UInt32, _ mask: UInt32) {
        let bits = (a >> shift ^ b) & mask
        b ^= bits
        a ^= bits << shift
    }
    private static func initial(_ a: inout UInt32, _ b: inout UInt32) {
        exchange(&a, &b, 4, 0x0f0f_0f0f)
        exchange(&a, &b, 16, 0x0000_ffff)
        exchange(&b, &a, 2, 0x3333_3333)
        exchange(&b, &a, 8, 0x00ff_00ff)
        exchange(&a, &b, 1, 0x5555_5555)
    }
    private static func final(_ a: inout UInt32, _ b: inout UInt32) {
        exchange(&a, &b, 1, 0x5555_5555)
        exchange(&b, &a, 8, 0x00ff_00ff)
        exchange(&b, &a, 2, 0x3333_3333)
        exchange(&a, &b, 16, 0x0000_ffff)
        exchange(&a, &b, 4, 0x0f0f_0f0f)
    }

    /// The round keys in the order of encryption.
    private static func schedule(_ key: UInt64) -> [UInt32] {
        func bit(_ value: UInt64, _ place: UInt8, of width: UInt8) -> UInt64 { value >> UInt64(width - place) & 1 }
        var halves = choice1.reduce(UInt64(0)) { $0 << 1 | bit(key, $1, of: 64) }
        var result = [UInt32]()
        for round in 0..<16 {
            for _ in 0..<([0, 1, 8, 15].contains(round) ? 1 : 2) {
                // Both halves of 28 bits turn by one.
                let carried = halves >> 27 & 0x1000_0001
                halves = (halves << 1 & 0xff_ffff_ffff_ffff & ~0x1000_0001) | carried
            }
            let groups = (0..<8).map { group in
                choice2[(6 * group)..<(6 * group + 6)].reduce(UInt32(0)) { $0 << 1 | UInt32(bit(halves, $1, of: 56)) }
            }
            result.append(groups[0] << 24 | groups[2] << 16 | groups[4] << 8 | groups[6])
            result.append(groups[1] << 24 | groups[3] << 16 | groups[5] << 8 | groups[7])
        }
        return result
    }
    private static func reversed(_ keys: [UInt32]) -> [UInt32] {
        (0..<16).reversed().flatMap { [keys[2 * $0], keys[2 * $0 + 1]] }
    }

    private static let choice1: [UInt8] = [
        57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
    ]
    private static let choice2: [UInt8] = [
        14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
    ]
    private static let order: [UInt8] = [
        16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
    ]
    /// The eight substitutions, a row of 16 hexadecimal digits for each value of the outer bits.
    private static let substitutions = [
        "e4d12fb83a6c5907 0f74e2d1a6cb9538 41e8d62bfc973a50 fc8249175b3ea06d",
        "f18e6b34972dc05a 3d47f28ec01a69b5 0e7ba4d158c6932f d8a13f42b67c05e9",
        "a09e63f51dc7b428 d709346a285ecbf1 d6498f30b12c5ae7 1ad069874fe3b52c",
        "7de3069a1285bc4f d8b56f03472c1ae9 a690cb7df13e5284 3f06a1d8945bc72e",
        "2c417ab6853fd0e9 eb2c47d150fa3986 421bad78f9c5630e b8c71e2d6f09a453",
        "c1af92680d34e75b af427c9561de0b38 9ef528c3704a1db6 432c95fabe17608d",
        "4b2ef08d3c975a61 d0b7491ae35c2f86 14bdc37eaf680592 6bd814a7950fe23c",
        "d2846fb1a93e50c7 1fd8a374c56b0e92 7b419ce206adf358 21e74a8dfc90356b",
    ]
    /// The output of each substitution for all 64 inputs, with its bits in their final order.
    private static let boxes: [UInt32] = substitutions.enumerated().flatMap { box, text in
        let digits = text.compactMap(\.hexDigitValue)
        return (0..<64).map { input in
            let value = UInt32(digits[((input >> 4 & 2) | (input & 1)) * 16 + (input >> 1 & 15)])
            let word = value << UInt32(28 - 4 * box)
            return order.reduce(UInt32(0)) { $0 << 1 | word >> UInt32(32 - $1) & 1 }
        }
    }
}

/// RC4. The key stream continues from one call to the next.
struct RC4Stream: Sendable {
    private var state = Array(UInt8.min...UInt8.max)
    private var (i, j) = (UInt8(0), UInt8(0))

    init?(_ key: some Collection<UInt8>) {
        guard !key.isEmpty, key.count <= 256 else { return nil }
        let key = Array(key)
        var j: UInt8 = 0
        for index in 0..<256 {
            j = j &+ state[index] &+ key[index % key.count]
            state.swapAt(index, Int(j))
        }
    }

    mutating func apply(_ data: some Collection<UInt8>) -> [UInt8] {
        var output = Array(data)
        for index in output.indices {
            i &+= 1
            j = j &+ state[Int(i)]
            state.swapAt(Int(i), Int(j))
            output[index] ^= state[Int(state[Int(i)] &+ state[Int(j)])]
        }
        return output
    }
}
