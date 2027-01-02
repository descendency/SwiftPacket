import Foundation

/// AES with a key of 128, 192 or 256 bits (FIPS 197), one block at a time, and the modes that
/// CryptoKit does not offer.
///
/// It serves to open captured traffic with a known key. Its timing depends on the data, so it must
/// not protect secrets.
struct AESBlockCipher: Sendable {
    /// The round keys, four words for each round and four more.
    private let keys: [UInt32]
    private let rounds: Int

    private static let sbox = AES128Block.sbox
    private static let inverse: [UInt8] = {
        var table = [UInt8](repeating: 0, count: 256)
        for (index, value) in sbox.enumerated() { table[Int(value)] = UInt8(index) }
        return table
    }()
    /// What one byte of a column adds to a round of decryption: its replacement times 14, 9, 13 and 11.
    private static let inverseColumns: [UInt32] = inverse.map { value in
        let two = doubled(value)
        let four = doubled(two)
        let eight = doubled(four)
        let nine = eight ^ value
        return UInt32(eight ^ four ^ two) << 24 | UInt32(nine) << 16 | UInt32(nine ^ four) << 8 | UInt32(nine ^ two)
    }
    private static func doubled(_ value: UInt8) -> UInt8 { value << 1 ^ (value & 0x80 != 0 ? 0x1b : 0) }

    init?(_ key: some Collection<UInt8>) {
        let size = key.count / 4
        guard [16, 24, 32].contains(key.count) else { return nil }
        rounds = size + 6
        let count = 4 * (size + 7)
        var keys = [UInt32]()
        keys.reserveCapacity(count)
        var word: UInt32 = 0
        for (index, byte) in key.enumerated() {
            word = word << 8 | UInt32(byte)
            if index % 4 == 3 { keys.append(word) }
        }
        var constant: UInt8 = 1
        Self.sbox.withUnsafeBufferPointer { sbox in
            func substituted(_ word: UInt32) -> UInt32 { AES128Block.substitute(sbox, word, word, word, word) }
            for index in size..<count {
                var word = keys[index - 1]
                if index % size == 0 {
                    word = substituted(word << 8 | word >> 24) ^ UInt32(constant) << 24
                    constant = Self.doubled(constant)
                } else if size == 8, index % 8 == 4 {
                    word = substituted(word)
                }
                keys.append(keys[index - size] ^ word)
            }
        }
        self.keys = keys
    }

    func encrypt(_ block: inout [UInt8]) {
        let result = encrypt(block.withUnsafeBytes { $0.loadUnaligned(as: SIMD16<UInt8>.self) })
        for place in 0..<16 { block[place] = result[place] }
    }

    func encrypt(_ block: SIMD16<UInt8>) -> SIMD16<UInt8> {
        keys.withUnsafeBufferPointer { keys in
            func key(_ round: Int) -> SIMD4<UInt32> {
                SIMD4(keys[4 * round], keys[4 * round + 1], keys[4 * round + 2], keys[4 * round + 3])
            }
            let state = SIMD4<UInt32>(bigEndianBytes: block) ^ key(0)
            return AES128Block.encrypt(state, rounds: rounds) { round, _ in key(round) }.bigEndianBytes
        }
    }

    // MARK: Modes

    /// Undoes CBC mode. The padding stays. `nil` if `data` is not whole blocks.
    func decryptCBC(_ data: some Collection<UInt8>, initial: some Collection<UInt8>) -> [UInt8]? {
        guard data.count % 16 == 0, initial.count == 16 else { return nil }
        let input = Array(data)
        // The round keys in reverse. All but the outer ones go through the mixing of columns, so
        // that each round can be a few table lookups (FIPS 197 section 5.3.5).
        var reversed = [UInt32]()
        reversed.reserveCapacity(keys.count)
        for round in (0...rounds).reversed() {
            for word in keys[(4 * round)..<(4 * round + 4)] {
                reversed.append(
                    round == 0 || round == rounds
                        ? word : Self.combined(Self.inverseColumns) { Self.sbox[Int(word >> UInt32(24 - 8 * $0) & 255)] })
            }
        }
        var last = Array(initial).withUnsafeBytes { Self.words($0, 0) }
        return [UInt8](unsafeUninitializedCapacity: input.count) { output, count in
            let output = UnsafeMutableRawBufferPointer(output)
            input.withUnsafeBytes { input in
                reversed.withUnsafeBufferPointer { keys in
                    Self.inverseColumns.withUnsafeBufferPointer { columns in
                        Self.inverse.withUnsafeBufferPointer { inverse in
                            for start in stride(from: 0, to: input.count, by: 16) {
                                let coded = Self.words(input, start)
                                let plain = Self.decrypted(coded, keys, columns, inverse) ^ last
                                output.storeBytes(of: plain.bigEndianBytes, toByteOffset: start, as: SIMD16<UInt8>.self)
                                last = coded
                            }
                        }
                    }
                }
            }
            count = input.count
        }
    }

    private static func words(_ bytes: UnsafeRawBufferPointer, _ start: Int) -> SIMD4<UInt32> {
        SIMD4(bigEndianBytes: bytes.loadUnaligned(fromByteOffset: start, as: SIMD16<UInt8>.self))
    }
    private static func combined(_ columns: [UInt32], _ byte: (Int) -> UInt8) -> UInt32 {
        (0..<4).reduce(UInt32(0)) { result, place in
            let value = columns[Int(byte(place))]
            return result ^ (value >> UInt32(8 * place) | value << UInt32((32 - 8 * place) & 31))
        }
    }
    @inline(__always)
    private static func decrypted(
        _ block: SIMD4<UInt32>, _ keys: UnsafeBufferPointer<UInt32>, _ columns: UnsafeBufferPointer<UInt32>,
        _ inverse: UnsafeBufferPointer<UInt8>
    ) -> SIMD4<UInt32> {
        func key(_ place: Int) -> SIMD4<UInt32> { SIMD4(keys[place], keys[place + 1], keys[place + 2], keys[place + 3]) }
        var state = block ^ key(0)
        var place = 4
        // The bytes of each new column come from four old ones.
        func column(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32) -> UInt32 {
            let (w, x) = (columns[Int(a >> 24)], columns[Int(b >> 16 & 255)])
            let (y, z) = (columns[Int(c >> 8 & 255)], columns[Int(d & 255)])
            return w ^ (x >> 8 | x << 24) ^ (y >> 16 | y << 16) ^ (z >> 24 | z << 8)
        }
        func last(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32) -> UInt32 {
            let high = UInt32(inverse[Int(a >> 24)]) << 24 | UInt32(inverse[Int(b >> 16 & 255)]) << 16
            return high | UInt32(inverse[Int(c >> 8 & 255)]) << 8 | UInt32(inverse[Int(d & 255)])
        }
        while place < keys.count - 4 {
            let s = state
            state = SIMD4(
                column(s[0], s[3], s[2], s[1]), column(s[1], s[0], s[3], s[2]),
                column(s[2], s[1], s[0], s[3]), column(s[3], s[2], s[1], s[0]))
            state ^= key(place)
            place += 4
        }
        let s = state
        return SIMD4(
            last(s[0], s[3], s[2], s[1]), last(s[1], s[0], s[3], s[2]),
            last(s[2], s[1], s[0], s[3]), last(s[3], s[2], s[1], s[0])) ^ key(place)
    }

    /// Applies CTR mode, which is its own inverse. Returns the next counter with the bytes.
    func applyCTR(_ data: some Collection<UInt8>, counter: some Collection<UInt8>) -> (bytes: [UInt8], next: [UInt8]) {
        var (output, counter) = (Array(data), Array(counter))
        for start in stride(from: 0, to: output.count, by: 16) {
            var block = counter
            encrypt(&block)
            for place in start..<min(start + 16, output.count) { output[place] ^= block[place - start] }
            for place in (0..<16).reversed() {
                counter[place] &+= 1
                if counter[place] != 0 { break }
            }
        }
        return (output, counter)
    }

    /// The code of a message (AES-CMAC, RFC 4493).
    func authenticationCode(_ message: some Collection<UInt8>) -> [UInt8] {
        let message = Array(message)
        var mask = [UInt8](repeating: 0, count: 16)
        encrypt(&mask)
        mask = Self.shifted(mask)
        let start = message.isEmpty ? 0 : (message.count - 1) / 16 * 16
        var state = [UInt8](repeating: 0, count: 16)
        for block in stride(from: 0, to: start, by: 16) {
            for place in 0..<16 { state[place] ^= message[block + place] }
            encrypt(&state)
        }
        var last = Array(message[start...])
        if last.count < 16 {
            mask = Self.shifted(mask)
            last.append(0x80)
            last += [UInt8](repeating: 0, count: 16 - last.count)
        }
        for place in 0..<16 { state[place] ^= last[place] ^ mask[place] }
        encrypt(&state)
        return state
    }
    private static func shifted(_ value: [UInt8]) -> [UInt8] {
        var result = value
        for index in 0..<16 { result[index] = value[index] << 1 | (index < 15 ? value[index + 1] >> 7 : 0) }
        if value[0] & 0x80 != 0 { result[15] ^= 0x87 }
        return result
    }

    /// Opens CCM (RFC 3610). The nonce has 7 to 13 bytes, and the tag 4 to 16.
    func openCCM(
        _ sealed: some Collection<UInt8>, tag: some Collection<UInt8>, nonce: some Collection<UInt8>,
        authenticating data: some Collection<UInt8>
    ) -> [UInt8]? {
        let size = 15 - nonce.count
        guard (2...8).contains(size), (4...16).contains(tag.count), tag.count % 2 == 0, data.count < 0xFF00,
            size == 8 || UInt64(sealed.count) >> (8 * size) == 0
        else { return nil }
        let first = [UInt8(size - 1)] + nonce
        let mask = applyCTR([UInt8](repeating: 0, count: 16), counter: first + [UInt8](repeating: 0, count: size))
        let text = applyCTR(sealed, counter: mask.next).bytes

        // The tag covers the lengths, the data and the text, each up to a whole block.
        var state = [UInt8(data.isEmpty ? 0 : 0x40) | UInt8((tag.count - 2) / 2 * 8) | UInt8(size - 1)] + nonce
        for place in (0..<size).reversed() { state.append(UInt8(truncatingIfNeeded: UInt64(text.count) >> (8 * place))) }
        encrypt(&state)
        func add(_ bytes: [UInt8]) {
            for start in stride(from: 0, to: bytes.count, by: 16) {
                for place in start..<min(start + 16, bytes.count) { state[place - start] ^= bytes[place] }
                encrypt(&state)
            }
        }
        if !data.isEmpty { add([UInt8(data.count >> 8), UInt8(data.count & 0xFF)] + data) }
        add(text)
        return zip(tag, zip(state, mask.bytes)).allSatisfy { $0 == $1.0 ^ $1.1 } ? text : nil
    }

    /// Opens AES-SIV-CMAC (RFC 5297), whose key is twice as long. `sealed` starts with the code.
    static func openSIV(
        _ sealed: some Collection<UInt8>, key: some Collection<UInt8>, authenticating parts: [Data]
    ) -> [UInt8]? {
        guard sealed.count >= 16, key.count % 2 == 0, let code = AESBlockCipher(key.prefix(key.count / 2)),
            let cipher = AESBlockCipher(key.suffix(key.count / 2))
        else { return nil }
        let tag = Array(sealed.prefix(16))
        var counter = tag
        counter[8] &= 0x7f
        counter[12] &= 0x7f
        let text = cipher.applyCTR(sealed.dropFirst(16), counter: counter).bytes
        func mixed(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] { zip(a, b).map { $0 ^ $1 } }
        var state = code.authenticationCode([UInt8](repeating: 0, count: 16))
        for part in parts { state = mixed(shifted(state), code.authenticationCode(part)) }
        let last =
            text.count >= 16
            ? text.dropLast(16) + mixed(Array(text.suffix(16)), state)
            : mixed(shifted(state), text + [0x80] + [UInt8](repeating: 0, count: 15 - text.count))
        return code.authenticationCode(last) == tag ? text : nil
    }
}
