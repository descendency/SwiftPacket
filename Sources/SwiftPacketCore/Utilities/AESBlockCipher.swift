import Foundation

/// AES with a key of 128, 192 or 256 bits (FIPS 197), one block at a time, and the modes that
/// CryptoKit does not offer.
///
/// It serves to open captured traffic with a known key. Its timing depends on the data, so it must
/// not protect secrets.
struct AESBlockCipher: Sendable {
    private let keys: [UInt8]
    private let rounds: Int

    private static let sbox = AES128Block.sbox
    private static let inverse: [UInt8] = {
        var table = [UInt8](repeating: 0, count: 256)
        for (index, value) in sbox.enumerated() { table[Int(value)] = UInt8(index) }
        return table
    }()
    /// The products of each byte with 9, 11, 13 and 14.
    private static let products: [[UInt8]] = [9, 11, 13, 14].map { factor in
        (0..<256).map { byte in
            var (result, value) = (UInt8(0), UInt8(byte))
            for bit in 0..<4 {
                if factor >> bit & 1 == 1 { result ^= value }
                value = doubled(value)
            }
            return result
        }
    }
    private static func doubled(_ value: UInt8) -> UInt8 { value << 1 ^ (value & 0x80 != 0 ? 0x1b : 0) }

    init?(_ key: some Collection<UInt8>) {
        let size = key.count / 4
        guard [16, 24, 32].contains(key.count) else { return nil }
        var keys = Array(key)
        rounds = size + 6
        var constant: UInt8 = 1
        for index in size..<(4 * (rounds + 1)) {
            var word = Array(keys[(index * 4 - 4)...])
            if index % size == 0 {
                word = [word[1], word[2], word[3], word[0]].map { Self.sbox[Int($0)] }
                word[0] ^= constant
                constant = Self.doubled(constant)
            } else if size == 8, index % 8 == 4 {
                word = word.map { Self.sbox[Int($0)] }
            }
            for place in 0..<4 { keys.append(keys[(index - size) * 4 + place] ^ word[place]) }
        }
        self.keys = keys
    }

    func encrypt(_ block: inout [UInt8]) {
        for place in 0..<16 { block[place] ^= keys[place] }
        var next = block
        for round in 1...rounds {
            // The rows move while the bytes are replaced.
            for place in 0..<16 { next[place] = Self.sbox[Int(block[(place + place % 4 * 4) % 16])] }
            if round < rounds {
                for column in stride(from: 0, to: 16, by: 4) {
                    let (a, b, c, d) = (next[column], next[column + 1], next[column + 2], next[column + 3])
                    let all = a ^ b ^ c ^ d
                    next[column] = a ^ all ^ Self.doubled(a ^ b)
                    next[column + 1] = b ^ all ^ Self.doubled(b ^ c)
                    next[column + 2] = c ^ all ^ Self.doubled(c ^ d)
                    next[column + 3] = d ^ all ^ Self.doubled(d ^ a)
                }
            }
            for place in 0..<16 { block[place] = next[place] ^ keys[round * 16 + place] }
        }
    }

    func decrypt(_ block: inout [UInt8]) {
        for place in 0..<16 { block[place] ^= keys[rounds * 16 + place] }
        var next = block
        let (nine, eleven, thirteen, fourteen) = (Self.products[0], Self.products[1], Self.products[2], Self.products[3])
        for round in (0..<rounds).reversed() {
            for place in 0..<16 {
                next[(place + place % 4 * 4) % 16] = Self.inverse[Int(block[place])]
            }
            for place in 0..<16 { next[place] ^= keys[round * 16 + place] }
            if round > 0 {
                for column in stride(from: 0, to: 16, by: 4) {
                    let part = (0..<4).map { Int(next[column + $0]) }
                    for row in 0..<4 {
                        next[column + row] =
                            fourteen[part[row]] ^ eleven[part[(row + 1) % 4]] ^ thirteen[part[(row + 2) % 4]]
                            ^ nine[part[(row + 3) % 4]]
                    }
                }
            }
            block = next
        }
    }

    // MARK: Modes

    /// Undoes CBC mode. The padding stays. `nil` if `data` is not whole blocks.
    func decryptCBC(_ data: some Collection<UInt8>, initial: some Collection<UInt8>) -> [UInt8]? {
        guard data.count % 16 == 0, initial.count == 16 else { return nil }
        let input = Array(data)
        var (output, last) = ([UInt8](), Array(initial))
        output.reserveCapacity(input.count)
        for start in stride(from: 0, to: input.count, by: 16) {
            let coded = Array(input[start..<(start + 16)])
            var block = coded
            decrypt(&block)
            for place in 0..<16 { output.append(block[place] ^ last[place]) }
            last = coded
        }
        return output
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
