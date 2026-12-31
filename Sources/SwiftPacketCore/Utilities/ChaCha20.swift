import Foundation

/// The raw ChaCha20 key stream (RFC 8439). CryptoKit only has it together with its tag, and QUIC
/// headers and the cipher of OpenSSH need it alone.
enum ChaCha20 {
    /// One block of the key stream.
    /// - Parameter input: The counter and the nonce, 16 bytes in all.
    static func block(key: Data, input: [UInt8]) -> [UInt8] {
        func words(_ bytes: some Collection<UInt8>) -> [UInt32] {
            let bytes = Array(bytes)
            return stride(from: 0, to: bytes.count, by: 4).map { (place: Int) -> UInt32 in
                bytes[place..<place + 4].reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            }
        }
        var start: [UInt32] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574]
        start += words(key)
        start += words(input)
        var state = start
        func turn(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            func mix(_ x: Int, _ y: Int, _ z: Int, _ bits: UInt32) {
                state[x] &+= state[y]
                let value = state[z] ^ state[x]
                state[z] = value << bits | value >> (32 - bits)
            }
            mix(a, b, d, 16)
            mix(c, d, b, 12)
            mix(a, b, d, 8)
            mix(c, d, b, 7)
        }
        for _ in 0..<10 {
            for column in 0..<4 { turn(column, 4 + column, 8 + column, 12 + column) }
            for column in 0..<4 {
                turn(column, 4 + (column + 1) % 4, 8 + (column + 2) % 4, 12 + (column + 3) % 4)
            }
        }
        return zip(state, start).flatMap { pair in
            let word = pair.0 &+ pair.1
            return (0..<4).map { (place: Int) -> UInt8 in UInt8(truncatingIfNeeded: word >> UInt32(8 * place)) }
        }
    }

    /// Applies the key stream with a counter and a nonce of eight bytes each, as OpenSSH does.
    static func apply(_ bytes: some Collection<UInt8>, key: Data, counter: UInt64, nonce: [UInt8]) -> Data {
        var output = Data(bytes)
        for start in stride(from: 0, to: output.count, by: 64) {
            let number = counter + UInt64(start / 64)
            var input = (0..<8).map { (place: Int) -> UInt8 in UInt8(truncatingIfNeeded: number >> UInt64(8 * place)) }
            input += nonce
            let mask = block(key: key, input: input)
            for place in start..<min(start + 64, output.count) { output[place] ^= mask[place - start] }
        }
        return output
    }
}

/// The one-time tag of RFC 8439.
enum Poly1305 {
    static func tag(_ message: some Collection<UInt8>, key: [UInt8]) -> [UInt8] {
        // Numbers have five parts of 26 bits each.
        func parts(_ bytes: [UInt8]) -> [UInt64] {
            var value: UInt64 = 0
            var bits: UInt64 = 0
            var result = [UInt64]()
            for byte in bytes {
                value |= UInt64(byte) << bits
                bits += 8
                if bits >= 26 {
                    result.append(value & 0x3FF_FFFF)
                    value >>= 26
                    bits -= 26
                }
            }
            result.append(value)
            // A whole block with its final one has 129 bits, so a sixth part is empty.
            return Array((result + [0, 0, 0, 0]).prefix(5))
        }
        var clamped = Array(key[..<16])
        for place in [3, 7, 11, 15] { clamped[place] &= 15 }
        for place in [4, 8, 12] { clamped[place] &= 252 }
        let r = parts(clamped)
        var sum: [UInt64] = [0, 0, 0, 0, 0]
        let message = Array(message)
        func carry(_ values: inout [UInt64]) {
            var rest: UInt64 = 0
            for index in 0..<5 {
                values[index] += rest
                rest = values[index] >> 26
                values[index] &= 0x3FF_FFFF
            }
            values[0] += rest * 5
            values[1] += values[0] >> 26
            values[0] &= 0x3FF_FFFF
        }
        for start in stride(from: 0, to: message.count, by: 16) {
            let chunk = parts(Array(message[start..<min(start + 16, message.count)]) + [1])
            for index in 0..<5 { sum[index] += chunk[index] }
            var product: [UInt64] = [0, 0, 0, 0, 0]
            for i in 0..<5 {
                for j in 0..<5 {
                    // 2^130 is 5 in this field.
                    product[(i + j) % 5] += sum[i] * r[j] * (i + j >= 5 ? 5 : 1)
                }
            }
            carry(&product)
            sum = product
        }
        carry(&sum)
        carry(&sum)
        // Takes the prime away if the sum is not below it.
        var reduced = sum
        reduced[0] += 5
        for index in 0..<4 {
            reduced[index + 1] += reduced[index] >> 26
            reduced[index] &= 0x3FF_FFFF
        }
        if reduced[4] >> 26 != 0 {
            reduced[4] &= 0x3FF_FFFF
            sum = reduced
        }
        var output = [UInt8]()
        var (value, bits, rest): (UInt64, UInt64, UInt16) = (0, 0, 0)
        for part in sum {
            value |= part << bits
            bits += 26
            while bits >= 8, output.count < 16 {
                rest = rest >> 8
                rest += UInt16(truncatingIfNeeded: value & 0xFF)
                rest += UInt16(key[16 + output.count])
                output.append(UInt8(truncatingIfNeeded: rest))
                value >>= 8
                bits -= 8
            }
        }
        return output
    }
}
