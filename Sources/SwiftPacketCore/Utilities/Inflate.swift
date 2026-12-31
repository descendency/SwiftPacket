import Foundation

/// Expands DEFLATE data (RFC 1951), alone or in a zlib (RFC 1950) or gzip (RFC 1952) wrapper.
public enum Inflate {
    public enum Format: Sendable {
        case raw
        case zlib
        case gzip
    }

    /// The expanded bytes, or `nil` if `data` is damaged, incomplete, fails its checksum, or
    /// expands past `maximumLength`.
    public static func expand(_ data: Data, _ format: Format, maximumLength: Int = 16 << 20) -> Data? {
        let input = [UInt8](data)
        switch format {
        case .raw:
            var stream = Stream(input, from: 0, limit: maximumLength)
            return stream.run() ? Data(stream.output) : nil
        case .zlib:
            guard input.count >= 6, input[0] & 15 == 8, (Int(input[0]) << 8 | Int(input[1])) % 31 == 0,
                input[1] & 0x20 == 0
            else { return nil }
            var stream = Stream(input, from: 2, limit: maximumLength)
            guard stream.run(), let sum = stream.trailer(4) else { return nil }
            return sum.reduce(UInt32(0), { $0 << 8 | UInt32($1) }) == adler32(stream.output)
                ? Data(stream.output) : nil
        case .gzip:
            var (output, position) = ([UInt8](), 0)
            // A gzip file is one or more members in a row.
            repeat {
                guard let start = gzipBody(input, position) else { return nil }
                var stream = Stream(input, from: start, limit: maximumLength - output.count)
                guard stream.run(), let end = stream.trailer(8) else { return nil }
                let numbers = [end.prefix(4), end.suffix(4)].map { $0.reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) } }
                guard numbers[0] == crc32(stream.output), numbers[1] == UInt32(truncatingIfNeeded: stream.output.count)
                else { return nil }
                output += stream.output
                position = stream.position
            } while position < input.count
            return Data(output)
        }
    }

    /// Where the compressed bytes of the gzip member at `start` begin.
    private static func gzipBody(_ input: [UInt8], _ start: Int) -> Int? {
        guard input.count >= start + 10, input[start] == 0x1f, input[start + 1] == 0x8b, input[start + 2] == 8
        else { return nil }
        let flags = input[start + 3]
        var position = start + 10
        if flags & 4 != 0 {
            guard input.count >= position + 2 else { return nil }
            position += 2 + Int(input[position]) + Int(input[position + 1]) << 8
        }
        for bit in [8, 16] as [UInt8] where flags & bit != 0 {
            guard position < input.count, let end = input[position...].firstIndex(of: 0) else { return nil }
            position = end + 1
        }
        if flags & 2 != 0 { position += 2 }
        return position <= input.count ? position : nil
    }

    static func adler32(_ bytes: [UInt8]) -> UInt32 {
        var (a, b) = (UInt32(1), UInt32(0))
        for byte in bytes {
            a = (a + UInt32(byte)) % 65521
            b = (b + a) % 65521
        }
        return b << 16 | a
    }

    private static let crcTable: [UInt32] = (0..<256).map { index in
        (0..<8).reduce(UInt32(index)) { value, _ in value & 1 == 1 ? 0xedb8_8320 ^ value >> 1 : value >> 1 }
    }
    static func crc32(_ bytes: [UInt8]) -> UInt32 {
        ~bytes.reduce(UInt32.max) { crcTable[Int(UInt8(truncatingIfNeeded: $0) ^ $1)] ^ $0 >> 8 }
    }

    // MARK: Huffman codes

    private struct Codes {
        /// How many codes have each length, and the symbols in code order.
        private(set) var counts = [Int](repeating: 0, count: 16)
        private(set) var symbols: [Int]

        init?(_ lengths: [Int]) {
            for length in lengths { counts[length] += 1 }
            counts[0] = 0
            var space = 1
            for length in 1...15 {
                space = space * 2 - counts[length]
                if space < 0 { return nil }
            }
            var next = [Int](repeating: 0, count: 16)
            for length in 1..<15 { next[length + 1] = next[length] + counts[length] }
            symbols = Array(repeating: 0, count: lengths.count)
            for (symbol, length) in lengths.enumerated() where length > 0 {
                symbols[next[length]] = symbol
                next[length] += 1
            }
        }
    }

    private static let fixedLiterals = Codes(
        (0..<288).map { $0 < 144 ? 8 : $0 < 256 ? 9 : $0 < 280 ? 7 : 8 })!
    private static let fixedDistances = Codes(Array(repeating: 5, count: 30))!
    private static let lengthBases = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    ]
    private static let lengthExtras = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ]
    private static let distanceBases = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
        6145, 8193, 12289, 16385, 24577,
    ]
    private static let lengthOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

    // MARK: Stream

    private struct Stream {
        private let input: [UInt8]
        private let limit: Int
        private(set) var position: Int
        private var held: UInt32 = 0
        private var heldCount = 0
        private(set) var output = [UInt8]()

        init(_ input: [UInt8], from start: Int, limit: Int) {
            self.input = input
            self.limit = limit
            position = start
        }

        private mutating func bits(_ count: Int) -> Int? {
            while heldCount < count {
                guard position < input.count else { return nil }
                held |= UInt32(input[position]) << heldCount
                position += 1
                heldCount += 8
            }
            defer {
                held >>= UInt32(count)
                heldCount -= count
            }
            return Int(held & ((1 << UInt32(count)) - 1))
        }

        private mutating func symbol(_ codes: Codes) -> Int? {
            var (code, first, index) = (0, 0, 0)
            for length in 1...15 {
                guard let bit = bits(1) else { return nil }
                code |= bit
                let count = codes.counts[length]
                if code - count < first { return codes.symbols[index + code - first] }
                index += count
                first = (first + count) << 1
                code <<= 1
            }
            return nil
        }

        /// The bytes after the compressed data, which start at a byte boundary.
        mutating func trailer(_ count: Int) -> ArraySlice<UInt8>? {
            (held, heldCount) = (0, 0)
            guard position + count <= input.count else { return nil }
            defer { position += count }
            return input[position..<(position + count)]
        }

        mutating func run() -> Bool {
            while true {
                guard let isLast = bits(1), let kind = bits(2) else { return false }
                let isValid: Bool
                switch kind {
                case 0: isValid = stored()
                case 1: isValid = block(fixedLiterals, fixedDistances)
                case 2: isValid = dynamic()
                default: isValid = false
                }
                if !isValid { return false }
                if isLast == 1 { return true }
            }
        }

        private mutating func stored() -> Bool {
            guard let head = trailer(4).map(Array.init) else { return false }
            let count = Int(head[0]) | Int(head[1]) << 8
            guard count == ~(Int(head[2]) | Int(head[3]) << 8) & 0xffff, output.count + count <= limit,
                let bytes = trailer(count)
            else { return false }
            output += bytes
            return true
        }

        private mutating func dynamic() -> Bool {
            guard let literals = bits(5), let distances = bits(5), let codes = bits(4) else { return false }
            var lengths = [Int](repeating: 0, count: 19)
            for index in 0..<(codes + 4) {
                guard let length = bits(3) else { return false }
                lengths[lengthOrder[index]] = length
            }
            guard let lengthCodes = Codes(lengths) else { return false }
            let total = literals + 257 + distances + 1
            var all = [Int]()
            while all.count < total {
                guard let value = symbol(lengthCodes) else { return false }
                switch value {
                case ..<16: all.append(value)
                case 16:
                    guard let last = all.last, let extra = bits(2) else { return false }
                    all += Array(repeating: last, count: 3 + extra)
                case 17:
                    guard let extra = bits(3) else { return false }
                    all += Array(repeating: 0, count: 3 + extra)
                default:
                    guard let extra = bits(7) else { return false }
                    all += Array(repeating: 0, count: 11 + extra)
                }
            }
            guard all.count == total, let first = Codes(Array(all[..<(literals + 257)])),
                let second = Codes(Array(all[(literals + 257)...]))
            else { return false }
            return block(first, second)
        }

        private mutating func block(_ literals: Codes, _ distances: Codes) -> Bool {
            while true {
                guard let value = symbol(literals) else { return false }
                if value == 256 { return true }
                if value < 256 {
                    guard output.count < limit else { return false }
                    output.append(UInt8(value))
                    continue
                }
                let index = value - 257
                guard index < lengthBases.count, let extra = bits(lengthExtras[index]), let code = symbol(distances),
                    code < distanceBases.count, let more = bits(code < 2 ? 0 : code / 2 - 1)
                else { return false }
                let (count, distance) = (lengthBases[index] + extra, distanceBases[code] + more)
                guard distance <= output.count, output.count + count <= limit else { return false }
                for _ in 0..<count { output.append(output[output.count - distance]) }
            }
        }
    }
}
