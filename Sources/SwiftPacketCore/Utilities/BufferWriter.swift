import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Writes text or bytes one after the other into memory of a fixed size.
///
/// Fingerprints are hashes of short texts put together from many small pieces.
/// Building those as strings costs an allocation for almost every piece, and
/// more time than the hash itself.
struct BufferWriter {
    private let buffer: UnsafeMutableBufferPointer<UInt8>
    private var count = 0

    private init(_ buffer: UnsafeMutableBufferPointer<UInt8>) { self.buffer = buffer }

    /// The text that `write` produces, at most `capacity` bytes.
    static func string(capacity: Int, _ write: (inout BufferWriter) -> Void) -> String {
        String(unsafeUninitializedCapacity: capacity) { buffer in
            var writer = BufferWriter(buffer)
            write(&writer)
            return writer.count
        }
    }

    /// Passes the bytes that `write` produces, at most `capacity`, to `body`.
    static func withBytes<Result>(
        capacity: Int, _ write: (inout BufferWriter) -> Void, _ body: (UnsafeRawBufferPointer) -> Result
    ) -> Result {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: capacity) { buffer in
            var writer = BufferWriter(buffer)
            write(&writer)
            return body(UnsafeRawBufferPointer(rebasing: UnsafeRawBufferPointer(buffer)[..<writer.count]))
        }
    }

    mutating func append(_ byte: UInt8) {
        precondition(count < buffer.count)
        buffer[count] = byte
        count += 1
    }

    mutating func append(_ character: Unicode.Scalar) { append(UInt8(ascii: character)) }

    mutating func append(_ text: String) {
        let written: Void? = text.utf8.withContiguousStorageIfAvailable { append(UnsafeRawBufferPointer($0)) }
        if written == nil { for byte in text.utf8 { append(byte) } }
    }

    mutating func append(_ bytes: UnsafeRawBufferPointer) {
        precondition(bytes.count <= buffer.count - count)
        UnsafeMutableRawBufferPointer(rebasing: UnsafeMutableRawBufferPointer(buffer)[count...]).copyMemory(from: bytes)
        count += bytes.count
    }

    /// Appends the bytes of `value` in network order.
    mutating func append(bigEndian value: some FixedWidthInteger) {
        withUnsafeBytes(of: value.bigEndian) { append($0) }
    }

    mutating func appendDecimal(_ value: UInt64) {
        // Up to eight digits at a time, collected from the last to the first.
        var rest = UInt32(truncatingIfNeeded: value)
        var minimumCount = 1
        if value >= 100_000_000 {
            appendDecimal(value / 100_000_000)
            rest = UInt32(truncatingIfNeeded: value % 100_000_000)
            minimumCount = 8
        }
        var digits: UInt64 = 0
        var count = 0
        while rest > 0 || count < minimumCount {
            digits = digits << 8 | UInt64(0x30 + rest % 10)
            rest /= 10
            count += 1
        }
        withUnsafeBytes(of: digits.littleEndian) { append(UnsafeRawBufferPointer(rebasing: $0[..<count])) }
    }

    /// Appends two lowercase digits.
    mutating func appendHex(_ byte: UInt8) {
        append(Self.hexDigit(byte >> 4))
        append(Self.hexDigit(byte & 15))
    }

    /// Appends four lowercase digits.
    mutating func appendHex(_ value: UInt16) {
        appendHex(UInt8(value >> 8))
        appendHex(UInt8(truncatingIfNeeded: value))
    }

    static func hexDigit(_ nibble: UInt8) -> UInt8 { nibble < 10 ? 0x30 + nibble : 0x57 + nibble }

    /// Appends each of `values` with `write`, and `separator` in between.
    mutating func append<Values: Sequence>(
        _ values: Values, separator: Unicode.Scalar, _ write: (inout BufferWriter, Values.Element) -> Void
    ) {
        var isFirst = true
        for value in values {
            if !isFirst { append(separator) }
            isFirst = false
            write(&self, value)
        }
    }

    mutating func appendBase64(_ bytes: UnsafeRawBufferPointer) {
        let alphabet: StaticString = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for start in stride(from: 0, to: bytes.count, by: 3) {
            let group = bytes[start..<min(start + 3, bytes.count)]
            var bits = group.reduce(0) { $0 << 8 | Int($1) } << (8 * (3 - group.count))
            for index in 0..<4 {
                append(index <= group.count ? alphabet.utf8Start[bits >> 18 & 63] : UInt8(ascii: "="))
                bits <<= 6
            }
        }
    }

    // MARK: Hashes

    /// Appends the first 12 hexadecimal digits of the SHA-256 of what `write`
    /// produces, at most `capacity` bytes.
    mutating func appendSHA256Prefix(capacity: Int, _ write: (inout BufferWriter) -> Void) {
        let digest = Self.withBytes(capacity: capacity, write) { bytes in
            var hash = SHA256()
            hash.update(bufferPointer: bytes)
            return hash.finalize()
        }
        digest.withUnsafeBytes { for byte in $0.prefix(6) { appendHex(byte) } }
    }

    /// The MD5 of what `write` produces, at most `capacity` bytes, as
    /// lowercase hex.
    static func md5(capacity: Int, _ write: (inout BufferWriter) -> Void) -> String {
        let digest = withBytes(capacity: capacity, write) { bytes in
            var hash = Insecure.MD5()
            hash.update(bufferPointer: bytes)
            return hash.finalize()
        }
        return LowercaseHex.string(digest: digest)
    }
}
