import Foundation

/// A forward-only, bounds-checked cursor over packet bytes.
///
/// Every read validates that enough bytes remain and **throws**
/// ``DecodingError/insufficientBytes(needed:available:)`` on underflow — it
/// never traps. Multi-byte integers are assembled by explicit shifting rather
/// than reinterpreting memory, so there are no alignment hazards and endianness
/// is unambiguous. Network byte order (big-endian) is the default; little-endian
/// variants are provided for the few link/host-order cases (e.g. `DLT_NULL`).
///
/// `ByteReader` is a value type: branching decoders can copy it freely to
/// explore alternatives without disturbing the original cursor.
public struct ByteReader: Sendable {
    /// The bytes this reader draws from. May itself be a slice of a larger
    /// buffer; all indexing is done relative to `data.startIndex`.
    public let data: Data

    private let start: Int
    private var cursor: Int

    public init(_ data: Data) {
        self.data = data
        self.start = data.startIndex
        self.cursor = data.startIndex
    }

    /// Total bytes available to this reader.
    public var count: Int { data.count }

    /// Bytes consumed so far.
    public var bytesRead: Int { cursor - start }

    /// Bytes not yet consumed.
    public var remaining: Int { data.endIndex - cursor }

    /// Whether the cursor has reached the end of the data.
    public var isAtEnd: Bool { cursor >= data.endIndex }

    private func require(_ n: Int) throws {
        guard n >= 0 else { throw DecodingError.invalidLength(n) }
        guard remaining >= n else {
            throw DecodingError.insufficientBytes(needed: n, available: remaining)
        }
    }

    // MARK: - Unsigned integers (big-endian / network order)

    public mutating func readUInt8() throws -> UInt8 {
        try require(1)
        defer { cursor += 1 }
        return data[cursor]
    }

    public mutating func readUInt16() throws -> UInt16 {
        try require(2)
        let value = UInt16(data[cursor]) << 8 | UInt16(data[cursor + 1])
        cursor += 2
        return value
    }

    public mutating func readUInt24() throws -> UInt32 {
        try require(3)
        var value: UInt32 = 0
        for index in 0..<3 {
            value = value << 8 | UInt32(data[cursor + index])
        }
        cursor += 3
        return value
    }

    public mutating func readUInt32() throws -> UInt32 {
        try require(4)
        var value: UInt32 = 0
        for index in 0..<4 {
            value = value << 8 | UInt32(data[cursor + index])
        }
        cursor += 4
        return value
    }

    public mutating func readUInt64() throws -> UInt64 {
        try require(8)
        var value: UInt64 = 0
        for index in 0..<8 {
            value = value << 8 | UInt64(data[cursor + index])
        }
        cursor += 8
        return value
    }

    // MARK: - Little-endian variants

    public mutating func readUInt16LE() throws -> UInt16 {
        try require(2)
        let value = UInt16(data[cursor]) | UInt16(data[cursor + 1]) << 8
        cursor += 2
        return value
    }

    public mutating func readUInt32LE() throws -> UInt32 {
        try require(4)
        var value: UInt32 = 0
        for index in 0..<4 {
            value |= UInt32(data[cursor + index]) << (8 * index)
        }
        cursor += 4
        return value
    }

    /// An unsigned integer of `n` bytes, at most eight, with the lowest first.
    mutating func readUnsignedLE(_ n: Int) throws -> UInt64 {
        try readBytes(n).reversed().reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// An unsigned integer of `n` bytes, at most eight, with the highest first.
    mutating func readUnsigned(_ n: Int) throws -> UInt64 {
        try readBytes(n).reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// The bytes before the next zero byte, which it passes.
    mutating func readZeroTerminated() throws -> Data {
        guard let end = data[cursor...].firstIndex(of: 0) else {
            try require(remaining + 1)
            return Data()
        }
        defer { cursor = end + 1 }
        return data[cursor..<end]
    }

    /// The UTF-8 text before the next zero byte, which it passes.
    mutating func readZeroTerminatedText() throws -> String {
        String(decoding: try readZeroTerminated(), as: UTF8.self)
    }

    // MARK: - Raw bytes

    /// Returns the next `n` bytes as a slice sharing the underlying storage.
    public mutating func readBytes(_ n: Int) throws -> Data {
        try require(n)
        let slice = data[cursor..<(cursor + n)]
        cursor += n
        return slice
    }

    /// Returns all remaining bytes and advances the cursor to the end.
    public mutating func readRemaining() -> Data {
        let slice = data[cursor..<data.endIndex]
        cursor = data.endIndex
        return slice
    }

    /// Advances the cursor by `n` bytes without returning them.
    public mutating func skip(_ n: Int) throws {
        try require(n)
        cursor += n
    }

    /// Advances the cursor past any zero bytes that come next.
    mutating func skipZeros() {
        let offset = cursor - start
        cursor += data.withUnsafeBytes { bytes in
            var end = offset
            while end + 8 <= bytes.count, bytes.loadUnaligned(fromByteOffset: end, as: UInt64.self) == 0 { end += 8 }
            while end < bytes.count, bytes[end] == 0 { end += 1 }
            return end - offset
        }
    }

    // MARK: - Non-consuming peeks

    /// Reads the next byte without advancing the cursor.
    public func peekUInt8() throws -> UInt8 {
        try require(1)
        return data[cursor]
    }
}

// MARK: - Pointer-backed reader for hot decoders

/// The hot-path counterpart to ``ByteReader``: the same method names, cursor
/// semantics, and ``DecodingError`` behavior, but integer reads load bytes
/// straight from a raw buffer pointer instead of going through `Data`'s
/// subscript. Each `Data` subscript re-dispatches on `Data`'s internal
/// representation and bounds-checks, which dominates decode time for small
/// headers.
///
/// Only valid inside ``Foundation/Data/withByteReader(_:)``, which keeps the
/// buffer alive. ``readBytes(of:_:)`` and ``readRemaining(of:)`` return
/// `Data` slices of the original bytes (sharing storage), so decoded layers
/// never hold the pointer.
struct RawByteReader {
    private let bytes: UnsafeRawBufferPointer
    private var cursor: Int = 0

    /// Valid only as long as `bytes` is.
    init(bytes: UnsafeRawBufferPointer) {
        self.bytes = bytes
    }

    /// Bytes consumed so far.
    var bytesRead: Int { cursor }

    /// Bytes not yet consumed.
    var remaining: Int { bytes.count - cursor }

    @inline(__always)
    private func require(_ n: Int) throws {
        // One predictable branch on the hot path; error construction lives
        // out of line so the readers stay small enough to inline.
        if _slowPath(n < 0 || remaining < n) { try Self.fail(needed: n, available: remaining) }
    }

    @inline(never)
    private static func fail(needed n: Int, available: Int) throws -> Never {
        guard n >= 0 else { throw DecodingError.invalidLength(n) }
        throw DecodingError.insufficientBytes(needed: n, available: available)
    }

    /// Byte at `cursor + offset`; callers have already called `require`.
    @inline(__always)
    private func byte(_ offset: Int) -> UInt8 {
        bytes.load(fromByteOffset: cursor + offset, as: UInt8.self)
    }

    @inline(__always)
    mutating func readUInt8() throws -> UInt8 {
        try require(1)
        defer { cursor += 1 }
        return byte(0)
    }

    @inline(__always)
    mutating func readUInt16() throws -> UInt16 {
        try require(2)
        defer { cursor += 2 }
        return UInt16(byte(0)) << 8 | UInt16(byte(1))
    }

    @inline(__always)
    mutating func readUInt32() throws -> UInt32 {
        try require(4)
        defer { cursor += 4 }
        return UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: cursor, as: UInt32.self))
    }

    // MARK: Without errors
    //
    // For parsers that treat running out of bytes as the end of a list. Making
    // and discarding a thrown error costs more than the read itself.

    /// The next byte, or `nil` at the end.
    @inline(__always)
    mutating func nextUInt8() -> UInt8? {
        guard remaining >= 1 else { return nil }
        defer { cursor += 1 }
        return byte(0)
    }

    /// The next big-endian integer, or `nil` (consuming nothing) if it is cut off.
    @inline(__always)
    mutating func nextUInt16() -> UInt16? {
        guard remaining >= 2 else { return nil }
        defer { cursor += 2 }
        return UInt16(byte(0)) << 8 | UInt16(byte(1))
    }

    /// A reader over the next `n` bytes, or `nil` (consuming nothing) if there
    /// are fewer.
    @inline(__always)
    mutating func nextReader(_ n: Int) -> RawByteReader? {
        guard n >= 0, remaining >= n else { return nil }
        defer { cursor += n }
        return RawByteReader(bytes: UnsafeRawBufferPointer(rebasing: bytes[cursor..<(cursor + n)]))
    }

    /// A big-endian integer of three bytes, or `nil` (consuming nothing) if it
    /// is cut off.
    @inline(__always)
    mutating func nextUInt24() -> Int? {
        guard remaining >= 3 else { return nil }
        defer { cursor += 3 }
        return Int(byte(0)) << 16 | Int(byte(1)) << 8 | Int(byte(2))
    }

    /// The next big-endian integer, or `nil` (consuming nothing) if it is cut off.
    @inline(__always)
    mutating func nextUInt32() -> UInt32? {
        guard remaining >= 4 else { return nil }
        defer { cursor += 4 }
        return UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: cursor, as: UInt32.self))
    }

    /// The bytes not yet consumed. Valid only as long as the reader is.
    @inline(__always)
    var rest: UnsafeRawBufferPointer { UnsafeRawBufferPointer(rebasing: bytes[cursor...]) }

    // MARK: Throwing

    @inline(__always)
    mutating func readUInt64() throws -> UInt64 {
        try require(8)
        defer { cursor += 8 }
        return UInt64(bigEndian: bytes.loadUnaligned(fromByteOffset: cursor, as: UInt64.self))
    }

    @inline(__always)
    mutating func readMACAddress() throws -> MACAddress {
        try require(6)
        defer { cursor += 6 }
        return MACAddress(byte(0), byte(1), byte(2), byte(3), byte(4), byte(5))
    }

    @inline(__always)
    mutating func readIPv4Address() throws -> IPv4Address {
        IPv4Address(rawValue: try readUInt32())
    }

    @inline(__always)
    mutating func readIPv6Address() throws -> IPv6Address {
        let high = try readUInt64()
        let low = try readUInt64()
        return IPv6Address(high: high, low: low)
    }

    /// Returns the next `n` bytes as a slice of `data` (the buffer this
    /// reader was opened over), sharing its storage. Taking `data` here
    /// rather than storing it avoids a retain/release per header.
    @inline(__always)
    mutating func readBytes(of data: Data, _ n: Int) throws -> Data {
        try require(n)
        let start = data.startIndex + cursor
        cursor += n
        return data[start..<(start + n)]
    }

    /// Returns all remaining bytes of `data` (the buffer this reader was
    /// opened over) and advances the cursor to the end.
    @inline(__always)
    mutating func readRemaining(of data: Data) -> Data {
        let start = data.startIndex + cursor
        cursor = bytes.count
        return data[start..<data.endIndex]
    }

    @inline(__always)
    mutating func skip(_ n: Int) throws {
        try require(n)
        cursor += n
    }
}

extension Data {
    /// The first `count` bytes (clamped to what is available) as a slice
    /// sharing this storage. A direct range subscript, avoiding the generic
    /// `Collection.prefix(_:)` index walk.
    @inline(__always)
    func headSlice(_ count: Int) -> Data {
        self[startIndex..<(startIndex + Swift.min(Swift.max(count, 0), self.count))]
    }

    /// Runs `body` with a ``RawByteReader`` positioned at the start of these
    /// bytes. One `withUnsafeBytes` per header replaces a representation
    /// dispatch per byte.
    @inline(__always)
    func withByteReader<R>(_ body: (inout RawByteReader) throws -> R) rethrows -> R {
        try withUnsafeBytes { raw in
            var reader = RawByteReader(bytes: raw)
            return try body(&reader)
        }
    }
}

extension UnsafeRawBufferPointer {
    /// The offset of the first `byte` in `range`.
    @inline(__always)
    func firstOffset(of byte: UInt8, in range: Range<Int>) -> Int? {
        precondition(range.lowerBound >= 0 && range.upperBound <= count)
        guard !range.isEmpty, let baseAddress,
            let found = memchr(baseAddress + range.lowerBound, Int32(byte), range.count)
        else { return nil }
        return UnsafeRawPointer(found) - baseAddress
    }

    /// Whether every byte in `range` is below 0x80.
    func isASCII(in range: Range<Int>) -> Bool {
        precondition(range.lowerBound >= 0 && range.upperBound <= count)
        var bits: UInt64 = 0
        var offset = range.lowerBound
        while range.upperBound - offset >= 8 {
            bits |= loadUnaligned(fromByteOffset: offset, as: UInt64.self)
            offset += 8
        }
        while offset < range.upperBound {
            bits |= UInt64(self[offset])
            offset += 1
        }
        return bits & 0x8080_8080_8080_8080 == 0
    }
}

/// Reads a list whose length comes from the packet. A damaged length can promise billions of
/// elements, so memory grows only with those that are there. `(0..<count).map` would reserve all.
func readList<Element>(_ count: some BinaryInteger, _ element: (Int) throws -> Element) rethrows -> [Element] {
    let count = max(0, Int(clamping: count))
    var result: [Element] = []
    result.reserveCapacity(min(count, 16))
    for index in 0..<count { result.append(try element(index)) }
    return result
}
