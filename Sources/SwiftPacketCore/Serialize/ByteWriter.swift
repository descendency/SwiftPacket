import Foundation

/// Accumulates bytes in network byte order — the serialization counterpart to
/// ``ByteReader``. Integers are written by explicit shifting, so byte order is
/// unambiguous and there are no alignment concerns.
public struct ByteWriter: Sendable {
    public private(set) var data: Data

    public init(capacity: Int = 0) {
        self.data = Data()
        if capacity > 0 { self.data.reserveCapacity(capacity) }
    }

    /// Appends the in-memory bytes of `value` with a single `Data.append`
    /// (rather than one append per byte). Callers pass `.bigEndian` or
    /// `.littleEndian` to fix the byte order.
    @inline(__always)
    private mutating func appendRaw<T: FixedWidthInteger>(_ value: T) {
        withUnsafeBytes(of: value) { raw in
            data.append(raw.baseAddress!.assumingMemoryBound(to: UInt8.self), count: raw.count)
        }
    }

    public mutating func writeUInt8(_ value: UInt8) {
        data.append(value)
    }

    public mutating func writeUInt16(_ value: UInt16) {
        appendRaw(value.bigEndian)
    }

    public mutating func writeUInt16LE(_ value: UInt16) {
        appendRaw(value.littleEndian)
    }

    public mutating func writeUInt24(_ value: UInt32) {
        let bigEndian = value.bigEndian
        withUnsafeBytes(of: bigEndian) { raw in
            data.append(raw.baseAddress!.assumingMemoryBound(to: UInt8.self).advanced(by: 1), count: 3)
        }
    }

    public mutating func writeUInt32(_ value: UInt32) {
        appendRaw(value.bigEndian)
    }

    public mutating func writeUInt32LE(_ value: UInt32) {
        appendRaw(value.littleEndian)
    }

    public mutating func writeUInt64(_ value: UInt64) {
        appendRaw(value.bigEndian)
    }

    /// Writes a six-byte MAC address without building an intermediate array.
    mutating func writeMACAddress(_ address: MACAddress) {
        let raw = address.rawValue
        writeUInt16(UInt16(truncatingIfNeeded: raw >> 32))
        writeUInt32(UInt32(truncatingIfNeeded: raw))
    }

    public mutating func writeBytes(_ bytes: Data) {
        data.append(bytes)
    }
}
