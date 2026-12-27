/// Lowercase hexadecimal text, written digit by digit. Fingerprints format
/// hundreds of values per handshake, and `String(format:)` parses its format
/// and allocates for each one.
enum LowercaseHex {
    /// Two digits per byte, e.g. `00ff`.
    static func string(_ bytes: some Collection<UInt8>) -> String {
        String(unsafeUninitializedCapacity: bytes.count * 2) { text in
            var end = 0
            for byte in bytes { write(byte, to: text, at: &end) }
            return end
        }
    }

    /// Two digits per byte with `separator` (an ASCII character) in between,
    /// e.g. `00:ff`.
    static func string(_ bytes: some Collection<UInt8>, separator: Unicode.Scalar) -> String {
        precondition(separator.isASCII)
        return String(unsafeUninitializedCapacity: bytes.count * 3) { text in
            var end = 0
            for byte in bytes {
                if end > 0 {
                    text[end] = UInt8(separator.value)
                    end += 1
                }
                write(byte, to: text, at: &end)
            }
            return end
        }
    }

    /// Four digits per value, joined by commas, e.g. `1301,c02f`.
    static func commaSeparated(_ values: some Collection<UInt16>) -> String {
        String(unsafeUninitializedCapacity: values.count * 5) { text in
            var end = 0
            for value in values {
                if end > 0 {
                    text[end] = 0x2C
                    end += 1
                }
                write(UInt8(value >> 8), to: text, at: &end)
                write(UInt8(truncatingIfNeeded: value), to: text, at: &end)
            }
            return end
        }
    }

    private static func write(
        _ byte: UInt8, to text: UnsafeMutableBufferPointer<UInt8>, at end: inout Int
    ) {
        text[end] = digit(byte >> 4)
        text[end + 1] = digit(byte & 15)
        end += 2
    }

    private static func digit(_ nibble: UInt8) -> UInt8 {
        nibble < 10 ? 0x30 + nibble : 0x57 + nibble
    }
}
