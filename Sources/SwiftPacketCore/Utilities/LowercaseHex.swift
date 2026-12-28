#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Lowercase hexadecimal text, written digit by digit. Fingerprints format
/// hundreds of values per handshake, and `String(format:)` parses its format
/// and allocates for each one.
enum LowercaseHex {
    /// Two digits per byte, e.g. `00ff`.
    static func string(_ bytes: some Collection<UInt8>) -> String {
        BufferWriter.string(capacity: bytes.count * 2) { text in
            for byte in bytes { text.appendHex(byte) }
        }
    }

    /// Two digits per byte with `separator` (an ASCII character) in between,
    /// e.g. `00:ff`.
    static func string(_ bytes: some Collection<UInt8>, separator: Unicode.Scalar) -> String {
        BufferWriter.string(capacity: bytes.count * 3) { text in
            text.append(bytes, separator: separator) { $0.appendHex($1) }
        }
    }

    /// Two digits per byte of a hash.
    static func string(digest: some Digest) -> String {
        digest.withUnsafeBytes { string($0) }
    }
}
