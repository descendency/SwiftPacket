import Foundation

/// Stateless, content-based MIME type sniffer from leading magic bytes.
///
/// A pure function of bytes intended for file-carving pipelines and payload
/// inspection — covers common image, archive, document, executable, media,
/// certificate, and structured-text formats without external dependencies.
/// Returns `nil` when the content does not match a known signature.
public enum MIMESniffer {
    /// Sniffs the MIME type from `data`'s leading bytes.
    public static func sniff(_ data: Data) -> String? {
        guard !data.isEmpty else { return nil }
        return sniff(Array(data.prefix(512)))
    }

    /// Sniffs the MIME type from a byte slice.
    public static func sniff(_ bytes: ArraySlice<UInt8>) -> String? {
        guard !bytes.isEmpty else { return nil }
        return sniff(Array(bytes.prefix(512)))
    }

    /// Sniffs the MIME type from a leading byte prefix (at least 16 bytes
    /// recommended; up to 512 bytes inspected for text/markup fallback).
    public static func sniff(_ bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty else { return nil }

        // Images
        if bytes.starts(with: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
            || bytes.starts(with: [0x89, 0x50, 0x4E, 0x47])
        {
            return "image/png"
        }
        if bytes.starts(with: [0xFF, 0xD8, 0xFF]) { return "image/jpeg" }
        if bytes.starts(with: [0x47, 0x49, 0x46, 0x38]) { return "image/gif" }
        if bytes.count >= 12,
            bytes.starts(with: [0x52, 0x49, 0x46, 0x46]),
            bytes[8..<12].elementsEqual([0x57, 0x45, 0x42, 0x50])
        {
            return "image/webp"
        }
        if bytes.starts(with: [0x42, 0x4D]) { return "image/bmp" }
        if bytes.starts(with: [0x49, 0x49, 0x2A, 0x00])
            || bytes.starts(with: [0x4D, 0x4D, 0x00, 0x2A])
        {
            return "image/tiff"
        }
        if bytes.starts(with: [0x00, 0x00, 0x01, 0x00]) { return "image/x-icon" }

        // Documents & archives
        if bytes.starts(with: [0x25, 0x50, 0x44, 0x46]) { return "application/pdf" }  // %PDF
        if bytes.starts(with: [0x50, 0x4B, 0x03, 0x04])
            || bytes.starts(with: [0x50, 0x4B, 0x05, 0x06])
        {
            return "application/zip"
        }
        if bytes.starts(with: [0x1F, 0x8B]) { return "application/gzip" }
        if bytes.starts(with: [0x42, 0x5A, 0x68]) { return "application/x-bzip2" }  // BZh
        if bytes.starts(with: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) { return "application/x-xz" }
        if bytes.starts(with: [0x28, 0xB5, 0x2F, 0xFD]) { return "application/zstd" }
        if bytes.starts(with: [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
            return "application/x-7z-compressed"
        }
        if bytes.starts(with: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]) {
            return "application/vnd.rar"
        }
        if bytes.count >= 262, bytes[257..<262].elementsEqual([0x75, 0x73, 0x74, 0x61, 0x72]) {
            return "application/x-tar"
        }
        if bytes.starts(with: [0x25, 0x21, 0x50, 0x53]) { return "application/postscript" }
        if bytes.starts(with: [0x7B, 0x5C, 0x72, 0x74, 0x66]) { return "application/rtf" }  // {\rtf

        // Executables & databases
        if bytes.starts(with: [0x7F, 0x45, 0x4C, 0x46]) { return "application/x-executable" }  // ELF
        if bytes.starts(with: [0x4D, 0x5A]) { return "application/x-dosexec" }  // MZ (PE)
        // Java class files share the magic of universal Mach-O binaries. Next
        // comes the class file version (45 or more) or the number of
        // architectures.
        if bytes.starts(with: [0xCA, 0xFE, 0xBA, 0xBE]), bytes.count >= 8,
            bytes[4] != 0 || bytes[5] != 0 || bytes[6] != 0 || bytes[7] >= 45
        {
            return "application/java-vm"
        }
        if bytes.starts(with: [0xCF, 0xFA, 0xED, 0xFE])
            || bytes.starts(with: [0xFE, 0xED, 0xFA, 0xCF])
            || bytes.starts(with: [0xCE, 0xFA, 0xED, 0xFE])
            || bytes.starts(with: [0xFE, 0xED, 0xFA, 0xCE])
            || bytes.starts(with: [0xCA, 0xFE, 0xBA, 0xBE])
        {
            return "application/x-mach-binary"
        }
        if bytes.starts(with: [0x00, 0x61, 0x73, 0x6D]) { return "application/wasm" }
        if bytes.starts(
            with: [
                0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66,
                0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00,
            ])
        {
            return "application/vnd.sqlite3"
        }

        // Audio / video
        if bytes.count >= 8, bytes[4..<8].elementsEqual([0x66, 0x74, 0x79, 0x70]) {
            // The major brand tells HEIF and AVIF images from video.
            switch String(decoding: bytes[8..<min(12, bytes.count)], as: UTF8.self) {
            case "heic", "heix", "heim", "heis": return "image/heic"
            case "mif1": return "image/heif"
            case "avif": return "image/avif"
            default: return "video/mp4"
            }
        }
        if bytes.starts(with: [0x1A, 0x45, 0xDF, 0xA3]) { return "video/webm" }
        if bytes.starts(with: [0x49, 0x44, 0x33]) { return "audio/mpeg" }  // ID3
        if bytes.starts(with: [0x4F, 0x67, 0x67, 0x53]) { return "application/ogg" }  // OggS
        if bytes.starts(with: [0x66, 0x4C, 0x61, 0x43]) { return "audio/flac" }  // fLaC
        if bytes.count >= 12,
            bytes.starts(with: [0x52, 0x49, 0x46, 0x46]),
            bytes[8..<12].elementsEqual([0x57, 0x41, 0x56, 0x45])
        {
            return "audio/wav"
        }

        // Text / markup / PEM
        let trimmed = bytes.drop { $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D }
        if startsWithCaseInsensitive(trimmed, "-----begin certificate-----") {
            return "application/x-pem-file"
        }
        if startsWithCaseInsensitive(trimmed, "<!doctype html")
            || startsWithCaseInsensitive(trimmed, "<html")
        {
            return "text/html"
        }
        if startsWithCaseInsensitive(trimmed, "<?xml") { return "text/xml" }

        // Fall back to plain text if the prefix is all printable ASCII + whitespace.
        if bytes.allSatisfy({ $0 == 9 || $0 == 10 || $0 == 13 || (0x20...0x7E).contains($0) }) {
            return "text/plain"
        }
        return nil
    }

    private static func startsWithCaseInsensitive(
        _ slice: ArraySlice<UInt8>, _ asciiLower: StaticString
    ) -> Bool {
        let target = asciiLower.utf8CodeUnitCount
        guard slice.count >= target else { return false }
        return asciiLower.withUTF8Buffer { expected in
            var idx = slice.startIndex
            for i in 0..<target {
                var b = slice[idx]
                if b >= 0x41 && b <= 0x5A { b += 0x20 }
                if b != expected[i] { return false }
                idx = slice.index(after: idx)
            }
            return true
        }
    }
}
