import Foundation

// MARK: - Shared Line Framing Helper

enum LineFramer {
    static func nextLine(in data: Data, maxLength: Int = 8192) -> (line: String, consumed: Int)? {
        let limit = min(data.count, maxLength)
        return data.withUnsafeBytes { bytes in
            guard let feed = bytes.firstOffset(of: 0x0A, in: 0..<limit) else { return nil }
            let end = feed > 0 && bytes[feed - 1] == 0x0D ? feed - 1 : feed
            return (String(decoding: bytes[..<end], as: UTF8.self), feed + 1)
        }
    }
}

/// Bytes of one side of a connection that wait to be read.
struct LineBuffer: Sendable {
    private var bytes = Data()
    /// How much of the bytes is known to hold no end of a line, or of a text.
    private var searched = 0
    private var textProgress = 0

    var isEmpty: Bool { bytes.isEmpty }
    var count: Int { bytes.count }

    mutating func append(_ data: Data) { bytes += data }

    /// Removes one line. The result does not hold the line break.
    mutating func line() -> Data? {
        let found: (line: Data, feed: Int)? = bytes.withUnsafeBytes { bytes in
            guard let feed = bytes.firstOffset(of: 0x0A, in: searched..<bytes.count) else { return nil }
            let end = feed > 0 && bytes[feed - 1] == 0x0D ? feed - 1 : feed
            return (Data(bytes[..<end]), feed)
        }
        guard let found else {
            searched = bytes.count
            return nil
        }
        remove(found.feed + 1)
        return found.line
    }

    /// Removes a number of bytes, or none if they have not all arrived.
    mutating func take(_ count: Int) -> Data? {
        guard bytes.count >= count else { return nil }
        let result = Data(bytes.prefix(count))
        remove(count)
        return result
    }

    mutating func takeAll() -> Data {
        defer { remove(bytes.count) }
        return Data(bytes)
    }

    mutating func text() -> DotTerminatedText? {
        guard let text = DotTerminatedText.parse(bytes, from: &textProgress) else { return nil }
        remove(text.bytesConsumed)
        return text
    }

    private mutating func remove(_ count: Int) {
        bytes = count == bytes.count ? Data() : bytes.dropFirst(count)
        (searched, textProgress) = (0, 0)
    }
}
