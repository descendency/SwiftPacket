import Foundation

// MARK: - Shared Line Framing Helper

enum LineFramer {
    static func nextLine(in data: Data, maxLength: Int = 8192) -> (line: String, consumed: Int)? {
        guard !data.isEmpty else { return nil }
        let base = data.startIndex
        let limit = min(data.count, maxLength)
        for offset in 0..<limit {
            if data[base + offset] == 0x0A {
                let end = (offset > 0 && data[base + offset - 1] == 0x0D) ? (offset - 1) : offset
                let text = String(decoding: data[base..<(base + end)], as: UTF8.self)
                return (text, offset + 1)
            }
        }
        return nil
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
        guard let feed = bytes.dropFirst(searched).firstIndex(of: 0x0A) else {
            searched = bytes.count
            return nil
        }
        var line = bytes[..<feed]
        if line.last == 0x0D { line.removeLast() }
        remove(feed + 1 - bytes.startIndex)
        return Data(line)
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
