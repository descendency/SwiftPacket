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
