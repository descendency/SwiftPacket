import Foundation

// MARK: - rlogin (RFC 1282) and rsh

/// What the client of rlogin says first: who it is, who it wants to be, and its terminal.
public struct RloginRequest: Sendable, Hashable {
    public let clientUser: String
    public let serverUser: String
    /// The name of the terminal, such as `xterm`.
    public let terminal: String
    public let speed: String?
    public let bytesConsumed: Int

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        case request(RloginRequest)
    }

    /// Reads the start of the stream of the client.
    public static func parse(_ data: Data, maxLength: Int = 1024) -> ParseResult {
        guard let first = data.first else { return .incomplete }
        guard first == 0 else { return .malformed }
        guard let (texts, count) = zeroTerminated(3, data.dropFirst(), maxLength) else {
            return data.count > maxLength ? .malformed : .incomplete
        }
        let parts = texts[2].split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        return .request(
            RloginRequest(
                clientUser: texts[0], serverUser: texts[1], terminal: String(parts[0]),
                speed: parts.count > 1 ? String(parts[1]) : nil, bytesConsumed: count + 1))
    }
}

/// The size of its window, which the client of rlogin sends between what is typed.
public struct RloginWindow: Sendable, Hashable {
    /// Two bytes 255 and `ss`, which start the message.
    public static let mark = Data([0xFF, 0xFF, 0x73, 0x73])
    public static let size = 12

    public let rows, columns, pixelWidth, pixelHeight: UInt16

    /// Reads the message at the start of `data`, or returns nil if there is none or a part of it is missing.
    public static func parse(_ data: Data) -> RloginWindow? {
        guard data.starts(with: mark), data.count >= size else { return nil }
        let words = stride(from: 4, to: size, by: 2).map { offset in
            UInt16(data[data.startIndex + offset]) << 8 | UInt16(data[data.startIndex + offset + 1])
        }
        return RloginWindow(rows: words[0], columns: words[1], pixelWidth: words[2], pixelHeight: words[3])
    }
}

/// What the client of rsh says: who it is, who it wants to be, and the command to run.
public struct RemoteShellRequest: Sendable, Hashable {
    /// The port of the client for a second connection, which carries the error messages.
    public let errorPort: UInt16?
    public let clientUser: String
    public let serverUser: String
    public let command: String
    public let bytesConsumed: Int

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        case request(RemoteShellRequest)
    }

    /// Reads the start of the stream of the client.
    public static func parse(_ data: Data, maxLength: Int = 65_536) -> ParseResult {
        let digits = data.prefix(6).prefix { (0x30...0x39).contains($0) }
        let rest = data[digits.endIndex...]
        guard let end = rest.first else { return digits.count < 6 ? .incomplete : .malformed }
        let port = digits.reduce(0) { $0 * 10 + Int($1 - 0x30) }
        guard end == 0, port <= 65_535 else { return .malformed }
        guard let (texts, count) = zeroTerminated(3, rest.dropFirst(), maxLength) else {
            return data.count > maxLength ? .malformed : .incomplete
        }
        return .request(
            RemoteShellRequest(
                errorPort: port == 0 ? nil : UInt16(port), clientUser: texts[0], serverUser: texts[1], command: texts[2],
                bytesConsumed: digits.count + 1 + count))
    }
}

/// A number of texts that each end with a zero byte, and how many bytes they take.
private func zeroTerminated(_ number: Int, _ data: Data, _ limit: Int) -> ([String], Int)? {
    var reader = ByteReader(data.prefix(limit))
    guard let texts = try? readList(number, { _ in try reader.readZeroTerminatedText() }) else { return nil }
    return (texts, reader.bytesRead)
}
