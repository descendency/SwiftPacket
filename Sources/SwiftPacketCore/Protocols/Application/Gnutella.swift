import Foundation

// MARK: - Gnutella 0.4 and 0.6

/// The lines that open a connection: a greeting or a status, and headers.
public struct GnutellaHandshake: Sendable, Hashable {
    /// `GNUTELLA CONNECT/0.6`, or `GNUTELLA/0.6 200 OK`.
    public let firstLine: String
    public let headers: [(name: String, value: String)]
    public let bytesConsumed: Int

    public static func == (a: Self, b: Self) -> Bool {
        a.firstLine == b.firstLine && a.bytesConsumed == b.bytesConsumed && a.headers.elementsEqual(b.headers, by: ==)
    }
    public func hash(into hasher: inout Hasher) {
        hasher.combine(firstLine)
        hasher.combine(bytesConsumed)
    }

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        case handshake(GnutellaHandshake)
    }

    private static let openings = ["GNUTELLA CONNECT/", "GNUTELLA/", "GNUTELLA OK"].map { Data($0.utf8) }

    public static func looksLikeHandshake(_ data: Data) -> Bool { openings.contains { data.starts(with: $0) } }

    public static func parse(_ data: Data, maxLength: Int = 16_384) -> ParseResult {
        guard looksLikeHandshake(data) || openings.contains(where: { $0.starts(with: data) }) else { return .malformed }
        guard let end = data.prefix(maxLength).range(of: Data("\r\n\r\n".utf8)) ?? oldEnd(data) else {
            return data.count >= maxLength ? .malformed : .incomplete
        }
        let lines = String(decoding: data[..<end.lowerBound], as: UTF8.self)
            .split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        let headers = lines.dropFirst().compactMap { line -> (String, String)? in
            guard let colon = line.firstIndex(of: ":") else { return nil }
            return (String(line[..<colon]), line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces))
        }
        return .handshake(GnutellaHandshake(firstLine: lines.first ?? "", headers: headers, bytesConsumed: end.upperBound - data.startIndex))
    }

    /// Version 0.4 has one line and two line feeds.
    private static func oldEnd(_ data: Data) -> Range<Data.Index>? {
        guard data.starts(with: Data("GNUTELLA CONNECT/0.4".utf8)) || data.starts(with: openings[2]) else { return nil }
        return data.prefix(64).range(of: Data("\n\n".utf8))
    }

    /// The code of an answer.
    public var status: Int? {
        if firstLine == "GNUTELLA OK" { return 200 }
        guard firstLine.hasPrefix("GNUTELLA/") else { return nil }
        return firstLine.split(separator: " ").dropFirst().first.flatMap { Int($0) }
    }
    /// The version, and behind it the status.
    public var version: String? {
        guard let slash = firstLine.firstIndex(of: "/") else { return nil }
        return String(firstLine[firstLine.index(after: slash)...].prefix { $0 != " " })
    }

    public func header(_ name: String) -> String? { headers.first { $0.name.lowercased() == name.lowercased() }?.value }
}

/// A message between two programs of the network, which passes it on to others.
public struct GnutellaMessage: Sendable, Hashable {
    public enum Body: Sendable, Hashable {
        case ping
        case pong(address: IPv4Address, port: UInt16, files: UInt32, kilobytes: UInt32)
        case bye(code: UInt16, String)
        case routeTable
        case push
        case query(String, minimumSpeed: UInt16)
        /// The names and sizes of files of one host.
        case hits(address: IPv4Address, port: UInt16, [File])
        case other(UInt8)
    }
    public struct File: Sendable, Hashable {
        public let name: String
        public let size: UInt32
    }

    public static let headerSize = 23
    /// Programs close a connection with a longer one.
    public static let maximumPayload = 65_536

    public let id: Data
    public let timeToLive, hops: UInt8
    public let body: Body
    public let bytesConsumed: Int

    public enum ParseResult: Sendable, Hashable {
        case incomplete
        case malformed
        case message(GnutellaMessage)
    }

    public static func parse(_ data: Data) -> ParseResult {
        guard data.count >= headerSize else { return .incomplete }
        let header = [UInt8](data.prefix(headerSize))
        let length = header[19...22].reversed().reduce(0) { $0 << 8 | Int($1) }
        guard length <= maximumPayload else { return .malformed }
        guard data.count >= headerSize + length else { return .incomplete }
        let payload = data.dropFirst(headerSize).prefix(length)
        guard let body = try? read(header[16], payload) else { return .malformed }
        return .message(
            GnutellaMessage(
                id: Data(header[..<16]), timeToLive: header[17], hops: header[18], body: body, bytesConsumed: headerSize + length))
    }

    private static func read(_ type: UInt8, _ payload: Data) throws -> Body {
        var reader = ByteReader(payload)
        func address(_ reader: inout ByteReader) throws -> (UInt16, IPv4Address) {
            (try reader.readUInt16LE(), IPv4Address(rawValue: try reader.readUInt32()))
        }
        switch type {
        case 0x00: return .ping
        case 0x01:
            let (port, host) = try address(&reader)
            return .pong(address: host, port: port, files: try reader.readUInt32LE(), kilobytes: try reader.readUInt32LE())
        case 0x02:
            let code = try reader.readUInt16LE()
            return .bye(code: code, String(decoding: reader.readRemaining().prefix { $0 != 0 }, as: UTF8.self))
        case 0x30: return .routeTable
        case 0x40: return .push
        case 0x80:
            let speed = try reader.readUInt16LE()
            return .query(String(decoding: reader.readRemaining().prefix { $0 != 0 }, as: UTF8.self), minimumSpeed: speed)
        case 0x81:
            let count = try reader.readUInt8()
            let (port, host) = try address(&reader)
            _ = try reader.readUInt32()
            let files = try readList(count) { _ in
                _ = try reader.readUInt32()
                let size = try reader.readUInt32LE()
                let name = try reader.readZeroTerminatedText()
                // More about the file, such as its hash.
                _ = try reader.readZeroTerminatedText()
                return File(name: name, size: size)
            }
            return .hits(address: host, port: port, files)
        default: return .other(type)
        }
    }

    public var kind: String {
        switch body {
        case .ping: "ping"
        case .pong: "pong"
        case .bye: "bye"
        case .routeTable: "route-table"
        case .push: "push"
        case .query: "query"
        case .hits: "query-hit"
        case .other(let type): "type-\(type)"
        }
    }
}
