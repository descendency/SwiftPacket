import Foundation

/// One HTTP header field.
public struct HTTPHeader: Sendable, Hashable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

/// RFC 7230 / RFC 9112 framing anomalies detected while parsing an HTTP/1.x
/// message head. SwiftPacket exposes these structural facts; detection and
/// alerting policy remains with downstream consumers.
public struct HTTPFramingAnomalies: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16

    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// Both `Transfer-Encoding` and `Content-Length` headers are present
    /// (classic CL.TE / TE.CL request-smuggling indicator).
    public static let conflictingContentLengthAndTransferEncoding = HTTPFramingAnomalies(rawValue: 1 << 0)
    /// Multiple `Content-Length` values were present and they disagree
    /// (including comma-separated lists with differing values).
    public static let multipleDifferentContentLengths = HTTPFramingAnomalies(rawValue: 1 << 1)
    /// More than one `Content-Length` header or value was present (even if equal).
    public static let duplicateContentLength = HTTPFramingAnomalies(rawValue: 1 << 2)
    /// A `Content-Length` header value was empty, negative, or non-numeric.
    public static let invalidContentLength = HTTPFramingAnomalies(rawValue: 1 << 3)
    /// A bare LF (`\n` without preceding `\r`) appeared in the message head.
    public static let bareLineFeed = HTTPFramingAnomalies(rawValue: 1 << 4)
    /// An obsolete line-folded header continuation (`obs-fold`) appeared.
    public static let obsoleteLineFolding = HTTPFramingAnomalies(rawValue: 1 << 5)
}

/// How an HTTP message's body is delimited — the output a stream reassembler
/// needs to know where the body ends.
public enum HTTPBodyFraming: Sendable, Equatable {
    /// A fixed `Content-Length`.
    case length(Int)
    /// `Transfer-Encoding: chunked`.
    case chunked
    /// No delimiter; the body runs until the connection closes (responses only).
    case untilClose
    /// No body (e.g. a request without a body, or a 204/304 response).
    case none
}

/// A parsed HTTP/1.x message head — the start line and headers, plus how the
/// body that follows is framed.
///
/// This is a **stateless** framer: it parses one message's head from a byte
/// buffer. A stream consumer (which correlates requests with responses and
/// accumulates bodies) is layered on top — the framer itself keeps no state.
public struct HTTPMessage: Sendable {
    public enum Kind: Sendable, Equatable {
        /// A request: `method`, `target`, `version`.
        case request(method: String, target: String, version: String)
        /// A response: `version`, `statusCode`, `reason`.
        case response(version: String, statusCode: Int, reason: String)
    }

    public let kind: Kind
    public let headers: [HTTPHeader]
    /// The number of bytes the head occupies, including the terminating blank
    /// line — i.e. where the body begins.
    public let headerLength: Int
    /// How the body that follows the head is delimited.
    public let bodyFraming: HTTPBodyFraming
    /// The raw header lines after the start line's line ending up to (but excluding)
    /// the terminating blank line — directly usable as a detection `http.header`
    /// buffer without re-scanning.
    public let rawHeaderBlock: Data
    /// Structural RFC 7230 / RFC 9112 framing anomalies observed in the head.
    public let anomalies: HTTPFramingAnomalies

    /// The first header value with the given name (case-insensitive).
    public func header(_ name: String) -> String? {
        headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    /// All header values with the given name in wire order (case-insensitive),
    /// preserving repeated fields such as `Cookie`, `Set-Cookie`,
    /// `X-Forwarded-For`, and `Via`.
    public func headers(named name: String) -> [String] {
        headers.compactMap {
            $0.name.caseInsensitiveCompare(name) == .orderedSame ? $0.value : nil
        }
    }

    /// The `Content-Length`, if present and valid.
    public var contentLength: Int? { header("Content-Length").flatMap { Int($0) } }
    /// The `Host` request header.
    public var host: String? { header("Host") }
    /// Whether the message is a request.
    public var isRequest: Bool { if case .request = kind { return true } else { return false } }

    /// Computes RFC 7230 §3.3.3 body framing taking into account the correlated
    /// `requestMethod` (e.g. responses to `HEAD` requests and 1xx/204/304
    /// responses never carry a body regardless of `Content-Length` or
    /// `Transfer-Encoding` headers).
    public func bodyFraming(forRequestMethod requestMethod: String?) -> HTTPBodyFraming {
        if case let .response(_, status, _) = kind {
            if requestMethod?.uppercased() == "HEAD" {
                return .none
            }
            if (100..<200).contains(status) || status == 204 || status == 304 {
                return .none
            }
        }
        return bodyFraming
    }
}

/// The outcome of framing an HTTP message from a buffer.
public enum HTTPParseResult: Sendable {
    /// The header block is not yet complete; feed more bytes.
    case incomplete
    /// The bytes are not a plausible HTTP/1.x message head.
    case notHTTP
    /// A parsed message head.
    case message(HTTPMessage)
}

/// A stateless HTTP/1.x message framer.
public enum HTTPFramer {
    /// Maximum header block size scanned before declaring input non-HTTP.
    public static let maximumHeaderBytes = 65_536

    private static let knownRequestPrefixes: [[UInt8]] = [
        Array("GET ".utf8), Array("POST ".utf8), Array("HEAD ".utf8), Array("PUT ".utf8),
        Array("DELETE ".utf8), Array("OPTIONS ".utf8), Array("PATCH ".utf8),
        Array("CONNECT ".utf8), Array("TRACE ".utf8),
    ]

    /// Fast prefix check for dynamic protocol detection: returns `true` when
    /// `data` begins with a standard HTTP/1.x request method followed by a space.
    public static func looksLikeHTTPRequest(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let prefix = data.prefix(8)
        return knownRequestPrefixes.contains { prefix.starts(with: $0) }
    }

    /// Fast prefix check for dynamic protocol detection: returns `true` when
    /// `data` begins with `"HTTP/1."`.
    public static func looksLikeHTTPResponse(_ data: Data) -> Bool {
        data.starts(with: [0x48, 0x54, 0x54, 0x50, 0x2F, 0x31, 0x2E])  // "HTTP/1."
    }

    /// Frames the HTTP message head at the start of `data`.
    public static func parse(_ data: Data) -> HTTPParseResult {
        guard !data.isEmpty else { return .incomplete }

        // Reject binary protocols (TLS, SSH binary, etc.) eagerly rather than
        // returning `.incomplete` forever when a blank line never appears.
        let scanLimit = min(data.count, maximumHeaderBytes)
        let base = data.startIndex
        if let firstLF = findLF(in: data, limit: scanLimit) {
            let lineEnd = (firstLF > 0 && data[base + firstLF - 1] == 0x0D) ? (firstLF - 1) : firstLF
            let firstLine = String(decoding: data[base..<(base + lineEnd)], as: UTF8.self)
            guard parseStartLine(firstLine) != nil else { return .notHTTP }
        } else {
            // Check for obviously non-HTTP leading bytes (NUL or non-printable
            // control chars other than CR/LF/HTAB) before the first LF.
            let prefixEnd = base + min(scanLimit, 256)
            for idx in base..<prefixEnd {
                let byte = data[idx]
                if byte == 0 || (byte < 0x20 && byte != 0x09 && byte != 0x0D && byte != 0x0A)
                    || byte >= 0x7F
                {
                    return .notHTTP
                }
            }
            return data.count >= maximumHeaderBytes ? .notHTTP : .incomplete
        }

        guard let headerBounds = endOfHeaders(data, limit: scanLimit) else {
            return data.count >= maximumHeaderBytes ? .notHTTP : .incomplete
        }
        let headerEnd = headerBounds.contentEnd
        let totalHeaderLength = headerBounds.totalLength
        let headEnd = base + headerEnd

        var anomalies: HTTPFramingAnomalies = []
        // Scan the entire head (including terminator) for bare LF.
        for offset in 0..<totalHeaderLength {
            if data[base + offset] == 0x0A {
                if offset == 0 || data[base + offset - 1] != 0x0D {
                    anomalies.insert(.bareLineFeed)
                    break
                }
            }
        }

        // Split lines on LF, trimming a single trailing CR per line.
        var rawLines: [String] = []
        var lineStart = 0
        var idx = 0
        while idx < headerEnd {
            if data[base + idx] == 0x0A {
                let end = (idx > lineStart && data[base + idx - 1] == 0x0D) ? (idx - 1) : idx
                rawLines.append(String(decoding: data[(base + lineStart)..<(base + end)], as: UTF8.self))
                lineStart = idx + 1
            }
            idx += 1
        }
        if lineStart < headerEnd {
            let end = (headerEnd > lineStart && data[base + headerEnd - 1] == 0x0D)
                ? (headerEnd - 1) : headerEnd
            rawLines.append(String(decoding: data[(base + lineStart)..<(base + end)], as: UTF8.self))
        }

        guard let startLine = rawLines.first else { return .notHTTP }
        guard let kind = parseStartLine(startLine) else { return .notHTTP }

        var headers: [HTTPHeader] = []
        for line in rawLines.dropFirst() {
            if line.isEmpty { continue }
            if let first = line.first, first == " " || first == "\t" {
                anomalies.insert(.obsoleteLineFolding)
                if let last = headers.popLast() {
                    let folded = last.value + " " + line.trimmingCharacters(in: .whitespaces)
                    headers.append(HTTPHeader(name: last.name, value: folded))
                }
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[line.startIndex..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if !name.isEmpty { headers.append(HTTPHeader(name: name, value: value)) }
        }

        // Inspect Content-Length and Transfer-Encoding for RFC 7230 framing anomalies.
        var hasTransferEncoding = false
        var contentLengthValues: [Int] = []
        var contentLengthTokenCount = 0
        for h in headers {
            if h.name.caseInsensitiveCompare("Transfer-Encoding") == .orderedSame {
                hasTransferEncoding = true
            } else if h.name.caseInsensitiveCompare("Content-Length") == .orderedSame {
                let parts = h.value.split(separator: ",", omittingEmptySubsequences: false)
                for part in parts {
                    contentLengthTokenCount += 1
                    let trimmed = part.trimmingCharacters(in: .whitespaces)
                    if !trimmed.isEmpty,
                        trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
                        let parsed = Int(trimmed), parsed >= 0
                    {
                        contentLengthValues.append(parsed)
                    } else {
                        anomalies.insert(.invalidContentLength)
                    }
                }
            }
        }
        if hasTransferEncoding && contentLengthTokenCount > 0 {
            anomalies.insert(.conflictingContentLengthAndTransferEncoding)
        }
        if contentLengthTokenCount > 1 {
            anomalies.insert(.duplicateContentLength)
            if Set(contentLengthValues).count > 1 {
                anomalies.insert(.multipleDifferentContentLengths)
            }
        }

        let rawHeaderBlock: Data
        if let firstLF = findLF(in: data, limit: headerEnd) {
            let blockStart = base + firstLF + 1
            rawHeaderBlock = blockStart < headEnd ? Data(data[blockStart..<headEnd]) : Data()
        } else {
            rawHeaderBlock = Data()
        }

        let framing = bodyFraming(kind: kind, headers: headers)
        let message = HTTPMessage(
            kind: kind, headers: headers, headerLength: totalHeaderLength,
            bodyFraming: framing, rawHeaderBlock: rawHeaderBlock,
            anomalies: anomalies)
        return .message(message)
    }

    private static func findLF(in data: Data, limit: Int) -> Int? {
        let base = data.startIndex
        var offset = 0
        while offset < limit {
            if data[base + offset] == 0x0A {
                return offset
            }
            offset += 1
        }
        return nil
    }

    /// Finds the blank line ending the header block (`\r\n\r\n`, `\n\n`, `\r\n\n`, or `\n\r\n`).
    /// Returns `(contentEnd, totalLength)` relative to `data.startIndex`.
    private static func endOfHeaders(_ data: Data, limit: Int) -> (contentEnd: Int, totalLength: Int)? {
        guard limit >= 2 else { return nil }
        let base = data.startIndex
        var offset = 0
        while offset < limit {
            if data[base + offset] == 0x0A {
                let lineEnd = (offset > 0 && data[base + offset - 1] == 0x0D) ? (offset - 1) : offset
                let next = offset + 1
                if next < limit && data[base + next] == 0x0A {
                    // `...\n\n` or `...\r\n\n`
                    return (lineEnd, next + 1)
                }
                if next + 1 < limit && data[base + next] == 0x0D && data[base + next + 1] == 0x0A {
                    // `...\r\n\r\n` or `...\n\r\n`
                    return (lineEnd, next + 2)
                }
            }
            offset += 1
        }
        return nil
    }

    private static func isTokenChar(_ ch: Character) -> Bool {
        guard let ascii = ch.asciiValue else { return false }
        switch ascii {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A: return true  // 0-9, A-Z, a-z
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C,
            0x7E:
            return true  // RFC 9110 tchar symbols (! # $ % & ' * + - . ^ _ ` | ~)
        default:
            return false
        }
    }

    private static func parseStartLine(_ line: String) -> HTTPMessage.Kind? {
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3 else { return nil }

        if parts[0].hasPrefix("HTTP/") {
            // Response: VERSION STATUS REASON
            guard parts[1].count == 3,
                parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
                let status = Int(parts[1]), (100...999).contains(status)
            else { return nil }
            return .response(version: String(parts[0]), statusCode: status, reason: String(parts[2]))
        }
        if parts[2].hasPrefix("HTTP/") {
            // Request: METHOD TARGET VERSION
            let method = String(parts[0])
            guard !method.isEmpty, method.allSatisfy(isTokenChar), !parts[1].isEmpty else {
                return nil
            }
            return .request(method: method, target: String(parts[1]), version: String(parts[2]))
        }
        return nil
    }

    private static func bodyFraming(kind: HTTPMessage.Kind, headers: [HTTPHeader]) -> HTTPBodyFraming {
        func value(_ name: String) -> String? {
            headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
        }
        if let te = value("Transfer-Encoding"), te.lowercased().contains("chunked") {
            return .chunked
        }
        if let cl = value("Content-Length"),
            cl.allSatisfy({ $0.isASCII && $0.isNumber }),
            let length = Int(cl), length >= 0
        {
            return .length(length)
        }
        switch kind {
        case .request:
            // A request with neither header has no body.
            return .none
        case .response(_, let status, _):
            // 1xx, 204, and 304 responses carry no body.
            if (100..<200).contains(status) || status == 204 || status == 304 {
                return .none
            }
            return .untilClose
        }
    }
}

// MARK: - HTTP Chunked Transfer-Encoding Framer (SP-09)

/// The outcome of parsing one HTTP/1.1 `Transfer-Encoding: chunked` chunk
/// (RFC 9112 §7.1).
public enum HTTPChunkResult: Sendable, Equatable {
    /// More bytes are required before this chunk (or the terminating trailers)
    /// can be framed.
    case incomplete
    /// The chunk size line, chunk delimiter, or trailer block violates chunked
    /// framing syntax.
    case malformed
    /// A non-zero data chunk. `data` is a zero-copy slice of the input buffer
    /// (excluding size line and trailing CRLF) and `consumed` is the total wire
    /// bytes belonging to this chunk.
    case chunk(data: Data, consumed: Int)
    /// The terminating `0`-length chunk plus any optional trailer headers and
    /// the terminating blank line.
    case finalChunk(trailers: [HTTPHeader], consumed: Int)
}

/// Stateless, zero-copy RFC 9112 §7.1 HTTP/1.1 chunked-body framer.
///
/// Consumers feed a rolling byte buffer repeatedly:
/// - On `.chunk(data, consumed)`: emit `data` and advance the buffer by `consumed`.
/// - On `.finalChunk(trailers, consumed)`: advance by `consumed`; the body is complete.
/// - On `.incomplete`: wait for more stream bytes.
/// - On `.malformed`: abort chunked framing.
public enum HTTPChunkFramer {
    /// Maximum length of a single chunk-size line (`<hex>[;ext]\r\n`).
    public static let maximumSizeLineBytes = 4_096

    /// Parses one chunk (or the final `0`-length chunk and its trailers) from
    /// the start of `data`.
    public static func parseChunk(
        _ data: Data,
        maximumChunkSize: Int = 64 * 1024 * 1024,
        maximumTrailerBytes: Int = 16_384
    ) -> HTTPChunkResult {
        guard !data.isEmpty else { return .incomplete }
        let base = data.startIndex
        let count = data.count
        let sizeLineLimit = min(count, maximumSizeLineBytes)

        // Locate `\r\n` ending the chunk-size line.
        var sizeLineEnd: Int?
        var idx = 0
        while idx + 1 < sizeLineLimit {
            if data[base + idx] == 0x0D && data[base + idx + 1] == 0x0A {
                sizeLineEnd = idx
                break
            }
            // Reject bare LF before CRLF in chunk size line.
            if data[base + idx] == 0x0A {
                return .malformed
            }
            idx += 1
        }
        guard let lineEnd = sizeLineEnd else {
            // Check last byte in window for bare LF.
            if sizeLineLimit > 0 && data[base + sizeLineLimit - 1] == 0x0A {
                return .malformed
            }
            return count >= maximumSizeLineBytes ? .malformed : .incomplete
        }

        // Parse hex digits up to `;` (chunk-ext) or optional trailing whitespace.
        var hexEnd = 0
        var sawHexDigit = false
        var chunkSize = 0
        while hexEnd < lineEnd {
            let byte = data[base + hexEnd]
            let digit: Int?
            switch byte {
            case 0x30...0x39: digit = Int(byte - 0x30)
            case 0x41...0x46: digit = Int(byte - 0x41) + 10
            case 0x61...0x66: digit = Int(byte - 0x61) + 10
            default: digit = nil
            }
            if let d = digit {
                sawHexDigit = true
                let (mul, o1) = chunkSize.multipliedReportingOverflow(by: 16)
                if o1 { return .malformed }
                let (sum, o2) = mul.addingReportingOverflow(d)
                if o2 || sum > maximumChunkSize { return .malformed }
                chunkSize = sum
                hexEnd += 1
            } else if byte == 0x3B || byte == 0x20 || byte == 0x09 {
                // Chunk extension `;...` or BWS before `;`
                break
            } else {
                return .malformed
            }
        }
        guard sawHexDigit else { return .malformed }

        // If anything follows the hex digits before CRLF, validate optional
        // whitespace then `;` (extension). Any other stray characters are malformed.
        var extIdx = hexEnd
        while extIdx < lineEnd && (data[base + extIdx] == 0x20 || data[base + extIdx] == 0x09) {
            extIdx += 1
        }
        if extIdx < lineEnd && data[base + extIdx] != 0x3B {
            return .malformed
        }

        let bodyStartOffset = lineEnd + 2
        if chunkSize > 0 {
            let (bodyEndOffset, o1) = bodyStartOffset.addingReportingOverflow(chunkSize)
            if o1 { return .malformed }
            let (totalConsumed, o2) = bodyEndOffset.addingReportingOverflow(2)
            if o2 { return .malformed }
            guard count >= totalConsumed else { return .incomplete }
            // Must end with `\r\n`.
            guard data[base + bodyEndOffset] == 0x0D && data[base + bodyEndOffset + 1] == 0x0A else {
                return .malformed
            }
            // Zero-copy slice into `data`.
            let slice = data[(base + bodyStartOffset)..<(base + bodyEndOffset)]
            return .chunk(data: slice, consumed: totalConsumed)
        }

        // chunkSize == 0: parse zero or more trailer lines terminated by an empty `\r\n`.
        var cursor = bodyStartOffset
        var trailers: [HTTPHeader] = []
        let trailerLimit = min(count, bodyStartOffset + maximumTrailerBytes)
        while true {
            guard cursor + 1 < count else {
                return (count - bodyStartOffset) >= maximumTrailerBytes ? .malformed : .incomplete
            }
            if data[base + cursor] == 0x0D && data[base + cursor + 1] == 0x0A {
                return .finalChunk(trailers: trailers, consumed: cursor + 2)
            }
            // Find end of this trailer header line.
            var linePos = cursor
            var foundCRLF: Int?
            while linePos + 1 < trailerLimit {
                if data[base + linePos] == 0x0D && data[base + linePos + 1] == 0x0A {
                    foundCRLF = linePos
                    break
                }
                if data[base + linePos] == 0x0A {
                    return .malformed
                }
                linePos += 1
            }
            guard let crlf = foundCRLF else {
                return (count - bodyStartOffset) >= maximumTrailerBytes ? .malformed : .incomplete
            }
            let line = String(decoding: data[(base + cursor)..<(base + crlf)], as: UTF8.self)
            guard let colon = line.firstIndex(of: ":") else { return .malformed }
            let name = String(line[line.startIndex..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return .malformed }
            trailers.append(HTTPHeader(name: name, value: value))
            cursor = crlf + 2
        }
    }
}
