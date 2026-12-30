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
        headers.first { $0.name.equalsIgnoringASCIICase(name) }?.value
    }

    /// All header values with the given name in wire order (case-insensitive),
    /// preserving repeated fields such as `Cookie`, `Set-Cookie`,
    /// `X-Forwarded-For`, and `Via`.
    public func headers(named name: String) -> [String] {
        headers.compactMap {
            $0.name.equalsIgnoringASCIICase(name) ? $0.value : nil
        }
    }

    /// The `Content-Length`, if present and valid.
    public var contentLength: Int? {
        guard let text = header("Content-Length") else { return nil }
        // `Int` alone would take a sign.
        let isNumber = text.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
        return isNumber ? Int(text) : nil
    }
    /// The `Host` request header.
    public var host: String? { header("Host") }
    /// Whether the message is a request.
    public var isRequest: Bool { if case .request = kind { return true } else { return false } }

    /// Computes RFC 9112 §6.3 body framing taking into account the correlated
    /// `requestMethod`: responses to `HEAD` requests, 1xx/204/304 responses,
    /// and 2xx responses to `CONNECT` never carry a body regardless of
    /// `Content-Length` or `Transfer-Encoding` headers. After a 2xx response to
    /// `CONNECT` the connection is a tunnel, and what follows is not HTTP.
    public func bodyFraming(forRequestMethod requestMethod: String?) -> HTTPBodyFraming {
        if case let .response(_, status, _) = kind {
            let method = requestMethod?.uppercased()
            if method == "HEAD" || (method == "CONNECT" && (200..<300).contains(status)) {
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
        var progress = HeadProgress()
        return parse(data, resuming: &progress)
    }

    /// How far the search for the end of a head has got, so that a head which
    /// arrives in many pieces is not searched from the start for each piece.
    public struct HeadProgress: Sendable {
        /// The offset of the start line's line feed, once it has been seen and
        /// the start line accepted.
        fileprivate var firstLineFeed: Int?
        /// No line feed before this offset is the one being looked for.
        fileprivate var searched = 0

        public init() {}
    }

    /// Like ``parse(_:)``, continuing after an earlier `.incomplete` result for
    /// a prefix of `data`. Start over with a new `progress` after any other
    /// result.
    public static func parse(_ data: Data, resuming progress: inout HeadProgress) -> HTTPParseResult {
        guard !data.isEmpty else { return .incomplete }
        return data.withUnsafeBytes { parse($0, resuming: &progress) }
    }

    /// Whether a message head can begin with `byte`.
    package static func canBegin(with byte: UInt8) -> Bool { isTokenByte(byte) }

    /// Parse a borrowed contiguous prefix without copying the accumulated
    /// input. Extend the same prefix after an incomplete result. Reset
    /// progress before parsing another message. No pointer is retained.
    public static func parse(
        _ bytes: UnsafeRawBufferPointer, resuming progress: inout HeadProgress
    ) -> HTTPParseResult {
        if bytes.count < progress.searched || (progress.firstLineFeed ?? -1) >= bytes.count {
            progress = HeadProgress()
        }
        let scanLimit = min(bytes.count, maximumHeaderBytes)
        let incomplete: HTTPParseResult = bytes.count >= maximumHeaderBytes ? .notHTTP : .incomplete

        // Reject binary protocols (TLS, SSH binary, etc.) eagerly rather than
        // returning `.incomplete` forever when a blank line never appears.
        var parsedKind: HTTPMessage.Kind?
        var parsedStartEnd = -1
        if progress.firstLineFeed == nil {
            guard let offset = bytes.firstOffset(of: 0x0A, in: progress.searched..<scanLimit) else {
                // Check for obviously non-HTTP leading bytes (NUL or
                // non-printable control chars other than CR/LF/HTAB) before
                // the first LF. Bytes from 0x80 are legal in a reason phrase,
                // but not in the first word.
                var inFirstWord = true
                for byte in bytes[0..<min(scanLimit, 256)] {
                    if byte == 0x20 { inFirstWord = false }
                    let isControl = byte < 0x20 && byte != 0x09 && byte != 0x0D
                    if isControl || byte == 0x7F || (byte >= 0x80 && inFirstWord) { return .notHTTP }
                }
                progress.searched = scanLimit
                return incomplete
            }
            let firstLineEnd = trimmingCR(bytes, 0..<offset)
            guard let kind = parseStartLine(bytes, 0..<firstLineEnd) else { return .notHTTP }
            parsedKind = kind
            parsedStartEnd = firstLineEnd
            progress.firstLineFeed = offset
            progress.searched = offset
        }

        // The blank line ending the head: `\r\n\r\n`, `\n\n`, `\r\n\n`, or `\n\r\n`.
        var lineFeed = progress.searched
        var headLength: Int?
        while let found = bytes.firstOffset(of: 0x0A, in: lineFeed..<scanLimit) {
            lineFeed = found
            let next = lineFeed + 1
            if next < scanLimit, bytes[next] == 0x0A {
                headLength = next + 1
                break
            }
            if next + 1 < scanLimit, bytes[next] == 0x0D, bytes[next + 1] == 0x0A {
                headLength = next + 2
                break
            }
            lineFeed = next
        }
        guard let headLength, let firstLineFeed = progress.firstLineFeed else {
            // A line feed among the last two bytes may still turn out to be it.
            progress.searched = max(progress.searched, scanLimit - 2)
            return incomplete
        }
        // Without the last line's own line ending.
        let headerEnd = trimmingCR(bytes, 0..<lineFeed)

        // The line feeds of the start line and around the blank line; the loop
        // below looks at those in between.
        var anomalies: HTTPFramingAnomalies = []
        func isBare(_ lineFeed: Int) -> Bool { lineFeed == 0 || bytes[lineFeed - 1] != 0x0D }
        if isBare(firstLineFeed) || isBare(lineFeed) || isBare(headLength - 1) { anomalies.insert(.bareLineFeed) }

        let startEnd = trimmingCR(bytes, 0..<min(firstLineFeed, headerEnd))
        let kind: HTTPMessage.Kind
        if let cached = parsedKind, parsedStartEnd == startEnd {
            kind = cached
        } else {
            guard let reparsed = parseStartLine(bytes, 0..<startEnd) else { return .notHTTP }
            kind = reparsed
        }

        // Split the rest on LF, trimming a single trailing CR per line.
        var fields = FieldList()
        var lineStart = firstLineFeed + 1
        while lineStart < headerEnd {
            let lineFeed = bytes.firstOffset(of: 0x0A, in: lineStart..<headerEnd)
            let end = lineFeed ?? headerEnd
            let line = lineStart..<trimmingCR(bytes, lineStart..<end)
            if lineFeed != nil, line.upperBound == end { anomalies.insert(.bareLineFeed) }
            if bytes.isASCII(in: line) {
                fields.append(bytes, asciiLine: line, anomalies: &anomalies)
            } else {
                fields.append(
                    line: String(decoding: bytes[line], as: UTF8.self), anomalies: &anomalies)
            }
            lineStart = end + 1
        }

        let bodyFraming = fields.bodyFraming(kind: kind, anomalies: &anomalies)
        let blockStart = firstLineFeed + 1
        return .message(
            HTTPMessage(
                kind: kind, headers: fields.headers, headerLength: headLength,
                bodyFraming: bodyFraming,
                rawHeaderBlock: blockStart < headerEnd ? Data(bytes[blockStart..<headerEnd]) : Data(),
                anomalies: anomalies))
    }

    /// The end of `line` without its last byte if that is a CR.
    private static func trimmingCR(_ bytes: UnsafeRawBufferPointer, _ line: Range<Int>) -> Int {
        !line.isEmpty && bytes[line.upperBound - 1] == 0x0D ? line.upperBound - 1 : line.upperBound
    }

    /// The header fields of one head, as they are read.
    ///
    /// Lines of ASCII, which is nearly all of them, are handled as bytes. Any
    /// other line goes through `String`, whose Unicode rules then decide what
    /// is a separator.
    private struct FieldList {
        var headers: [HTTPHeader] = []

        init() { headers.reserveCapacity(16) }

        mutating func append(
            _ bytes: UnsafeRawBufferPointer, asciiLine line: Range<Int>,
            anomalies: inout HTTPFramingAnomalies
        ) {
            guard let first = line.first else { return }
            if Self.isBlank(bytes[first]) {
                fold(Self.text(bytes, line), anomalies: &anomalies)
                return
            }
            guard let colon = bytes.firstOffset(of: 0x3A, in: line) else { return }
            let name = Self.text(bytes, line.lowerBound..<colon)
            guard !name.isEmpty else { return }
            headers.append(HTTPHeader(name: name, value: Self.text(bytes, (colon + 1)..<line.upperBound)))
        }

        mutating func append(line: String, anomalies: inout HTTPFramingAnomalies) {
            guard let first = line.first else { return }
            if first == " " || first == "\t" {
                fold(line.trimmingCharacters(in: .whitespaces), anomalies: &anomalies)
                return
            }
            guard let colon = line.firstIndex(of: ":") else { return }
            let name = String(line[line.startIndex..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return }
            headers.append(HTTPHeader(name: name, value: value))
        }

        /// Adds a continuation line to the header before it.
        private mutating func fold(_ text: String, anomalies: inout HTTPFramingAnomalies) {
            anomalies.insert(.obsoleteLineFolding)
            if let last = headers.popLast() {
                headers.append(HTTPHeader(name: last.name, value: last.value + " " + text))
            }
        }

        private static func isBlank(_ byte: UInt8) -> Bool { byte == 0x20 || byte == 0x09 }

        /// The ASCII text in `range`, without blanks around it.
        private static func text(_ bytes: UnsafeRawBufferPointer, _ range: Range<Int>) -> String {
            var (start, end) = (range.lowerBound, range.upperBound)
            while start < end, isBlank(bytes[start]) { start += 1 }
            while end > start, isBlank(bytes[end - 1]) { end -= 1 }
            return String(decoding: bytes[start..<end], as: UTF8.self)
        }

        /// Whether `header` is called `name` (which is lowercase ASCII).
        private func isNamed(_ name: StaticString, _ header: HTTPHeader) -> Bool {
            guard header.name.utf8.count == name.utf8CodeUnitCount else { return false }
            var expected = name.utf8Start
            for byte in header.name.utf8 {
                let lowercase = (0x41...0x5A).contains(byte) ? byte | 0x20 : byte
                guard lowercase == expected.pointee else { return false }
                expected += 1
            }
            return true
        }

        /// Works out how the body is delimited, noting anomalies in
        /// Content-Length and Transfer-Encoding (RFC 9112 §6.3).
        func bodyFraming(
            kind: HTTPMessage.Kind, anomalies: inout HTTPFramingAnomalies
        ) -> HTTPBodyFraming {
            var transferEncoding: String?
            var firstContentLength: Int?
            var hasDistinctContentLength = false
            var validContentLengthCount = 0
            var contentLengthTokenCount = 0
            var firstRawContentLength: String?
            for header in headers {
                if isNamed("transfer-encoding", header) {
                    transferEncoding = transferEncoding.map { $0 + "," + header.value } ?? header.value
                } else if isNamed("content-length", header) {
                    if firstRawContentLength == nil { firstRawContentLength = header.value }
                    if !header.value.utf8.contains(0x2C) {
                        contentLengthTokenCount += 1
                        if let parsed = decimal(header.value) {
                            validContentLengthCount += 1
                            if let first = firstContentLength {
                                if parsed != first { hasDistinctContentLength = true }
                            } else {
                                firstContentLength = parsed
                            }
                        } else {
                            anomalies.insert(.invalidContentLength)
                        }
                    } else {
                        let parts = header.value.split(separator: ",", omittingEmptySubsequences: false)
                        for part in parts {
                            contentLengthTokenCount += 1
                            if let parsed = decimal(part.trimmingCharacters(in: .whitespaces)) {
                                validContentLengthCount += 1
                                if let first = firstContentLength {
                                    if parsed != first { hasDistinctContentLength = true }
                                } else {
                                    firstContentLength = parsed
                                }
                            } else {
                                anomalies.insert(.invalidContentLength)
                            }
                        }
                    }
                }
            }
            if transferEncoding != nil && contentLengthTokenCount > 0 {
                anomalies.insert(.conflictingContentLengthAndTransferEncoding)
            }
            if contentLengthTokenCount > 1 {
                anomalies.insert(.duplicateContentLength)
                if hasDistinctContentLength {
                    anomalies.insert(.multipleDifferentContentLengths)
                }
            }

            var withoutDelimiter = HTTPBodyFraming.none
            if case .response(_, let status, _) = kind {
                // 1xx, 204, and 304 responses carry no body, whatever the headers say.
                if (100..<200).contains(status) || status == 204 || status == 304 {
                    return .none
                }
                withoutDelimiter = .untilClose
            }

            if transferEncoding == nil, contentLengthTokenCount == 0 { return withoutDelimiter }

            // The obsolete "identity" (RFC 2616) means no encoding.
            if let transferEncoding {
                let codings = transferEncoding.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                    .filter { !$0.isEmpty && $0 != "identity" }
                if let last = codings.last {
                    // Any encoding overrides Content-Length; only a final
                    // "chunked" delimits the body.
                    return last == "chunked" ? .chunked : withoutDelimiter
                }
            }
            if contentLengthTokenCount == 1, let firstContentLength {
                return .length(firstContentLength)
            }
            if let length = firstRawContentLength.flatMap(decimal) { return .length(length) }
            // A list such as "5, 5" counts as its single value.
            if validContentLengthCount == contentLengthTokenCount, let firstContentLength, !hasDistinctContentLength {
                return .length(firstContentLength)
            }
            return withoutDelimiter
        }

        /// The value of a string of nothing but ASCII digits (zero-copy UTF-8 parse).
        private func decimal(_ text: String) -> Int? {
            let utf8 = text.utf8
            guard !utf8.isEmpty else { return nil }
            var value = 0
            for byte in utf8 {
                guard byte >= 0x30 && byte <= 0x39 else { return nil }
                let (mul, o1) = value.multipliedReportingOverflow(by: 10)
                let (add, o2) = mul.addingReportingOverflow(Int(byte - 0x30))
                if o1 || o2 { return nil }
                value = add
            }
            return value
        }
    }

    private static func isTokenChar(_ ch: Character) -> Bool {
        guard let ascii = ch.asciiValue else { return false }
        return isTokenByte(ascii)
    }

    private static func isTokenByte(_ ascii: UInt8) -> Bool {
        switch ascii {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A: return true  // 0-9, A-Z, a-z
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C,
            0x7E:
            return true  // RFC 9110 tchar symbols (! # $ % & ' * + - . ^ _ ` | ~)
        default:
            return false
        }
    }

    private static func parseStartLine(
        _ bytes: UnsafeRawBufferPointer, _ line: Range<Int>
    ) -> HTTPMessage.Kind? {
        guard bytes.isASCII(in: line) else {
            return parseStartLine(String(decoding: bytes[line], as: UTF8.self))
        }
        guard let space1 = bytes.firstOffset(of: 0x20, in: line),
            let space2 = bytes.firstOffset(of: 0x20, in: (space1 + 1)..<line.upperBound)
        else { return nil }
        let first = line.lowerBound..<space1
        let second = (space1 + 1)..<space2
        let third = (space2 + 1)..<line.upperBound
        func text(_ range: Range<Int>) -> String { String(decoding: bytes[range], as: UTF8.self) }

        if isHTTPVersion(bytes, first) {
            // Response: VERSION STATUS REASON
            guard second.count == 3, bytes[second].allSatisfy({ (0x30...0x39).contains($0) }) else {
                return nil
            }
            let status = bytes[second].reduce(0) { $0 * 10 + Int($1 - 0x30) }
            guard status >= 100 else { return nil }
            return .response(version: text(first), statusCode: status, reason: text(third))
        }
        // The HTTP/2 connection preface starts with a complete header block.
        if line.count == 14, bytes[line].elementsEqual("PRI * HTTP/2.0".utf8) { return nil }
        // Request: METHOD TARGET VERSION
        guard isHTTPVersion(bytes, third), !first.isEmpty, !second.isEmpty,
            bytes[first].allSatisfy(isTokenByte)
        else { return nil }
        return .request(method: text(first), target: text(second), version: text(third))
    }

    /// Whether the text in `range` begins with "HTTP/".
    private static func isHTTPVersion(_ bytes: UnsafeRawBufferPointer, _ range: Range<Int>) -> Bool {
        range.count >= 5
            && bytes.loadUnaligned(fromByteOffset: range.lowerBound, as: UInt32.self).bigEndian == 0x4854_5450
            && bytes[range.lowerBound + 4] == 0x2F
    }

    /// The same for a line that is not all ASCII.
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

    public enum SizeLine: Sendable, Equatable {
        case incomplete
        case malformed
        /// Body byte count and bytes consumed through the line's CRLF.
        case size(Int, lineLength: Int)
    }

    /// Validate a size line without waiting for its body. Streaming consumers
    /// can limit retained bytes separately from the size declared on the wire.
    @inlinable
    public static func parseSizeLine<Bytes: RandomAccessCollection>(
        _ data: Bytes, maximumChunkSize: Int = .max
    ) -> SizeLine where Bytes.Element == UInt8, Bytes.Index == Int {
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

        return .size(chunkSize, lineLength: lineEnd + 2)
    }

    /// Parses one chunk (or the final `0`-length chunk and its trailers) from
    /// the start of `data`.
    public static func parseChunk(
        _ data: Data,
        maximumChunkSize: Int = 64 * 1024 * 1024,
        maximumTrailerBytes: Int = 16_384
    ) -> HTTPChunkResult {
        let base = data.startIndex
        let count = data.count
        let chunkSize: Int, bodyStartOffset: Int
        switch parseSizeLine(data, maximumChunkSize: maximumChunkSize) {
        case .incomplete: return .incomplete
        case .malformed: return .malformed
        case let .size(size, length):
            chunkSize = size
            bodyStartOffset = length
        }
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
        let trailerLimit = bodyStartOffset + min(maximumTrailerBytes, count - bodyStartOffset)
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
