import Foundation

// MARK: - SIP (RFC 3261, UDP 5060)

public struct SIP: Layer {
    public static let layerType = LayerType.sip

    public enum Kind: Sendable, Equatable {
        case request(method: String, requestURI: String, version: String)
        case response(version: String, statusCode: Int, reason: String)
    }

    public let kind: Kind
    public let headers: [HTTPHeader]
    /// The bytes after the headers, up to `Content-Length` if that is present.
    public let body: Data

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The first header called `name`. A full name also finds the header under its
    /// one-letter form (RFC 3261 §7.3.3).
    public func header(_ name: String) -> String? {
        let short = Self.shortName(name)
        return headers.first { Self.matches($0, name, short) }?.value
    }

    /// The value of every header called `name`, in its full or one-letter form.
    public func values(of name: String) -> [String] {
        let short = Self.shortName(name)
        return headers.compactMap { Self.matches($0, name, short) ? $0.value : nil }
    }

    private static func shortName(_ name: String) -> String? {
        compactNames.first { $0.name.equalsIgnoringASCIICase(name) }?.short
    }
    private static func matches(_ header: HTTPHeader, _ name: String, _ short: String?) -> Bool {
        header.name.equalsIgnoringASCIICase(name) || short.map(header.name.equalsIgnoringASCIICase) == true
    }

    /// The one-letter names that IANA registers.
    private static let compactNames: [(name: String, short: String)] = [
        ("Accept-Contact", "a"), ("Allow-Events", "u"), ("Call-ID", "i"), ("Contact", "m"), ("Content-Encoding", "e"),
        ("Content-Length", "l"), ("Content-Type", "c"), ("Event", "o"), ("From", "f"), ("Identity", "y"),
        ("Refer-To", "r"), ("Referred-By", "b"), ("Reject-Contact", "j"), ("Request-Disposition", "d"),
        ("Session-Expires", "x"), ("Subject", "s"), ("Supported", "k"), ("To", "t"), ("Via", "v"),
    ]

    public var callID: String? { header("Call-ID") }
    public var from: String? { header("From") }
    public var to: String? { header("To") }
}

/// Decodes a SIP message. Line breaks before it are skipped (RFC 3261 §7.5).
/// A packet with nothing but line breaks is a keep-alive (RFC 5626 §3.5.1) and
/// becomes a ``Payload``.
public struct SIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ packet: Data) throws -> DecodeResult {
        let data = packet.drop { $0 == 0x0D || $0 == 0x0A }
        if data.isEmpty, !packet.isEmpty {
            return DecodeResult(layer: Payload(packet), next: .done)
        }
        let head = try Head(data)
        var body = data[head.end...]
        let contentLength = head.headers.first {
            $0.name.equalsIgnoringASCIICase("content-length") || $0.name.equalsIgnoringASCIICase("l")
        }
        if let length = contentLength.flatMap({ Int($0.value) }), length >= 0 {
            body = body.prefix(length)
        }
        let layer = SIP(kind: head.kind, headers: head.headers, body: Data(body), bytes: packet)
        return DecodeResult(layer: layer, next: .done)
    }

    /// The start line and the headers.
    fileprivate struct Head {
        let kind: SIP.Kind
        private(set) var headers: [HTTPHeader] = []
        /// The index of the first byte of the body.
        let end: Data.Index

        init(_ data: Data) throws {
            let text: Data
            if let separator = data.range(of: Data("\r\n\r\n".utf8)) {
                (text, end) = (data[..<separator.lowerBound], separator.upperBound)
            } else {
                (text, end) = (data, data.endIndex)
            }
            (kind, headers) = try text.withUnsafeBytes { bytes in
                var start = 0
                let kind = try Self.startLine(Self.line(bytes, &start) ?? bytes[0..<0])
                var headers: [HTTPHeader] = []
                while let line = Self.line(bytes, &start) {
                    // A line starting with a blank continues the header before it
                    // (RFC 3261 §7.3.1).
                    if line.first == 0x20 || line.first == 0x09 {
                        if let last = headers.popLast() {
                            let value = Self.trimmed(last.value + " " + Self.text(line))
                            headers.append(HTTPHeader(name: last.name, value: value))
                        }
                        continue
                    }
                    guard let colon = line.firstIndex(of: 0x3A) else { continue }
                    let name = Self.text(line[..<colon])
                    if !name.isEmpty { headers.append(HTTPHeader(name: name, value: Self.text(line[(colon + 1)...]))) }
                }
                return (kind, headers)
            }
        }

        /// The line at `start`, which moves behind its line break, or past the end after the last.
        private static func line(_ bytes: UnsafeRawBufferPointer, _ start: inout Int) -> Slice<UnsafeRawBufferPointer>? {
            guard start <= bytes.count else { return nil }
            var search = start
            while let feed = bytes.firstOffset(of: 0x0A, in: search..<bytes.count) {
                if feed > start, bytes[feed - 1] == 0x0D {
                    defer { start = feed + 1 }
                    return bytes[start..<(feed - 1)]
                }
                search = feed + 1
            }
            defer { start = bytes.count + 1 }
            return bytes[start...]
        }

        private static func startLine(_ line: Slice<UnsafeRawBufferPointer>) throws -> SIP.Kind {
            let parts = line.split(separator: 0x20, maxSplits: 2, omittingEmptySubsequences: false)
            guard parts.count == 3 else { throw DecodingError.malformed("invalid SIP start line") }
            let words = parts.map { String(decoding: $0, as: UTF8.self) }
            if words[0].hasPrefix("SIP/") {
                guard let status = Int(words[1]) else { throw DecodingError.malformed("invalid SIP status") }
                return .response(version: words[0], statusCode: status, reason: words[2])
            }
            guard words[2].hasPrefix("SIP/") else { throw DecodingError.malformed("not a SIP message") }
            return .request(method: words[0], requestURI: words[1], version: words[2])
        }

        /// The text without the blanks around it.
        private static func text(_ bytes: Slice<UnsafeRawBufferPointer>) -> String {
            var bytes = bytes
            while let first = bytes.first, first == 0x20 || first == 0x09 { bytes.removeFirst() }
            while let last = bytes.last, last == 0x20 || last == 0x09 { bytes.removeLast() }
            return trimmed(String(decoding: bytes, as: UTF8.self))
        }

        /// Most text needs no slow search for the blanks of other scripts.
        private static func trimmed(_ text: String) -> String {
            guard let first = text.utf8.first, let last = text.utf8.last else { return text }
            if first > 0x20, first < 0x80, last > 0x20, last < 0x80 { return text }
            return text.trimmingCharacters(in: .whitespaces)
        }
    }
}

/// Finds SIP messages in a TCP or TLS stream, where `Content-Length` tells
/// where each one ends (RFC 3261 §18.3).
public enum SIPFramer {
    public enum FrameResult: Sendable {
        /// Not enough bytes yet for the whole message.
        case incomplete
        case malformed
        /// Line breaks that keep the connection open (RFC 5626 §3.5.1).
        case keepAlive(bytesConsumed: Int)
        case message(SIP, bytesConsumed: Int)
    }

    /// Reads what is at the start of a reassembled stream. A message without
    /// `Content-Length` is taken to have no body.
    public static func parse(
        _ data: Data, maxHeadLength: Int = 64 * 1024, maxBodyLength: Int = 16 * 1024 * 1024
    ) -> FrameResult {
        let breaks = data.prefix { $0 == 0x0D || $0 == 0x0A }.count
        if breaks > 0 { return .keepAlive(bytesConsumed: breaks) }
        guard let end = data.prefix(maxHeadLength).range(of: Data("\r\n\r\n".utf8))?.upperBound else {
            return data.count < maxHeadLength ? .incomplete : .malformed
        }
        guard let head = try? SIPDecoder.Head(data[..<end]) else { return .malformed }
        var length = 0
        let contentLength = head.headers.first {
            $0.name.equalsIgnoringASCIICase("content-length") || $0.name.equalsIgnoringASCIICase("l")
        }
        if let text = contentLength?.value {
            guard !text.isEmpty, text.utf8.allSatisfy({ 0x30...0x39 ~= $0 }), let value = Int(text),
                value <= maxBodyLength
            else { return .malformed }
            length = value
        }
        guard data.endIndex - end >= length else { return .incomplete }
        let bytes = Data(data[..<(end + length)])
        let message = SIP(kind: head.kind, headers: head.headers, body: Data(bytes.suffix(length)), bytes: bytes)
        return .message(message, bytesConsumed: bytes.count)
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension SIP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
