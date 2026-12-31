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
    public func header(_ name: String) -> String? { values(of: name).first }

    /// The value of every header called `name`, in its full or one-letter form.
    public func values(of name: String) -> [String] {
        let short = Self.compactNames.first { $0.name.equalsIgnoringASCIICase(name) }?.short
        return headers.compactMap { header in
            header.name.equalsIgnoringASCIICase(name) || short.map(header.name.equalsIgnoringASCIICase) == true
                ? header.value : nil
        }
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
        let headText: String
        var body = Data()
        if let separator = data.range(of: Data("\r\n\r\n".utf8)) {
            headText = String(decoding: data[..<separator.lowerBound], as: UTF8.self)
            body = data[separator.upperBound...]
        } else {
            headText = String(decoding: data, as: UTF8.self)
        }

        let lines = headText.split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let first = lines.first else { throw DecodingError.malformed("empty SIP message") }
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw DecodingError.malformed("invalid SIP start line") }

        let kind: SIP.Kind
        if parts[0].hasPrefix("SIP/") {
            guard let status = Int(parts[1]) else {
                throw DecodingError.malformed("invalid SIP status")
            }
            kind = .response(version: String(parts[0]), statusCode: status, reason: String(parts[2]))
        } else if parts[2].hasPrefix("SIP/") {
            kind = .request(
                method: String(parts[0]), requestURI: String(parts[1]), version: String(parts[2]))
        } else {
            throw DecodingError.malformed("not a SIP message")
        }

        var headers: [HTTPHeader] = []
        for line in lines.dropFirst() {
            // A line starting with a blank continues the header before it
            // (RFC 3261 §7.3.1).
            if line.first == " " || line.first == "\t" {
                if let last = headers.popLast() {
                    let text = last.value + " " + line.trimmingCharacters(in: .whitespaces)
                    headers.append(HTTPHeader(name: last.name, value: text.trimmingCharacters(in: .whitespaces)))
                }
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if !name.isEmpty { headers.append(HTTPHeader(name: name, value: value)) }
        }
        let contentLength = headers.first {
            $0.name.equalsIgnoringASCIICase("content-length") || $0.name.equalsIgnoringASCIICase("l")
        }
        if let length = contentLength.flatMap({ Int($0.value) }), length >= 0 {
            body = body.prefix(length)
        }
        let layer = SIP(kind: kind, headers: headers, body: Data(body), bytes: packet)
        return DecodeResult(layer: layer, next: .done)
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
        guard let head = try? SIPDecoder().decode(data[..<end]).layer as? SIP else { return .malformed }
        var length = 0
        if let text = head.header("Content-Length") {
            guard !text.isEmpty, text.utf8.allSatisfy({ 0x30...0x39 ~= $0 }), let value = Int(text),
                value <= maxBodyLength
            else { return .malformed }
            length = value
        }
        guard data.endIndex - end >= length else { return .incomplete }
        let bytes = Data(data[..<(end + length)])
        guard let message = try? SIPDecoder().decode(bytes).layer as? SIP else { return .malformed }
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
