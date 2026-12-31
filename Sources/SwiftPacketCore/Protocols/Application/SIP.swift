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

    public func header(_ name: String) -> String? {
        headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    public var callID: String? { header("Call-ID") ?? header("i") }
    public var from: String? { header("From") ?? header("f") }
    public var to: String? { header("To") ?? header("t") }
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

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension SIP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
