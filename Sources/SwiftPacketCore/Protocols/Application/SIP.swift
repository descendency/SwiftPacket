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

public struct SIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let text = String(decoding: data, as: UTF8.self)
        let separator = "\r\n\r\n"
        let headText: String
        let bodyData: Data
        if let range = text.range(of: separator) {
            headText = String(text[..<range.lowerBound])
            bodyData = Data(text[range.upperBound...].utf8)
        } else {
            headText = text
            bodyData = Data()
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
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if !name.isEmpty { headers.append(HTTPHeader(name: name, value: value)) }
        }
        let layer = SIP(kind: kind, headers: headers, body: bodyData, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}
