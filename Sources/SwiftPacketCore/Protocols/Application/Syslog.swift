import Foundation

// MARK: - Syslog (RFC 3164 / RFC 5424, UDP 514)

public struct Syslog: Layer {
    public static let layerType = LayerType.syslog

    public let priority: UInt8?
    public var facility: UInt8? { priority.map { $0 >> 3 } }
    public var severity: UInt8? { priority.map { $0 & 0x07 } }
    public let message: String

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SyslogDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        guard !data.isEmpty else { throw DecodingError.insufficientBytes(needed: 1, available: 0) }
        let raw = String(decoding: data, as: UTF8.self)
        var priority: UInt8?
        var message = raw
        if raw.hasPrefix("<"), let close = raw.firstIndex(of: ">") {
            let numStr = raw[raw.index(after: raw.startIndex)..<close]
            if numStr.count <= 3, numStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                let val = UInt8(numStr), val <= 191  // facility 23, severity 7
            {
                priority = val
                message = String(raw[raw.index(after: close)...])
            }
        }
        let layer = Syslog(priority: priority, message: message, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension Syslog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
