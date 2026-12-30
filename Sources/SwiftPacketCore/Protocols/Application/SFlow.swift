import Foundation

// MARK: - sFlow v5 (UDP 6343)

public struct SFlow: Layer {
    public static let layerType = LayerType.sflow

    public let version: UInt32
    public let agentIPv4: IPv4Address?
    public let agentIPv6: IPv6Address?
    public let subAgentID: UInt32
    public let sequenceNumber: UInt32
    public let uptimeMilliseconds: UInt32
    public let sampleCount: UInt32

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SFlowDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt32()
        guard version == 5 else {
            throw DecodingError.invalidValue(field: "sFlow version", value: UInt64(version))
        }
        let addrType = try reader.readUInt32()
        var v4: IPv4Address?
        var v6: IPv6Address?
        switch addrType {
        case 1: v4 = try reader.readIPv4Address()
        case 2: v6 = try reader.readIPv6Address()
        default: throw DecodingError.invalidValue(field: "sFlow address type", value: UInt64(addrType))
        }
        let subAgentID = try reader.readUInt32()
        let seq = try reader.readUInt32()
        let uptime = try reader.readUInt32()
        let samples = try reader.readUInt32()

        let layer = SFlow(
            version: version, agentIPv4: v4, agentIPv6: v6,
            subAgentID: subAgentID, sequenceNumber: seq,
            uptimeMilliseconds: uptime, sampleCount: samples, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension SFlow: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
