import Foundation

/// A BSD/macOS `pflog` header (`DLT_PFLOG`) — what capturing on `pflog0`
/// yields when pf logging is enabled.
public struct PFLog: Layer {
    public static let layerType = LayerType.pflog

    /// The address family of the logged packet (2 = INET, everything in
    /// ``LoopbackDecoder``'s IPv6 set = INET6).
    public let addressFamily: UInt8
    /// The pf action (0 = pass, 1 = drop/block, …).
    public let action: UInt8
    /// The reason code for the action.
    public let reason: UInt8
    /// The interface the rule matched on.
    public let interfaceName: String
    /// The rule number that matched.
    public let ruleNumber: UInt32
    /// 1 = inbound, 2 = outbound (pf's PF_IN/PF_OUT).
    public let direction: UInt8
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public var actionName: String {
        switch action {
        case 0: return "pass"
        case 1: return "block"
        case 8: return "rdr"
        default: return "action-\(action)"
        }
    }
}

/// Decodes a pflog header. The first byte declares the header's own length
/// (the struct has grown over the years), so decoding tolerates any vintage;
/// the payload is routed by address family.
public struct PFLogDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let length = Int(try reader.readUInt8())
        let family = try reader.readUInt8()
        let action = try reader.readUInt8()
        let reason = try reader.readUInt8()
        let nameBytes = try reader.readBytes(16)
        try reader.skip(16)  // ruleset name
        let ruleNumber = try reader.readUInt32()

        // Everything past the rule number varies by pf vintage; trust the
        // declared length for where the payload begins.
        guard length >= reader.bytesRead, length <= data.count else {
            throw DecodingError.malformed("pflog header length \(length)")
        }
        // pf does not count the padding that aligns the header to four bytes
        // (it declares 61 for a 64-byte header).
        let headerLength = min((length + 3) & ~3, data.count)
        let base = data.startIndex
        // The direction byte follows the user and process ids, which the
        // oldest layout (48 bytes) lacks.
        let direction: UInt8
        if length > 60 {
            direction = data[base + 60]
        } else if length > 44 {
            direction = data[base + 44]
        } else {
            direction = 0
        }
        let payload = data[(base + headerLength)..<data.endIndex]

        let interfaceName = String(
            decoding: nameBytes.prefix(while: { $0 != 0 }), as: UTF8.self)

        let layer = PFLog(
            addressFamily: family,
            action: action,
            reason: reason,
            interfaceName: interfaceName,
            ruleNumber: ruleNumber,
            direction: direction,
            payload: payload,
            header: data.prefix(headerLength)
        )

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        let next = LoopbackDecoder.nextLayerType(for: UInt32(family))
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}

// MARK: - Serialization

extension PFLog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
