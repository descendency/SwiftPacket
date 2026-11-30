import Foundation

/// A spanning-tree BPDU (IEEE 802.1D configuration format).
public struct STP: Layer {
    public static let layerType = LayerType.stp

    public let protocolID: UInt16
    public let version: UInt8
    /// 0 = configuration, 0x80 = topology change notification, 2 = RSTP.
    public let bpduType: UInt8
    public let flags: UInt8
    /// Root bridge identifier (priority + MAC), raw 8 bytes.
    public let rootID: Data
    public let rootPathCost: UInt32
    /// Sender bridge identifier, raw 8 bytes.
    public let bridgeID: Data
    public let portID: UInt16
    /// Timer values in 1/256ths of a second, as encoded.
    public let messageAge: UInt16
    public let maxAge: UInt16
    public let helloTime: UInt16
    public let forwardDelay: UInt16

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The MAC address portion of ``rootID``.
    public var rootMAC: MACAddress? { MACAddress(rootID.suffix(6)) }
    /// The MAC address portion of ``bridgeID``.
    public var bridgeMAC: MACAddress? { MACAddress(bridgeID.suffix(6)) }
}

/// Decodes an 802.1D spanning-tree BPDU. Topology-change BPDUs stop after the
/// type field; configuration/RSTP BPDUs carry the full set of fields.
public struct STPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let protocolID = try reader.readUInt16()
        let version = try reader.readUInt8()
        let bpduType = try reader.readUInt8()

        var rootID = Data()
        var rootPathCost: UInt32 = 0
        var bridgeID = Data()
        var portID: UInt16 = 0
        var messageAge: UInt16 = 0
        var maxAge: UInt16 = 0
        var helloTime: UInt16 = 0
        var forwardDelay: UInt16 = 0

        // A topology-change-notification BPDU is just the 4-byte prelude.
        if bpduType != 0x80 {
            let flags = try reader.readUInt8()
            rootID = try reader.readBytes(8)
            rootPathCost = try reader.readUInt32()
            bridgeID = try reader.readBytes(8)
            portID = try reader.readUInt16()
            messageAge = try reader.readUInt16()
            maxAge = try reader.readUInt16()
            helloTime = try reader.readUInt16()
            forwardDelay = try reader.readUInt16()

            let layer = STP(
                protocolID: protocolID, version: version, bpduType: bpduType,
                flags: flags, rootID: rootID, rootPathCost: rootPathCost,
                bridgeID: bridgeID, portID: portID, messageAge: messageAge,
                maxAge: maxAge, helloTime: helloTime, forwardDelay: forwardDelay,
                bytes: data
            )
            return DecodeResult(layer: layer, next: .done)
        }

        let layer = STP(
            protocolID: protocolID, version: version, bpduType: bpduType,
            flags: 0, rootID: rootID, rootPathCost: rootPathCost,
            bridgeID: bridgeID, portID: portID, messageAge: messageAge,
            maxAge: maxAge, helloTime: helloTime, forwardDelay: forwardDelay,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension STP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
