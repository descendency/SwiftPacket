import Foundation

/// A Linux "cooked" capture header (`DLT_LINUX_SLL`, 16 bytes) — what
/// `tcpdump -i any` writes on Linux. Reading such files on macOS is exactly
/// why SwiftPacket decodes it.
public struct LinuxSLL: Layer {
    public static let layerType = LayerType.linuxSLL

    /// 0 = to us, 1 = broadcast, 2 = multicast, 3 = to another host, 4 = sent by us.
    public let packetType: UInt16
    /// The ARPHRD_* hardware type (1 = Ethernet).
    public let hardwareType: UInt16
    /// The link-layer address, trimmed to its declared length.
    public let address: Data
    /// The EtherType of the payload (for Ethernet-like hardware types).
    public let protocolType: EtherType
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(16) }
    public var layerPayload: Data { payload }

    /// Concrete, non-boxing decode for ``StackDecoder``'s fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (LinuxSLL, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (LinuxSLL, NextDecode) in
            let packetType = try reader.readUInt16()
            let hardwareType = try reader.readUInt16()
            let addressLength = Int(try reader.readUInt16())
            let addressField = try reader.readBytes(of: data, 8)
            let protocolType = EtherType(rawValue: try reader.readUInt16())

            let payload = reader.readRemaining(of: data)
            let layer = LinuxSLL(
                packetType: packetType,
                hardwareType: hardwareType,
                address: addressField.prefix(min(addressLength, 8)),
                protocolType: protocolType,
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            return (layer, routing.etherType(protocolType, payload))
        }
    }
}

/// Decodes the 16-byte Linux SLL header.
public struct LinuxSLLDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try LinuxSLL.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

/// A Linux "cooked" v2 capture header (`DLT_LINUX_SLL2`, 20 bytes) — what
/// modern `tcpdump -i any` writes on Linux, adding a 32-bit interface index.
public struct LinuxSLL2: Layer {
    public static let layerType = LayerType.linuxSLL2

    /// The EtherType of the payload (big-endian bytes 0..1).
    public let protocolType: EtherType
    /// The 1-based Linux interface index (`if_nametoindex`, bytes 4..7).
    public let interfaceIndex: UInt32
    /// The ARPHRD_* hardware type (1 = Ethernet, bytes 8..9).
    public let hardwareType: UInt16
    /// 0 = to us, 1 = broadcast, 2 = multicast, 3 = to another host, 4 = sent by us.
    public let packetType: UInt8
    /// The link-layer address, trimmed to its declared length (up to 8 bytes).
    public let address: Data
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(20) }
    public var layerPayload: Data { payload }

    /// Concrete, non-boxing decode for ``StackDecoder``'s fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (LinuxSLL2, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (LinuxSLL2, NextDecode) in
            let protocolType = EtherType(rawValue: try reader.readUInt16())
            _ = try reader.readUInt16()  // reserved (MBZ)
            let interfaceIndex = try reader.readUInt32()
            let hardwareType = try reader.readUInt16()
            let packetType = try reader.readUInt8()
            let addressLength = Int(try reader.readUInt8())
            let addressField = try reader.readBytes(of: data, 8)

            let payload = reader.readRemaining(of: data)
            let layer = LinuxSLL2(
                protocolType: protocolType,
                interfaceIndex: interfaceIndex,
                hardwareType: hardwareType,
                packetType: packetType,
                address: addressField.prefix(min(addressLength, 8)),
                payload: payload,
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            return (layer, routing.etherType(protocolType, payload))
        }
    }
}

/// Decodes the 20-byte Linux SLL2 header (`DLT_LINUX_SLL2`).
public struct LinuxSLL2Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try LinuxSLL2.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

// MARK: - Serialization

extension LinuxSLL: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension LinuxSLL2: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
