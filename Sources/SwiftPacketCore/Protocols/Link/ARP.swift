import Foundation

/// An ARP message (RFC 826). Terminal — carries no payload layer.
public struct ARP: Layer {
    public static let layerType = LayerType.arp

    public enum Operation: UInt16, Sendable {
        case request = 1
        case reply = 2
    }

    public let hardwareType: UInt16
    public let protocolType: UInt16
    public let hardwareSize: Int
    public let protocolSize: Int
    public let operation: UInt16

    public let senderHardwareAddress: Data
    public let senderProtocolAddress: Data
    public let targetHardwareAddress: Data
    public let targetProtocolAddress: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(8 + 2 * hardwareSize + 2 * protocolSize) }
    public var layerPayload: Data { Data() }

    /// Creates an ARP message for packet crafting / serialization.
    public init(
        hardwareType: UInt16 = 1,
        protocolType: UInt16 = 0x0800,
        operation: Operation,
        senderMAC: MACAddress,
        senderIPv4: IPv4Address,
        targetMAC: MACAddress = .zero,
        targetIPv4: IPv4Address
    ) {
        self.hardwareType = hardwareType
        self.protocolType = protocolType
        self.hardwareSize = 6
        self.protocolSize = 4
        self.operation = operation.rawValue
        self.senderHardwareAddress = Data(senderMAC.bytes)
        self.senderProtocolAddress = Data(senderIPv4.octets)
        self.targetHardwareAddress = Data(targetMAC.bytes)
        self.targetProtocolAddress = Data(targetIPv4.octets)
        self.decodedBytes = Data()
    }

    /// Creates a generic ARP message with arbitrary address byte buffers.
    public init(
        hardwareType: UInt16,
        protocolType: UInt16,
        operation: UInt16,
        senderHardwareAddress: Data,
        senderProtocolAddress: Data,
        targetHardwareAddress: Data,
        targetProtocolAddress: Data
    ) {
        self.hardwareType = hardwareType
        self.protocolType = protocolType
        self.hardwareSize = senderHardwareAddress.count
        self.protocolSize = senderProtocolAddress.count
        self.operation = operation
        self.senderHardwareAddress = senderHardwareAddress
        self.senderProtocolAddress = senderProtocolAddress
        self.targetHardwareAddress = targetHardwareAddress
        self.targetProtocolAddress = targetProtocolAddress
        self.decodedBytes = Data()
    }

    fileprivate init(
        hardwareType: UInt16, protocolType: UInt16, hardwareSize: Int, protocolSize: Int,
        operation: UInt16, senderHardwareAddress: Data, senderProtocolAddress: Data,
        targetHardwareAddress: Data, targetProtocolAddress: Data, decodedBytes: Data
    ) {
        self.hardwareType = hardwareType
        self.protocolType = protocolType
        self.hardwareSize = hardwareSize
        self.protocolSize = protocolSize
        self.operation = operation
        self.senderHardwareAddress = senderHardwareAddress
        self.senderProtocolAddress = senderProtocolAddress
        self.targetHardwareAddress = targetHardwareAddress
        self.targetProtocolAddress = targetProtocolAddress
        self.decodedBytes = decodedBytes
    }

    /// The operation as an enum, when recognized.
    public var op: Operation? { Operation(rawValue: operation) }

    /// The sender's MAC, when the hardware address is 6 bytes.
    public var senderMAC: MACAddress? { MACAddress(senderHardwareAddress) }
    /// The target's MAC, when the hardware address is 6 bytes.
    public var targetMAC: MACAddress? { MACAddress(targetHardwareAddress) }
    /// The sender's IPv4 address, when the protocol address is 4 bytes.
    public var senderIPv4: IPv4Address? { IPv4Address(senderProtocolAddress) }
    /// The target's IPv4 address, when the protocol address is 4 bytes.
    public var targetIPv4: IPv4Address? { IPv4Address(targetProtocolAddress) }
}

/// Decodes an ARP message using the hardware and protocol address sizes it
/// declares, so it works for non-Ethernet/IPv4 combinations too.
public struct ARPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try ARP.decodeValue(data)
        return DecodeResult(layer: layer, next: next)
    }
}

extension ARP {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue(_ data: Data) throws -> (ARP, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (ARP, NextDecode) in
            let hardwareType = try reader.readUInt16()
            let protocolType = try reader.readUInt16()
            let hardwareSize = Int(try reader.readUInt8())
            let protocolSize = Int(try reader.readUInt8())
            let operation = try reader.readUInt16()
            let senderHardware = try reader.readBytes(of: data, hardwareSize)
            let senderProtocol = try reader.readBytes(of: data, protocolSize)
            let targetHardware = try reader.readBytes(of: data, hardwareSize)
            let targetProtocol = try reader.readBytes(of: data, protocolSize)

            let layer = ARP(
                hardwareType: hardwareType,
                protocolType: protocolType,
                hardwareSize: hardwareSize,
                protocolSize: protocolSize,
                operation: operation,
                senderHardwareAddress: senderHardware,
                senderProtocolAddress: senderProtocol,
                targetHardwareAddress: targetHardware,
                targetProtocolAddress: targetProtocol,
                decodedBytes: data
            )
            return (layer, .done)
        }
    }
}

// MARK: - Serialization

extension ARP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 8 + senderHardwareAddress.count * 2 + senderProtocolAddress.count * 2)
        writer.writeUInt16(hardwareType)
        writer.writeUInt16(protocolType)
        writer.writeUInt8(UInt8(truncatingIfNeeded: hardwareSize))
        writer.writeUInt8(UInt8(truncatingIfNeeded: protocolSize))
        writer.writeUInt16(operation)
        writer.writeBytes(senderHardwareAddress)
        writer.writeBytes(senderProtocolAddress)
        writer.writeBytes(targetHardwareAddress)
        writer.writeBytes(targetProtocolAddress)
        buffer.prepend(writer.data)
    }
}
