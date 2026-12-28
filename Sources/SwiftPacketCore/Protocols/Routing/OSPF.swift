import Foundation

// MARK: - OSPFv2 & OSPFv3

/// An OSPFv2 (RFC 2328) or OSPFv3 (RFC 5340) packet: the common header plus,
/// for Hello packets, the decoded v2 or v3 Hello body.
public struct OSPF: Layer {
    public static let layerType = LayerType.ospf

    /// 2 for OSPFv2 (IPv4), 3 for OSPFv3 (IPv6).
    public let version: UInt8
    /// 1 Hello, 2 Database Description, 3 Link State Request, 4 Link State
    /// Update, 5 Link State Acknowledgment.
    public let messageType: UInt8
    public let packetLength: UInt16
    public let routerID: IPv4Address
    public let areaID: IPv4Address
    public let checksum: UInt16
    /// Authentication type for OSPFv2 (`0` for OSPFv3, which delegates auth to IPsec/AT).
    public let authType: UInt16
    /// OSPFv3 Instance ID (RFC 5340 §A.3.1), or `nil` for OSPFv2.
    public let instanceID: UInt8?
    /// The decoded OSPFv2 Hello body, when `version == 2` and `messageType == 1`.
    public let hello: OSPFHello?
    /// The decoded OSPFv3 Hello body, when `version == 3` and `messageType == 1`.
    public let helloV3: OSPFv3Hello?

    /// Includes what may follow ``packetLength``: the digest of cryptographic
    /// authentication (RFC 2328 §D.3) and a link-local signaling block.
    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public var messageTypeName: String {
        switch messageType {
        case 1: return "Hello"
        case 2: return "DatabaseDescription"
        case 3: return "LinkStateRequest"
        case 4: return "LinkStateUpdate"
        case 5: return "LinkStateAcknowledgment"
        default: return "type-\(messageType)"
        }
    }
}

/// The body of an OSPFv2 Hello packet (RFC 2328 §A.3.2).
public struct OSPFHello: Sendable {
    public let networkMask: IPv4Address
    public let helloInterval: UInt16
    public let routerPriority: UInt8
    public let routerDeadInterval: UInt32
    public let designatedRouter: IPv4Address
    public let backupDesignatedRouter: IPv4Address
    /// The neighbors this router has heard from.
    public let neighbors: [IPv4Address]
}

/// The body of an OSPFv3 Hello packet (RFC 5340 §A.3.2).
public struct OSPFv3Hello: Sendable {
    public let interfaceID: UInt32
    public let routerPriority: UInt8
    /// 24-bit OSPFv3 Options field.
    public let options: UInt32
    public let helloInterval: UInt16
    public let routerDeadInterval: UInt16
    public let designatedRouter: IPv4Address
    public let backupDesignatedRouter: IPv4Address
    /// Neighbor router IDs heard on this link.
    public let neighbors: [IPv4Address]
}

/// Decodes an OSPFv2 (RFC 2328) or OSPFv3 (RFC 5340) packet's common header,
/// and the Hello body for type 1.
public struct OSPFDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt8()
        guard version == 2 || version == 3 else {
            throw DecodingError.invalidValue(field: "OSPF version", value: UInt64(version))
        }
        let messageType = try reader.readUInt8()
        let packetLength = try reader.readUInt16()
        let routerID = try reader.readIPv4Address()
        let areaID = try reader.readIPv4Address()
        let checksum = try reader.readUInt16()

        if version == 2 {
            let authType = try reader.readUInt16()
            try reader.skip(8)  // authentication data

            let declared = Int(packetLength)
            let packetEnd = (declared >= 24 && declared <= data.count) ? declared : data.count
            var bodyReader = ByteReader(
                data[(data.startIndex + 24)..<(data.startIndex + packetEnd)])

            let hello = messageType == 1 ? Self.parseHelloV2(&bodyReader) : nil
            let layer = OSPF(
                version: version, messageType: messageType, packetLength: packetLength,
                routerID: routerID, areaID: areaID, checksum: checksum, authType: authType,
                instanceID: nil, hello: hello, helloV3: nil, bytes: data)
            return DecodeResult(layer: layer, next: .done)
        } else {
            // OSPFv3 common header is 16 bytes: instanceID (1) + zero (1).
            let instanceID = try reader.readUInt8()
            _ = try reader.readUInt8()  // reserved (0)

            let declared = Int(packetLength)
            let packetEnd = (declared >= 16 && declared <= data.count) ? declared : data.count
            var bodyReader = ByteReader(
                data[(data.startIndex + 16)..<(data.startIndex + packetEnd)])

            let helloV3 = messageType == 1 ? Self.parseHelloV3(&bodyReader) : nil
            let layer = OSPF(
                version: version, messageType: messageType, packetLength: packetLength,
                routerID: routerID, areaID: areaID, checksum: checksum, authType: 0,
                instanceID: instanceID, hello: nil, helloV3: helloV3, bytes: data)
            return DecodeResult(layer: layer, next: .done)
        }
    }

    private static func parseHelloV2(_ reader: inout ByteReader) -> OSPFHello? {
        guard let mask = try? reader.readIPv4Address(),
            let interval = try? reader.readUInt16(),
            (try? reader.skip(1)) != nil,  // options
            let priority = try? reader.readUInt8(),
            let dead = try? reader.readUInt32(),
            let designated = try? reader.readIPv4Address(),
            let backup = try? reader.readIPv4Address()
        else { return nil }

        var neighbors: [IPv4Address] = []
        while reader.remaining >= 4 {
            guard let neighbor = try? reader.readIPv4Address() else { break }
            neighbors.append(neighbor)
        }
        return OSPFHello(
            networkMask: mask, helloInterval: interval, routerPriority: priority,
            routerDeadInterval: dead, designatedRouter: designated,
            backupDesignatedRouter: backup, neighbors: neighbors)
    }

    private static func parseHelloV3(_ reader: inout ByteReader) -> OSPFv3Hello? {
        guard let interfaceID = try? reader.readUInt32(),
            let priority = try? reader.readUInt8(),
            let options = try? reader.readUInt24(),
            let helloInterval = try? reader.readUInt16(),
            let deadInterval = try? reader.readUInt16(),
            let designated = try? reader.readIPv4Address(),
            let backup = try? reader.readIPv4Address()
        else { return nil }

        var neighbors: [IPv4Address] = []
        while reader.remaining >= 4 {
            guard let neighbor = try? reader.readIPv4Address() else { break }
            neighbors.append(neighbor)
        }
        return OSPFv3Hello(
            interfaceID: interfaceID,
            routerPriority: priority,
            options: options,
            helloInterval: helloInterval,
            routerDeadInterval: deadInterval,
            designatedRouter: designated,
            backupDesignatedRouter: backup,
            neighbors: neighbors)
    }
}

// MARK: - Serialization

extension OSPF: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
