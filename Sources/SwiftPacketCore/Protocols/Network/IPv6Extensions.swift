import Foundation

/// An IPv6 Hop-by-Hop Options extension header (RFC 8200 §4.3, next-header 0).
///
/// Common in real IPv6 traffic — for example, MLDv2 packets carry a Router Alert
/// option in a Hop-by-Hop header immediately before ICMPv6.
public struct IPv6HopByHop: Layer {
    public static let layerType = LayerType.ipv6HopByHop

    public let nextHeader: IPProtocol
    /// Raw option bytes (everything after the 2-byte next-header / hdr-ext-len prelude).
    public let options: Data
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(nextHeader: IPProtocol, options: Data = Data(repeating: 0, count: 6), payload: Data = Data()) {
        self.nextHeader = nextHeader
        self.options = options
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(nextHeader: IPProtocol, options: Data, payload: Data, header: Data) {
        self.nextHeader = nextHeader
        self.options = options
        self.payload = payload
        self.header = header
    }
}

/// An IPv6 Routing extension header (RFC 8200 §4.4, next-header 43).
public struct IPv6Routing: Layer {
    public static let layerType = LayerType.ipv6Routing

    public let nextHeader: IPProtocol
    public let routingType: UInt8
    public let segmentsLeft: UInt8
    public let routingData: Data
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        nextHeader: IPProtocol,
        routingType: UInt8 = 0,
        segmentsLeft: UInt8 = 0,
        routingData: Data = Data(repeating: 0, count: 4),
        payload: Data = Data()
    ) {
        self.nextHeader = nextHeader
        self.routingType = routingType
        self.segmentsLeft = segmentsLeft
        self.routingData = routingData
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        nextHeader: IPProtocol, routingType: UInt8, segmentsLeft: UInt8,
        routingData: Data, payload: Data, header: Data
    ) {
        self.nextHeader = nextHeader
        self.routingType = routingType
        self.segmentsLeft = segmentsLeft
        self.routingData = routingData
        self.payload = payload
        self.header = header
    }
}

/// An IPv6 Destination Options extension header (RFC 8200 §4.6, next-header 60).
public struct IPv6DestinationOptions: Layer {
    public static let layerType = LayerType.ipv6DestinationOptions

    public let nextHeader: IPProtocol
    public let options: Data
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(nextHeader: IPProtocol, options: Data = Data(repeating: 0, count: 6), payload: Data = Data()) {
        self.nextHeader = nextHeader
        self.options = options
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(nextHeader: IPProtocol, options: Data, payload: Data, header: Data) {
        self.nextHeader = nextHeader
        self.options = options
        self.payload = payload
        self.header = header
    }
}

/// Decodes an IPv6 Hop-by-Hop Options header (length = `(hdrExtLen + 1) * 8`).
public struct IPv6HopByHopDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let nextHeader = IPProtocol(rawValue: try reader.readUInt8())
        let hdrExtLen = Int(try reader.readUInt8())
        let headerLength = (hdrExtLen + 1) * 8
        let options = try reader.readBytes(headerLength - 2)
        let payload = reader.readRemaining()
        let layer = IPv6HopByHop(
            nextHeader: nextHeader, options: options, payload: payload,
            header: data.prefix(headerLength))
        if payload.isEmpty || nextHeader == .noNextHeader {
            return DecodeResult(layer: layer, next: .done)
        }
        return DecodeResult(layer: layer, next: .ipProtocol(nextHeader, payload))
    }
}

/// Decodes an IPv6 Routing header (length = `(hdrExtLen + 1) * 8`).
public struct IPv6RoutingDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let nextHeader = IPProtocol(rawValue: try reader.readUInt8())
        let hdrExtLen = Int(try reader.readUInt8())
        let routingType = try reader.readUInt8()
        let segmentsLeft = try reader.readUInt8()
        let headerLength = (hdrExtLen + 1) * 8
        let routingData = try reader.readBytes(headerLength - 4)
        let payload = reader.readRemaining()
        let layer = IPv6Routing(
            nextHeader: nextHeader, routingType: routingType, segmentsLeft: segmentsLeft,
            routingData: routingData, payload: payload, header: data.prefix(headerLength))
        if payload.isEmpty || nextHeader == .noNextHeader {
            return DecodeResult(layer: layer, next: .done)
        }
        return DecodeResult(layer: layer, next: .ipProtocol(nextHeader, payload))
    }
}

/// Decodes an IPv6 Destination Options header (length = `(hdrExtLen + 1) * 8`).
public struct IPv6DestinationOptionsDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let nextHeader = IPProtocol(rawValue: try reader.readUInt8())
        let hdrExtLen = Int(try reader.readUInt8())
        let headerLength = (hdrExtLen + 1) * 8
        let options = try reader.readBytes(headerLength - 2)
        let payload = reader.readRemaining()
        let layer = IPv6DestinationOptions(
            nextHeader: nextHeader, options: options, payload: payload,
            header: data.prefix(headerLength))
        if payload.isEmpty || nextHeader == .noNextHeader {
            return DecodeResult(layer: layer, next: .done)
        }
        return DecodeResult(layer: layer, next: .ipProtocol(nextHeader, payload))
    }
}

// MARK: - Serialization

extension IPv6HopByHop: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var opts = self.options
        let rem = (2 + opts.count) % 8
        if rem != 0 { opts.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (2 + opts.count) / 8 - 1))
        var writer = ByteWriter(capacity: 2 + opts.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeBytes(opts)
        buffer.prepend(writer.data)
    }
}

extension IPv6Routing: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var rdata = self.routingData
        let rem = (4 + rdata.count) % 8
        if rem != 0 { rdata.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (4 + rdata.count) / 8 - 1))
        var writer = ByteWriter(capacity: 4 + rdata.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeUInt8(routingType)
        writer.writeUInt8(segmentsLeft)
        writer.writeBytes(rdata)
        buffer.prepend(writer.data)
    }
}

extension IPv6DestinationOptions: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var opts = self.options
        let rem = (2 + opts.count) % 8
        if rem != 0 { opts.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (2 + opts.count) / 8 - 1))
        var writer = ByteWriter(capacity: 2 + opts.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeBytes(opts)
        buffer.prepend(writer.data)
    }
}
