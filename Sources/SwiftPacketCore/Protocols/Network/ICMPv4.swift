import Foundation

/// An ICMPv4 message header (RFC 792).
public struct ICMPv4: Layer {
    public static let layerType = LayerType.icmpv4

    public let type: UInt8
    public let code: UInt8
    public let checksum: UInt16
    /// The 4-byte "rest of header" whose meaning depends on ``type``.
    public let restOfHeader: UInt32
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(8) }
    public var layerPayload: Data { payload }

    /// Creates an ICMPv4 header for packet crafting / serialization.
    public init(
        type: UInt8,
        code: UInt8 = 0,
        checksum: UInt16 = 0,
        restOfHeader: UInt32 = 0,
        payload: Data = Data()
    ) {
        self.type = type
        self.code = code
        self.checksum = checksum
        self.restOfHeader = restOfHeader
        self.payload = payload
        self.decodedBytes = Data()
    }

    /// Convenience initializer for an ICMPv4 Echo Request or Echo Reply.
    public init(
        echoRequest: Bool,
        identifier: UInt16,
        sequenceNumber: UInt16,
        payload: Data = Data()
    ) {
        self.init(
            type: echoRequest ? 8 : 0,
            code: 0,
            checksum: 0,
            restOfHeader: UInt32(identifier) << 16 | UInt32(sequenceNumber),
            payload: payload
        )
    }

    fileprivate init(
        type: UInt8, code: UInt8, checksum: UInt16, restOfHeader: UInt32,
        payload: Data, decodedBytes: Data
    ) {
        self.type = type
        self.code = code
        self.checksum = checksum
        self.restOfHeader = restOfHeader
        self.payload = payload
        self.decodedBytes = decodedBytes
    }

    public var isEchoRequest: Bool { type == 8 }
    public var isEchoReply: Bool { type == 0 }

    public var isDestinationUnreachable: Bool { type == 3 }
    public var isRedirect: Bool { type == 5 }
    public var isTimeExceeded: Bool { type == 11 }
    public var isParameterProblem: Bool { type == 12 }

    /// Whether this is an error message that quotes the packet that caused it
    /// (destination unreachable, source quench, redirect, time exceeded, or
    /// parameter problem — RFC 792).
    public var isError: Bool {
        type == 3 || type == 4 || type == 5 || type == 11 || type == 12
    }

    /// The echo identifier, for echo request/reply messages.
    public var identifier: UInt16? {
        guard isEchoRequest || isEchoReply else { return nil }
        return UInt16(restOfHeader >> 16)
    }

    /// The echo sequence number, for echo request/reply messages.
    public var sequenceNumber: UInt16? {
        guard isEchoRequest || isEchoReply else { return nil }
        return UInt16(restOfHeader & 0xFFFF)
    }

    /// The next-hop MTU, for "fragmentation needed" (type 3, code 4) messages.
    public var nextHopMTU: UInt16? {
        guard type == 3, code == 4 else { return nil }
        return UInt16(restOfHeader & 0xFFFF)
    }

    /// A conventional name for the message type, e.g. `"EchoRequest"` or
    /// `"DestinationUnreachable"`; unrecognized types render as `"type-N"`.
    public var typeName: String { icmpv4TypeName(type) }

    // MARK: - Quoted packet

    /// The bytes of the original packet quoted by an error message (the
    /// embedded IPv4 header plus at least eight bytes of its payload), or `nil`
    /// for non-error messages.
    public var quotedData: Data? { isError ? payload : nil }

    /// Decodes the packet quoted by an error message.
    ///
    /// Quotes are usually truncated (RFC 792 requires only the IP header plus
    /// eight bytes), so the result may end in a ``DecodeFailure`` for
    /// protocols whose full header did not fit — the IP layer, and for
    /// TCP/UDP the ports via ``quotedFlow``, remain accessible regardless.
    public func quotedPacket(using registry: DecoderRegistry) -> Packet? {
        guard let quoted = quotedData, !quoted.isEmpty else { return nil }
        return Packet.decode(quoted, startingAt: .ipv4, using: registry)
    }

    /// The 5-tuple of the quoted packet, parsed leniently so it works even
    /// with the RFC-minimum quote, where a full TCP decode would fail on
    /// truncation. Ports are `nil` for protocols that carry none in their
    /// first four bytes (everything but TCP/UDP/SCTP/UDP-Lite).
    public var quotedFlow: ICMPv4QuotedFlow? {
        guard let quoted = quotedData else { return nil }
        return ICMPv4QuotedFlow(quoted)
    }
}

/// The 5-tuple of the original IPv4 packet quoted inside an ICMPv4 error
/// message — the flow the error is *about*, used to correlate unreachables
/// and time-exceededs back to the connection that triggered them.
public struct ICMPv4QuotedFlow: Sendable, Hashable {
    public let source: IPv4Address
    public let destination: IPv4Address
    public let proto: IPProtocol
    public let sourcePort: UInt16?
    public let destinationPort: UInt16?

    init?(_ quoted: Data) {
        var reader = ByteReader(quoted)
        guard
            let versionIHL = try? reader.readUInt8(),
            versionIHL >> 4 == 4
        else { return nil }
        let headerLength = Int(versionIHL & 0x0F) * 4
        guard headerLength >= 20 else { return nil }

        guard
            (try? reader.skip(5)) != nil,
            let flagsAndFragment = try? reader.readUInt16(),
            (try? reader.skip(1)) != nil,  // TTL
            let protoRaw = try? reader.readUInt8(),
            (try? reader.skip(2)) != nil,  // header checksum
            let source = try? reader.readIPv4Address(),
            let destination = try? reader.readIPv4Address()
        else { return nil }

        self.source = source
        self.destination = destination
        self.proto = IPProtocol(rawValue: protoRaw)

        // Ports live in the first four bytes past the IP header for the
        // port-bearing transports, unless this is a later fragment.
        var ports: (UInt16, UInt16)?
        if flagsAndFragment & 0x1FFF == 0,
            [.tcp, .udp, .sctp, .udpLite].contains(proto),
            (try? reader.skip(headerLength - 20)) != nil,
            let src = try? reader.readUInt16(),
            let dst = try? reader.readUInt16()
        {
            ports = (src, dst)
        }
        self.sourcePort = ports?.0
        self.destinationPort = ports?.1
    }
}

private func icmpv4TypeName(_ type: UInt8) -> String {
    switch type {
    case 0: return "EchoReply"
    case 3: return "DestinationUnreachable"
    case 4: return "SourceQuench"
    case 5: return "Redirect"
    case 8: return "EchoRequest"
    case 9: return "RouterAdvertisement"
    case 10: return "RouterSolicitation"
    case 11: return "TimeExceeded"
    case 12: return "ParameterProblem"
    case 13: return "Timestamp"
    case 14: return "TimestampReply"
    case 17: return "AddressMaskRequest"
    case 18: return "AddressMaskReply"
    default: return "type-\(type)"
    }
}

/// Decodes the fixed 8-byte ICMPv4 header.
public struct ICMPv4Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try ICMPv4.decodeValue(data)
        return DecodeResult(layer: layer, next: next)
    }
}

extension ICMPv4 {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue(_ data: Data) throws -> (ICMPv4, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (ICMPv4, NextDecode) in
            let type = try reader.readUInt8()
            let code = try reader.readUInt8()
            let checksum = try reader.readUInt16()
            let restOfHeader = try reader.readUInt32()
            let payload = reader.readRemaining(of: data)

            let layer = ICMPv4(
                type: type,
                code: code,
                checksum: checksum,
                restOfHeader: restOfHeader,
                payload: payload,
                decodedBytes: data
            )
            return (layer, payload.isEmpty ? .done : .next(.payload, payload))
        }
    }
}

// MARK: - Serialization

extension ICMPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(type)
        writer.writeUInt8(code)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt32(restOfHeader)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            checksumValue = internetChecksum(header: header, payload: buffer)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 2] = UInt8(checksumValue >> 8)
        header[header.startIndex + 3] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}
