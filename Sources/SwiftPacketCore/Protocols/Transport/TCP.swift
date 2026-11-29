import Foundation

/// One parsed TCP header option (RFC 9293 §3.1).
public struct TCPOption: Sendable, Hashable {
    /// Option kind (1 = NOP, 2 = MSS, 3 = Window Scale, 4 = SACK Permitted,
    /// 8 = Timestamps, …).
    public let kind: UInt8
    /// Option value bytes (excluding the kind and length bytes; empty for NOP).
    public let data: Data

    public init(kind: UInt8, data: Data = Data()) {
        self.kind = kind
        self.data = data
    }
}

/// The nine TCP control flag bits in wire header order (bit 0 = FIN … bit 8 = NS),
/// so `rawValue` equals the low 9 bits of the TCP data-offset/flags word.
public struct TCPFlags: OptionSet, Hashable, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let fin = TCPFlags(rawValue: 1 << 0)
    public static let syn = TCPFlags(rawValue: 1 << 1)
    public static let rst = TCPFlags(rawValue: 1 << 2)
    public static let psh = TCPFlags(rawValue: 1 << 3)
    public static let ack = TCPFlags(rawValue: 1 << 4)
    public static let urg = TCPFlags(rawValue: 1 << 5)
    public static let ece = TCPFlags(rawValue: 1 << 6)
    public static let cwr = TCPFlags(rawValue: 1 << 7)
    public static let ns = TCPFlags(rawValue: 1 << 8)
}

/// A TCP segment header (RFC 9293).
public struct TCP: Layer {
    public static let layerType = LayerType.tcp

    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let sequenceNumber: UInt32
    public let acknowledgmentNumber: UInt32
    /// Header length in bytes (data offset × 4).
    public let headerLength: Int
    public let window: UInt16
    public let checksum: UInt16
    public let urgentPointer: UInt16
    public let options: Data
    public let payload: Data

    /// All nine TCP control flags as a compact wire-order option set.
    public let flags: TCPFlags

    // Individual flag accessors.
    public var ns: Bool { flags.contains(.ns) }
    public var cwr: Bool { flags.contains(.cwr) }
    public var ece: Bool { flags.contains(.ece) }
    public var urg: Bool { flags.contains(.urg) }
    public var ack: Bool { flags.contains(.ack) }
    public var psh: Bool { flags.contains(.psh) }
    public var rst: Bool { flags.contains(.rst) }
    public var syn: Bool { flags.contains(.syn) }
    public var fin: Bool { flags.contains(.fin) }

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    fileprivate let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(headerLength) }
    public var layerPayload: Data { payload }

    /// Parsed TCP header options (RFC 9293 §3.1) in wire order up to End-of-Options (kind 0).
    /// Malformed or truncated trailing options terminate parsing without trapping.
    public var parsedOptions: [TCPOption] {
        var result: [TCPOption] = []
        let base = options.startIndex
        let count = options.count
        var offset = 0
        while offset < count {
            let kind = options[base + offset]
            if kind == 0 {
                // EOL: marks end of option list; remaining bytes are padding.
                break
            }
            if kind == 1 {
                // NOP: 1-byte option with no length or data.
                result.append(TCPOption(kind: 1, data: Data()))
                offset += 1
                continue
            }
            guard offset + 1 < count else { break }
            let length = Int(options[base + offset + 1])
            guard length >= 2, offset + length <= count else { break }
            let value = options[(base + offset + 2)..<(base + offset + length)]
            result.append(TCPOption(kind: kind, data: value))
            offset += length
        }
        return result
    }

    /// Maximum Segment Size (TCP option kind 2), if present and 2 bytes long.
    public var mss: UInt16? {
        guard let opt = parsedOptions.first(where: { $0.kind == 2 }), opt.data.count == 2 else {
            return nil
        }
        let b = opt.data.startIndex
        return UInt16(opt.data[b]) << 8 | UInt16(opt.data[b + 1])
    }

    /// Window Scale shift count (TCP option kind 3), if present and 1 byte long.
    public var windowScale: UInt8? {
        guard let opt = parsedOptions.first(where: { $0.kind == 3 }), opt.data.count == 1 else {
            return nil
        }
        return opt.data.first
    }

    /// Creates a TCP header for packet crafting / serialization.
    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        sequenceNumber: UInt32 = 0,
        acknowledgmentNumber: UInt32 = 0,
        headerLength: Int? = nil,
        window: UInt16 = 65535,
        checksum: UInt16 = 0,
        urgentPointer: UInt16 = 0,
        options: Data = Data(),
        payload: Data = Data(),
        ns: Bool = false,
        cwr: Bool = false,
        ece: Bool = false,
        urg: Bool = false,
        ack: Bool = false,
        psh: Bool = false,
        rst: Bool = false,
        syn: Bool = false,
        fin: Bool = false
    ) {
        var flagSet: TCPFlags = []
        if ns { flagSet.insert(.ns) }
        if cwr { flagSet.insert(.cwr) }
        if ece { flagSet.insert(.ece) }
        if urg { flagSet.insert(.urg) }
        if ack { flagSet.insert(.ack) }
        if psh { flagSet.insert(.psh) }
        if rst { flagSet.insert(.rst) }
        if syn { flagSet.insert(.syn) }
        if fin { flagSet.insert(.fin) }
        self.init(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            sequenceNumber: sequenceNumber,
            acknowledgmentNumber: acknowledgmentNumber,
            headerLength: headerLength ?? (20 + options.count),
            window: window,
            checksum: checksum,
            urgentPointer: urgentPointer,
            options: options,
            payload: payload,
            flags: flagSet,
            decodedBytes: Data())
    }

    /// Creates a TCP header using a ``TCPFlags`` bitmask.
    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        sequenceNumber: UInt32 = 0,
        acknowledgmentNumber: UInt32 = 0,
        headerLength: Int? = nil,
        window: UInt16 = 65535,
        checksum: UInt16 = 0,
        urgentPointer: UInt16 = 0,
        options: Data = Data(),
        payload: Data = Data(),
        flags: TCPFlags
    ) {
        self.init(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            sequenceNumber: sequenceNumber,
            acknowledgmentNumber: acknowledgmentNumber,
            headerLength: headerLength ?? (20 + options.count),
            window: window,
            checksum: checksum,
            urgentPointer: urgentPointer,
            options: options,
            payload: payload,
            flags: flags,
            decodedBytes: Data())
    }

    fileprivate init(
        sourcePort: UInt16, destinationPort: UInt16, sequenceNumber: UInt32,
        acknowledgmentNumber: UInt32, headerLength: Int, window: UInt16, checksum: UInt16,
        urgentPointer: UInt16, options: Data, payload: Data, flags: TCPFlags, decodedBytes: Data
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.headerLength = headerLength
        self.window = window
        self.checksum = checksum
        self.urgentPointer = urgentPointer
        self.options = options
        self.payload = payload
        self.flags = flags
        self.decodedBytes = decodedBytes
    }
}

/// Decodes a TCP header and hands the payload to the registry's TCP port
/// routes and sniffers (``NextDecode/tcpPorts(source:destination:_:)``).
///
/// The standard registry has no TCP port routes: the library does not infer
/// an application protocol from TCP ports (DNS-over-TCP, for instance, has
/// its own framing), so payloads are opaque ``Payload``. The one exception is
/// its `"tls"` sniffer: TLS records are self-describing, and a payload that
/// begins with a well-formed record header (see
/// ``TLSDecoder/looksLikeTLSRecord(_:)``) decodes as ``TLS`` regardless of
/// port. Add routes with ``DecoderRegistry/route(tcpPort:matching:to:)``.
public struct TCPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try TCP.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

extension TCP {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (TCP, NextDecode) {
        try data.withByteReader { (reader: inout RawByteReader) -> (TCP, NextDecode) in
            let sourcePort = try reader.readUInt16()
            let destinationPort = try reader.readUInt16()
            let sequence = try reader.readUInt32()
            let acknowledgment = try reader.readUInt32()
            let offsetAndFlags = try reader.readUInt16()
            let window = try reader.readUInt16()
            let checksum = try reader.readUInt16()
            let urgentPointer = try reader.readUInt16()

            let dataOffset = Int((offsetAndFlags >> 12) & 0x0F)
            guard dataOffset >= 5 else {
                throw DecodingError.malformed("TCP data offset < 5")
            }
            let headerLength = dataOffset * 4
            let optionsLength = headerLength - 20
            guard optionsLength >= 0 else {
                throw DecodingError.malformed("TCP header length underflow")
            }
            let options = optionsLength > 0 ? try reader.readBytes(of: data, optionsLength) : Data()
            let payload = reader.readRemaining(of: data)

            let layer = TCP(
                sourcePort: sourcePort,
                destinationPort: destinationPort,
                sequenceNumber: sequence,
                acknowledgmentNumber: acknowledgment,
                headerLength: headerLength,
                window: window,
                checksum: checksum,
                urgentPointer: urgentPointer,
                options: options,
                payload: payload,
                flags: TCPFlags(rawValue: offsetAndFlags & 0x01FF),
                decodedBytes: data
            )

            if payload.isEmpty {
                return (layer, .done)
            }
            return (layer, routing.tcpPorts(source: sourcePort, destination: destinationPort, payload))
        }
    }
}

// MARK: - Serialization

extension TCP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var paddedOptions = self.options
        let padCount = (4 - paddedOptions.count % 4) % 4
        if padCount > 0 { paddedOptions.append(Data(repeating: 0, count: padCount)) }
        let actualHeaderLength = 20 + paddedOptions.count
        let dataOffset = (options.fixLengths ? actualHeaderLength : headerLength) / 4

        var writer = ByteWriter(capacity: actualHeaderLength)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt32(sequenceNumber)
        writer.writeUInt32(acknowledgmentNumber)

        var offsetAndFlags = UInt16(dataOffset & 0x0F) << 12
        if ns { offsetAndFlags |= 0x0100 }
        if cwr { offsetAndFlags |= 0x0080 }
        if ece { offsetAndFlags |= 0x0040 }
        if urg { offsetAndFlags |= 0x0020 }
        if ack { offsetAndFlags |= 0x0010 }
        if psh { offsetAndFlags |= 0x0008 }
        if rst { offsetAndFlags |= 0x0004 }
        if syn { offsetAndFlags |= 0x0002 }
        if fin { offsetAndFlags |= 0x0001 }
        // The three reserved bits have no field; a decoded header keeps them.
        if decodedBytes.count >= 13 {
            offsetAndFlags |= UInt16(decodedBytes[decodedBytes.startIndex + 12] & 0x0E) << 8
        }
        writer.writeUInt16(offsetAndFlags)

        writer.writeUInt16(window)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt16(urgentPointer)
        writer.writeBytes(paddedOptions)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            checksumValue = transportChecksum(
                pseudo: pseudo, protocolNumber: 6, transportLength: header.count + buffer.count,
                header: header, payload: buffer)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 16] = UInt8(checksumValue >> 8)
        header[header.startIndex + 17] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}
