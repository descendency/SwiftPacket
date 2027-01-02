import Foundation

/// A UDP datagram header (RFC 768).
public struct UDP: Layer {
    public static let layerType = LayerType.udp

    public let sourcePort: UInt16
    public let destinationPort: UInt16
    /// Datagram length in bytes, including the 8-byte header.
    public let length: Int
    public let checksum: UInt16
    public let payload: Data

    /// The bytes this layer was decoded from (empty when crafted); the
    /// header is sliced from it on demand rather than at decode time.
    let decodedBytes: Data
    public var layerContents: Data { decodedBytes.headSlice(8) }
    public var layerPayload: Data { payload }

    /// Creates a UDP header for packet crafting / serialization.
    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        length: Int? = nil,
        checksum: UInt16 = 0,
        payload: Data = Data()
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.length = length ?? (8 + payload.count)
        self.checksum = checksum
        self.payload = payload
        self.decodedBytes = Data()
    }

    fileprivate init(
        sourcePort: UInt16, destinationPort: UInt16, length: Int,
        checksum: UInt16, payload: Data, decodedBytes: Data
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.length = length
        self.checksum = checksum
        self.payload = payload
        self.decodedBytes = decodedBytes
    }
}

/// Decodes a UDP header and hands the payload to the registry's UDP port
/// routes and sniffers (``NextDecode/udpPorts(source:destination:_:)``).
///
/// The standard routes (``DecoderRegistry/udpPortRoutes``) send well-known
/// ports to application decoders — DNS/mDNS/LLMNR (53/5353/5355), the name
/// service of NetBIOS, whose messages are those of DNS (137), DHCPv4
/// (67/68), DHCPv6 (546/547), NTP (123), VXLAN (4789), Geneve (6081), L2TP
/// (1701), WireGuard (51820), RADIUS (1812/1813 and 1645/1646), SIP (5060), CoAP
/// (5683), Kerberos (88), GTPv1-U (2152), BFD (3784/4784), Syslog (514), NetFlow (2055), IPFIX (4739), sFlow (6343) — and the
/// standard sniffers recognize QUIC long headers and DTLS records on
/// any other port; everything else becomes opaque ``Payload``.
public struct UDPDecoder: LayerDecoder {
    public init() {}

    static let dnsPort: UInt16 = 53

    /// The standard UDP routing as a static switch: the fast path used while
    /// a registry's UDP table is unmodified. Must stay equivalent to
    /// `standardUDPPortRoutes` + `standardUDPSniffers` (see StandardRegistry.swift);
    /// `RoutingTableTests` checks every port.
    static func nextLayerType(
        source: UInt16, destination: UInt16, payload: Data = Data(), inspectSecurity: Bool = true
    ) -> LayerType {
        switch (source, destination) {
        case (dnsPort, _), (_, dnsPort), (5353, _), (_, 5353), (5355, _), (_, 5355), (137, _), (_, 137): return .dns
        case (67, _), (_, 67), (68, _), (_, 68): return .dhcpv4
        case (546, _), (_, 546), (547, _), (_, 547): return .dhcpv6
        case (123, _), (_, 123): return .ntp
        case (_, 4789): return .vxlan
        case (_, 6081): return .geneve
        case (1701, _), (_, 1701): return .l2tp
        case (443, _), (_, 443):
            guard inspectSecurity else { return .payload }
            if QUICDecoder.looksLikeQUICLongHeader(payload) { return .quic }
            return DTLSDecoder.looksLikeDTLSRecord(payload) ? .dtls : .payload
        case (51820, _), (_, 51820): return .wireGuard
        case (1812, _), (_, 1812), (1813, _), (_, 1813): return .radius
        case (1645, _), (_, 1645), (1646, _), (_, 1646): return .radius
        case (5060, _), (_, 5060): return .sip
        case (5683, _), (_, 5683): return .coap
        case (88, _), (_, 88): return .kerberos
        case (_, 2152), (2152, _): return .gtpv1
        case (_, 3784), (_, 4784): return .bfd
        case (_, 514): return .syslog
        case (_, 2055), (_, 4739): return .netflow
        case (_, 6343): return .sflow
        default:
            guard inspectSecurity else { return .payload }
            if QUICDecoder.looksLikeQUIC(payload, onItsPort: false) { return .quic }
            return DTLSDecoder.looksLikeDTLSRecord(payload) ? .dtls : .payload
        }
    }

    public func decode(_ data: Data) throws -> DecodeResult {
        let (layer, next) = try UDP.decodeValue(data, routing: DeferredRouting())
        return DecodeResult(layer: layer, next: next)
    }
}

extension UDP {
    /// Concrete, non-boxing decode for the ``StackDecoder`` fast path.
    static func decodeValue<Router: NextLayerRouter>(
        _ data: Data, routing: Router
    ) throws -> (UDP, NextDecode) {
        let (sourcePort, destinationPort, length, checksum): (UInt16, UInt16, Int, UInt16) =
            try data.withUnsafeBytes { raw in
                guard raw.count >= 8, let base = raw.baseAddress else {
                    throw DecodingError.insufficientBytes(needed: 8, available: raw.count)
                }
                let sourcePort = UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 0, as: UInt16.self))
                let destinationPort = UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 2, as: UInt16.self))
                let length = Int(UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 4, as: UInt16.self)))
                let checksum = UInt16(bigEndian: base.loadUnaligned(fromByteOffset: 6, as: UInt16.self))
                return (sourcePort, destinationPort, length, checksum)
            }

        let base = data.startIndex
        let available = data.count
        let end = (length >= 8 && length <= available) ? base + length : data.endIndex
        let payload = data[(base + 8)..<end]

        let layer = UDP(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            length: length,
            checksum: checksum,
            payload: payload,
            decodedBytes: data
        )

        if payload.isEmpty {
            return (layer, .done)
        }
        return (layer, routing.udpPorts(source: sourcePort, destination: destinationPort, payload))
    }
}

// MARK: - Serialization

extension UDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let udpLength = options.fixLengths ? 8 + buffer.count : length

        let lengthField = try UInt16(fitting: udpLength, field: "length", of: .udp)
        let pseudo = context.pseudoHeader
        if options.computeChecksums, pseudo == nil {
            throw SerializationError.missingNetworkLayerForChecksum
        }

        buffer.prepend(count: 8) { packet in
            packet.store(sourcePort, at: 0)
            packet.store(destinationPort, at: 2)
            packet.store(lengthField, at: 4)
            packet.store(options.computeChecksums ? 0 : checksum, at: 6)
            if options.computeChecksums, let pseudo {
                let sum = transportChecksum(
                    pseudo: pseudo, protocolNumber: 17, transportLength: udpLength, segment: packet)
                packet.store(sum == 0 ? 0xFFFF : sum, at: 6)  // 0 means "no checksum" in UDP
            }
        }
    }
}
