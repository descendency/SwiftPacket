import Foundation

// MARK: - VRRP

/// A VRRP advertisement: version 2 (RFC 3768, IPv4 only) or version 3
/// (RFC 9568, which obsoletes RFC 5798; IPv4 or IPv6).
///
/// The two versions share the first four bytes. Version 2 then carries an
/// authentication type, a one-byte interval in seconds, the checksum, the IPv4
/// addresses, and eight bytes of authentication data. Version 3 carries a
/// 12-bit interval in centiseconds, the checksum, and the addresses, which are
/// IPv4 or IPv6 according to the IP version that carries the message.
public struct VRRP: Layer {
    public static let layerType = LayerType.vrrp

    /// Which kind of address a VRRP message carries. Version 3 does not say
    /// in the message itself; it follows the enclosing IP header.
    public enum AddressFamily: Sendable, Hashable {
        case ipv4
        case ipv6
    }

    public let version: UInt8
    /// 1 = advertisement (the only defined type).
    public let type: UInt8
    /// Virtual router identifier.
    public let virtualRouterID: UInt8
    public let priority: UInt8
    /// The advertisement interval, in seconds (v2) or centiseconds (v3).
    public let advertisementInterval: UInt16
    public let checksum: UInt16
    /// The virtual router's IPv4 addresses. Empty for a message carried over
    /// IPv6; see ``ipv6Addresses``.
    public let addresses: [IPv4Address]
    /// The virtual router's IPv6 addresses (version 3 over IPv6). Empty for a
    /// message carried over IPv4.
    public let ipv6Addresses: [IPv6Address]
    /// Whether the message carries IPv4 or IPv6 addresses.
    public let addressFamily: AddressFamily

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// Creates an advertisement carrying IPv4 addresses (version 2 or 3).
    public init(
        version: UInt8 = 2,
        type: UInt8 = 1,
        virtualRouterID: UInt8,
        priority: UInt8 = 100,
        advertisementInterval: UInt16 = 1,
        checksum: UInt16 = 0,
        addresses: [IPv4Address]
    ) {
        self.init(
            version: version, type: type, virtualRouterID: virtualRouterID, priority: priority,
            advertisementInterval: advertisementInterval, checksum: checksum,
            addresses: addresses, ipv6Addresses: [], addressFamily: .ipv4, bytes: Data())
    }

    /// Creates a version 3 advertisement carrying IPv6 addresses, for use
    /// under an ``IPv6`` layer. The interval is in centiseconds.
    public init(
        version: UInt8 = 3,
        type: UInt8 = 1,
        virtualRouterID: UInt8,
        priority: UInt8 = 100,
        advertisementInterval: UInt16 = 100,
        checksum: UInt16 = 0,
        ipv6Addresses: [IPv6Address]
    ) {
        self.init(
            version: version, type: type, virtualRouterID: virtualRouterID, priority: priority,
            advertisementInterval: advertisementInterval, checksum: checksum,
            addresses: [], ipv6Addresses: ipv6Addresses, addressFamily: .ipv6, bytes: Data())
    }

    fileprivate init(
        version: UInt8, type: UInt8, virtualRouterID: UInt8, priority: UInt8,
        advertisementInterval: UInt16, checksum: UInt16, addresses: [IPv4Address],
        ipv6Addresses: [IPv6Address], addressFamily: AddressFamily, bytes: Data
    ) {
        self.version = version
        self.type = type
        self.virtualRouterID = virtualRouterID
        self.priority = priority
        self.advertisementInterval = advertisementInterval
        self.checksum = checksum
        self.addresses = addresses
        self.ipv6Addresses = ipv6Addresses
        self.addressFamily = addressFamily
        self.bytes = bytes
    }
}

/// Decodes VRRP version 2 and 3 advertisements.
///
/// A version 3 message does not say whether its addresses are IPv4 or IPv6:
/// that follows the IP header carrying it, which a layer decoder does not see.
/// By default the decoder works it out from the length. The message is eight
/// bytes plus the address count times 4 (IPv4) or 16 (IPv6), and both IP
/// decoders hand over exactly the bytes their length field declares, so the
/// two cases are distinct for any non-zero count. If the length matches
/// neither (a truncated capture, say), it reads IPv4 addresses, as earlier
/// versions of this library always did. Pass `addressFamily` to skip the
/// inference when you know the carrier.
public struct VRRPDecoder: LayerDecoder {
    /// The address family to assume for version 3 messages, or `nil` to infer
    /// it from the message length. Version 2 is always IPv4.
    public let addressFamily: VRRP.AddressFamily?

    public init(addressFamily: VRRP.AddressFamily? = nil) {
        self.addressFamily = addressFamily
    }

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let versionType = try reader.readUInt8()
        let version = versionType >> 4
        let virtualRouterID = try reader.readUInt8()
        let priority = try reader.readUInt8()
        let addressCount = Int(try reader.readUInt8())

        let advertisementInterval: UInt16
        if version >= 3 {
            // v3: 4 bits reserved, 12 bits max-advertisement-interval.
            advertisementInterval = try reader.readUInt16() & 0x0FFF
        } else {
            // v2: auth type byte, then a 1-byte interval.
            try reader.skip(1)
            advertisementInterval = UInt16(try reader.readUInt8())
        }
        let checksum = try reader.readUInt16()

        let family: VRRP.AddressFamily
        if version < 3 {
            family = .ipv4
        } else if let addressFamily {
            family = addressFamily
        } else {
            family = Self.inferredFamily(addressCount: addressCount, addressBytes: reader.remaining)
        }

        var addresses: [IPv4Address] = []
        var ipv6Addresses: [IPv6Address] = []
        switch family {
        case .ipv4:
            for _ in 0..<min(addressCount, 64) {
                addresses.append(try reader.readIPv4Address())
            }
        case .ipv6:
            for _ in 0..<min(addressCount, 64) {
                ipv6Addresses.append(try reader.readIPv6Address())
            }
        }

        let layer = VRRP(
            version: version,
            type: versionType & 0x0F,
            virtualRouterID: virtualRouterID,
            priority: priority,
            advertisementInterval: advertisementInterval,
            checksum: checksum,
            addresses: addresses,
            ipv6Addresses: ipv6Addresses,
            addressFamily: family,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }

    /// IPv6 only when the bytes after the header are exactly `addressCount`
    /// sixteen-byte addresses; otherwise IPv4.
    static func inferredFamily(addressCount: Int, addressBytes: Int) -> VRRP.AddressFamily {
        addressCount > 0 && addressBytes == addressCount * 16 ? .ipv6 : .ipv4
    }
}

// MARK: - Checksum

extension VRRP {
    /// The bytes the checksum covers. Version 3: the message from the version
    /// field through the last address (RFC 9568 §5.2.8). Version 2: the whole
    /// message, authentication data included (RFC 3768 §5.3.8).
    private var checksummedBytes: Data {
        guard version >= 3 else { return bytes }
        let addressBytes = addressFamily == .ipv6 ? ipv6Addresses.count * 16 : addresses.count * 4
        return bytes.headSlice(8 + addressBytes)
    }

    /// Whether the checksum is correct when computed over the VRRP message
    /// alone, with no pseudo-header.
    ///
    /// This is the rule for version 2 (RFC 3768) and for version 3 carried
    /// over IPv4 (RFC 9568 §5.2.8). For version 3 over IPv6 use
    /// ``isChecksumValid(source:destination:)``. Always `false` for a crafted
    /// layer, which has no bytes to check.
    public var isChecksumValid: Bool {
        guard !bytes.isEmpty else { return false }
        var accumulator = InternetChecksumAccumulator()
        accumulator.update(checksummedBytes)
        return accumulator.finalize() == 0
    }

    /// Whether the checksum is correct for a version 3 message carried over
    /// IPv6: the message plus the IPv6 pseudo-header (RFC 8200 §8.1) with
    /// next header 112, as RFC 9568 §5.2.8 requires.
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        guard !bytes.isEmpty else { return false }
        let covered = checksummedBytes
        var accumulator = InternetChecksumAccumulator()
        accumulator.updateIPv6PseudoHeader(
            source: source, destination: destination,
            protocolNumber: IPProtocol.vrrp.rawValue, transportLength: covered.count)
        accumulator.update(covered)
        return accumulator.finalize() == 0
    }

    /// Whether the checksum is correct under the pre-RFC 9568 reading of
    /// version 3 over IPv4, which adds an IPv4 pseudo-header (addresses,
    /// protocol 112, message length).
    ///
    /// RFC 5798 gave one checksum rule for both address families and cited
    /// only the IPv6 pseudo-header. RFC 9568 clarified that IPv4 uses none,
    /// but some implementations had already shipped with an IPv4 pseudo-header
    /// (keepalived includes one by default and documents `v3_checksum_as_v2`
    /// to turn it off). Use this to recognize such messages instead of
    /// reporting them as corrupt; ``isChecksumValid`` is the standard rule.
    public func isChecksumValidWithIPv4PseudoHeader(
        source: IPv4Address, destination: IPv4Address
    ) -> Bool {
        guard !bytes.isEmpty else { return false }
        let covered = checksummedBytes
        var accumulator = InternetChecksumAccumulator()
        accumulator.updateIPv4PseudoHeader(
            source: source, destination: destination,
            protocolNumber: IPProtocol.vrrp.rawValue, transportLength: covered.count)
        accumulator.update(covered)
        return accumulator.finalize() == 0
    }

    /// What ``Packet/isTransportChecksumValid`` and
    /// ``DecodedStack/isTransportChecksumValid`` report for a message carried
    /// over IPv4: the standard rule, or for version 3 the older
    /// pseudo-header reading that some implementations still send.
    func isChecksumAcceptable(source: IPv4Address, destination: IPv4Address) -> Bool {
        if isChecksumValid { return true }
        return version >= 3
            && isChecksumValidWithIPv4PseudoHeader(source: source, destination: destination)
    }
}

// MARK: - Serialization

extension VRRP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // A decoded message replays its bytes (v2 authentication included); with
            // checksums on, only the checksum is recomputed over them.
            var out = Data(layerContents)
            if options.computeChecksums, out.count >= 8 {
                out[6] = 0
                out[7] = 0
                let covered = version >= 3 ? out.headSlice(checksummedBytes.count) : out
                let value = try checksumValue(over: covered, context: context)
                out[6] = UInt8(value >> 8)
                out[7] = UInt8(value & 0xFF)
            }
            buffer.prepend(out)
            return
        }
        let addressCount = addressFamily == .ipv6 ? ipv6Addresses.count : addresses.count
        var writer = ByteWriter(capacity: 16 + addresses.count * 4 + ipv6Addresses.count * 16)
        writer.writeUInt8(((version & 0x0F) << 4) | (type & 0x0F))
        writer.writeUInt8(virtualRouterID)
        writer.writeUInt8(priority)
        writer.writeUInt8(UInt8(min(addressCount, 255)))
        if version >= 3 {
            writer.writeUInt16(advertisementInterval & 0x0FFF)
        } else {
            writer.writeUInt8(0)  // auth type
            writer.writeUInt8(UInt8(truncatingIfNeeded: advertisementInterval))
        }
        writer.writeUInt16(0)  // checksum placeholder
        switch addressFamily {
        case .ipv4:
            for address in addresses { writer.writeUInt32(address.rawValue) }
        case .ipv6:
            for address in ipv6Addresses {
                writer.writeUInt64(address.high)
                writer.writeUInt64(address.low)
            }
        }
        if version < 3 { writer.writeUInt64(0) }  // v2 8-byte auth data
        var out = writer.data
        let cksum = options.computeChecksums ? try checksumValue(over: out, context: context) : checksum
        out[out.startIndex + 6] = UInt8(cksum >> 8)
        out[out.startIndex + 7] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }

    /// The checksum over `message` (checksum field zeroed). Version 3 under
    /// an IPv6 header adds the IPv6 pseudo-header; everything else covers the
    /// message alone (RFC 3768 §5.3.8, RFC 9568 §5.2.8).
    private func checksumValue(over message: Data, context: SerializationContext) throws -> UInt16 {
        var accumulator = InternetChecksumAccumulator()
        let overIPv6: Bool
        switch context.pseudoHeader {
        case .ipv6?: overIPv6 = true
        case .ipv4?: overIPv6 = false
        case nil: overIPv6 = addressFamily == .ipv6
        }
        if version >= 3, overIPv6 {
            guard let pseudo = context.pseudoHeader, pseudo.isIPv6 else {
                // IPv6 addresses but no enclosing IPv6 layer to take the
                // pseudo-header from.
                throw SerializationError.missingNetworkLayerForChecksum
            }
            pseudo.accumulate(
                into: &accumulator, protocolNumber: IPProtocol.vrrp.rawValue,
                transportLength: message.count)
        }
        accumulator.update(message)
        return accumulator.finalize()
    }
}
