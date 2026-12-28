import Foundation

/// One LLDP TLV, raw.
public struct LLDPTLV: Sendable, Hashable {
    public let type: UInt8
    public let value: Data
}

/// LLDP System Capabilities (TLV 7, IEEE 802.1AB §8.5.8).
public struct LLDPSystemCapabilities: Sendable, Hashable {
    /// Bitmask of capabilities supported by the system.
    public let supported: UInt16
    /// Bitmask of capabilities currently enabled on the system.
    public let enabled: UInt16

    public var supportedNames: [String] { Self.names(for: supported) }
    public var enabledNames: [String] { Self.names(for: enabled) }

    private static func names(for mask: UInt16) -> [String] {
        let map: [(UInt16, String)] = [
            (1 << 0, "Other"),
            (1 << 1, "Repeater"),
            (1 << 2, "Bridge"),
            (1 << 3, "WLAN-AP"),
            (1 << 4, "Router"),
            (1 << 5, "Telephone"),
            (1 << 6, "DOCSIS"),
            (1 << 7, "Station"),
            (1 << 8, "C-VLAN"),
            (1 << 9, "S-VLAN"),
            (1 << 10, "TPMR"),
        ]
        return map.compactMap { (mask & $0.0) != 0 ? $0.1 : nil }
    }
}

/// LLDP Management Address (TLV 8, IEEE 802.1AB §8.5.9).
public struct LLDPManagementAddress: Sendable, Hashable {
    /// IANA Address Family Number (1 = IPv4, 2 = IPv6, 6 = 802 MAC).
    public let addressSubtype: UInt8
    public let addressBytes: Data
    public let interfaceNumberingSubtype: UInt8
    public let interfaceNumber: UInt32
    /// Optional raw SNMP OID bytes (if `oidLength > 0`).
    public let oidBytes: Data?

    public var ipv4Address: IPv4Address? {
        addressSubtype == 1 ? IPv4Address(addressBytes) : nil
    }
    public var ipv6Address: IPv6Address? {
        addressSubtype == 2 ? IPv6Address(addressBytes) : nil
    }
    public var macAddress: MACAddress? {
        addressSubtype == 6 ? MACAddress(addressBytes) : nil
    }
}

/// LLDP Organizationally Specific TLV (TLV 127, IEEE 802.1AB §8.6).
public struct LLDPOrganizationTLV: Sendable, Hashable {
    /// 24-bit IEEE OUI (e.g. `0x0080C2` = IEEE 802.1, `0x00120F` = IEEE 802.3, `0x0012BB` = TIA LLDP-MED).
    public let oui: UInt32
    /// Organization-defined subtype byte.
    public let subtype: UInt8
    /// Organization-specific information string bytes.
    public let info: Data
}

/// Typed representation of an LLDP TLV (IEEE 802.1AB).
public enum LLDPTypedTLV: Sendable, Hashable {
    case chassisID(subtype: UInt8, value: String)
    case portID(subtype: UInt8, value: String)
    case ttl(UInt16)
    case portDescription(String)
    case systemName(String)
    case systemDescription(String)
    case systemCapabilities(LLDPSystemCapabilities)
    case managementAddress(LLDPManagementAddress)
    case organizationSpecific(LLDPOrganizationTLV)
    case unknown(type: UInt8, value: Data)
}

/// An LLDP frame (IEEE 802.1AB): the raw TLV list plus typed models for
/// standard and organization-specific TLVs.
public struct LLDP: Layer {
    public static let layerType = LayerType.lldp

    /// All TLVs in order, ending before (not including) the end-of-LLDPDU TLV.
    public let tlvs: [LLDPTLV]

    /// Chassis identifier subtype (TLV 1 byte 0), if present.
    public let chassisIDSubtype: UInt8?
    /// Chassis identifier (TLV 1), rendered per its subtype — MAC addresses as
    /// `aa:bb:…`, everything else as UTF-8 text.
    public let chassisID: String?
    /// Port identifier subtype (TLV 2 byte 0), if present.
    public let portIDSubtype: UInt8?
    /// Port identifier (TLV 2), rendered like ``chassisID``.
    public let portID: String?
    /// Time-to-live seconds (TLV 3).
    public let ttl: UInt16?
    public let portDescription: String?
    public let systemName: String?
    public let systemDescription: String?
    /// System capabilities (TLV 7), if advertised.
    public let systemCapabilities: LLDPSystemCapabilities?
    /// Management addresses (TLV 8, zero or more).
    public let managementAddresses: [LLDPManagementAddress]
    /// Organizationally specific TLVs (TLV 127, zero or more).
    public let organizationTLVs: [LLDPOrganizationTLV]
    /// All TLVs decoded into typed enum cases in wire order.
    public let typedTLVs: [LLDPTypedTLV]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

/// Decodes LLDP TLVs (2-byte header: 7-bit type, 9-bit length).
public struct LLDPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        var tlvs: [LLDPTLV] = []
        var typedTLVs: [LLDPTypedTLV] = []
        var chassisIDSubtype: UInt8?
        var chassisID: String?
        var portIDSubtype: UInt8?
        var portID: String?
        var ttl: UInt16?
        var portDescription: String?
        var systemName: String?
        var systemDescription: String?
        var systemCapabilities: LLDPSystemCapabilities?
        var managementAddresses: [LLDPManagementAddress] = []
        var organizationTLVs: [LLDPOrganizationTLV] = []

        while reader.remaining >= 2 {
            let header = try reader.readUInt16()
            let type = UInt8(header >> 9)
            let length = Int(header & 0x01FF)
            if type == 0 { break }  // end of LLDPDU
            let value = try reader.readBytes(length)
            tlvs.append(LLDPTLV(type: type, value: value))

            switch type {
            case 1:
                if let sub = value.first, let id = Self.identifier(value, macSubtype: 4) {
                    chassisIDSubtype = sub
                    chassisID = id
                    typedTLVs.append(.chassisID(subtype: sub, value: id))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            case 2:
                if let sub = value.first, let id = Self.identifier(value, macSubtype: 3) {
                    portIDSubtype = sub
                    portID = id
                    typedTLVs.append(.portID(subtype: sub, value: id))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            case 3:
                var field = ByteReader(value)
                if let parsedTTL = try? field.readUInt16() {
                    ttl = parsedTTL
                    typedTLVs.append(.ttl(parsedTTL))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            case 4:
                let text = String(decoding: value, as: UTF8.self)
                portDescription = text
                typedTLVs.append(.portDescription(text))
            case 5:
                let text = String(decoding: value, as: UTF8.self)
                systemName = text
                typedTLVs.append(.systemName(text))
            case 6:
                let text = String(decoding: value, as: UTF8.self)
                systemDescription = text
                typedTLVs.append(.systemDescription(text))
            case 7:
                if let caps = Self.parseSystemCapabilities(value) {
                    systemCapabilities = caps
                    typedTLVs.append(.systemCapabilities(caps))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            case 8:
                if let mgmt = Self.parseManagementAddress(value) {
                    managementAddresses.append(mgmt)
                    typedTLVs.append(.managementAddress(mgmt))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            case 127:
                if let org = Self.parseOrganizationTLV(value) {
                    organizationTLVs.append(org)
                    typedTLVs.append(.organizationSpecific(org))
                } else {
                    typedTLVs.append(.unknown(type: type, value: value))
                }
            default:
                typedTLVs.append(.unknown(type: type, value: value))
            }
        }
        guard !tlvs.isEmpty else {
            throw DecodingError.malformed("LLDP frame with no TLVs")
        }

        let layer = LLDP(
            tlvs: tlvs,
            chassisIDSubtype: chassisIDSubtype,
            chassisID: chassisID,
            portIDSubtype: portIDSubtype,
            portID: portID,
            ttl: ttl,
            portDescription: portDescription,
            systemName: systemName,
            systemDescription: systemDescription,
            systemCapabilities: systemCapabilities,
            managementAddresses: managementAddresses,
            organizationTLVs: organizationTLVs,
            typedTLVs: typedTLVs,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }

    private static func parseSystemCapabilities(_ value: Data) -> LLDPSystemCapabilities? {
        var reader = ByteReader(value)
        guard let supported = try? reader.readUInt16(),
            let enabled = try? reader.readUInt16()
        else { return nil }
        return LLDPSystemCapabilities(supported: supported, enabled: enabled)
    }

    private static func parseManagementAddress(_ value: Data) -> LLDPManagementAddress? {
        var reader = ByteReader(value)
        guard let addrStringLen = try? reader.readUInt8(), addrStringLen >= 2,
            let subtype = try? reader.readUInt8(),
            let addrBytes = try? reader.readBytes(Int(addrStringLen) - 1),
            let ifSubtype = try? reader.readUInt8(),
            let ifNumber = try? reader.readUInt32()
        else { return nil }
        var oidBytes: Data?
        if let oidLen = try? reader.readUInt8(), oidLen > 0,
            let oid = try? reader.readBytes(Int(oidLen))
        {
            oidBytes = Data(oid)
        }
        return LLDPManagementAddress(
            addressSubtype: subtype,
            addressBytes: Data(addrBytes),
            interfaceNumberingSubtype: ifSubtype,
            interfaceNumber: ifNumber,
            oidBytes: oidBytes)
    }

    private static func parseOrganizationTLV(_ value: Data) -> LLDPOrganizationTLV? {
        var reader = ByteReader(value)
        guard let oui = try? reader.readUInt24(),
            let subtype = try? reader.readUInt8()
        else { return nil }
        return LLDPOrganizationTLV(oui: oui, subtype: subtype, info: reader.readRemaining())
    }

    /// Chassis/port id TLVs: subtype byte, then a value whose rendering
    /// depends on it. `macSubtype` (4 for a chassis, 3 for a port) is a MAC
    /// address; the rest are effectively text.
    private static func identifier(_ value: Data, macSubtype: UInt8) -> String? {
        guard let subtype = value.first else { return nil }
        let body = value.dropFirst()
        if subtype == macSubtype, let mac = MACAddress(body) {
            return mac.description
        }
        return String(decoding: body, as: UTF8.self)
    }
}

// MARK: - Serialization

extension LLDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
