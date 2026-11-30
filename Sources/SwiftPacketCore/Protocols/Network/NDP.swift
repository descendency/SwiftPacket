import Foundation

// Neighbor Discovery (RFC 4861) and Multicast Listener Discovery
// (RFC 2710 / RFC 3810) ride inside ICMPv6. Rather than mint a layer per
// message type, these are exposed as structured accessors on ``ICMPv6`` —
// matching how ``ICMPv4`` surfaces echo and quoted-packet detail.

/// One Neighbor Discovery option (RFC 4861 §4.6): a type/length-prefixed TLV
/// whose length counts 8-byte units, including the 2-byte header.
public struct NDPOption: Sendable, Hashable {
    public let type: UInt8
    /// The option value (the bytes after the 2-byte type/length header).
    public let value: Data

    /// Source (type 1) or target (type 2) link-layer address, when this option
    /// carries one of Ethernet size.
    public var linkLayerAddress: MACAddress? {
        guard type == 1 || type == 2 else { return nil }
        return MACAddress(value.prefix(6))
    }

    /// The MTU value, for an MTU option (type 5).
    public var mtu: UInt32? {
        guard type == 5, value.count >= 6 else { return nil }
        var reader = ByteReader(value.dropFirst(2))  // skip the 2 reserved bytes
        return try? reader.readUInt32()
    }

    /// The decoded prefix information, for a prefix-information option (type 3).
    public var prefixInformation: NDPPrefixInformation? {
        guard type == 3 else { return nil }
        return NDPPrefixInformation(value)
    }

    /// The redirected packet bytes, for a Redirected Header option (type 4, RFC 4861 §4.6.3).
    public var redirectedHeader: Data? {
        guard type == 4, value.count > 6 else { return nil }
        // First 6 bytes of option value are reserved (bytes 2..7 of option).
        return Data(value.dropFirst(6))
    }

    /// The decoded Route Information option (type 24, RFC 4191 §2.3).
    public var routeInformation: NDPRouteInformation? {
        guard type == 24 else { return nil }
        return NDPRouteInformation(value)
    }

    /// The decoded Recursive DNS Server option (type 25, RFC 8106 §5.1).
    public var rdnss: NDPRDNSS? {
        guard type == 25 else { return nil }
        return NDPRDNSS(value)
    }

    /// The decoded DNS Search List option (type 31, RFC 8106 §5.2).
    public var dnssl: NDPDNSSL? {
        guard type == 31 else { return nil }
        return NDPDNSSL(value)
    }
}

/// An NDP Route Information Option (type 24, RFC 4191 §2.3).
public struct NDPRouteInformation: Sendable, Hashable {
    public let prefixLength: UInt8
    /// Route preference: `+1` (high), `0` (medium), `-1` (low).
    public let preference: Int8
    public let routeLifetime: UInt32
    /// Zero-padded 128-bit route prefix.
    public let prefix: IPv6Address

    init?(_ value: Data) {
        var reader = ByteReader(value)
        guard let prefixLength = try? reader.readUInt8(),
            prefixLength <= 128,
            let flags = try? reader.readUInt8(),
            let lifetime = try? reader.readUInt32()
        else { return nil }
        let prfBits = (flags >> 3) & 0x03
        let pref: Int8
        switch prfBits {
        case 0b01: pref = 1   // High
        case 0b00: pref = 0   // Medium
        case 0b11: pref = -1  // Low
        default: pref = 0     // Reserved (0b10)
        }
        // Prefix bytes occupy 0, 8, or 16 bytes depending on option length.
        let rawPrefix = reader.readRemaining()
        var padded = [UInt8](repeating: 0, count: 16)
        for (i, byte) in rawPrefix.prefix(16).enumerated() {
            padded[i] = byte
        }
        guard let addr = IPv6Address(padded) else { return nil }
        self.prefixLength = prefixLength
        self.preference = pref
        self.routeLifetime = lifetime
        self.prefix = addr
    }
}

/// An NDP Recursive DNS Server (RDNSS) Option (type 25, RFC 8106 §5.1).
public struct NDPRDNSS: Sendable, Hashable {
    public let lifetime: UInt32
    public let servers: [IPv6Address]

    init?(_ value: Data) {
        // value layout: reserved(2) + lifetime(4) + 1..N IPv6 addresses (16 bytes each)
        var reader = ByteReader(value)
        guard (try? reader.skip(2)) != nil,
            let lifetime = try? reader.readUInt32(),
            reader.remaining >= 16
        else { return nil }
        var servers: [IPv6Address] = []
        while reader.remaining >= 16 {
            guard let addr = try? reader.readIPv6Address() else { break }
            servers.append(addr)
        }
        guard !servers.isEmpty else { return nil }
        self.lifetime = lifetime
        self.servers = servers
    }
}

/// An NDP DNS Search List (DNSSL) Option (type 31, RFC 8106 §5.2).
public struct NDPDNSSL: Sendable, Hashable {
    public let lifetime: UInt32
    /// Decoded domain search suffixes (e.g. `["example.com", "corp.local"]`).
    public let domains: [String]

    init?(_ value: Data) {
        // value layout: reserved(2) + lifetime(4) + RFC 1035 label-encoded domains + 0-padding
        var reader = ByteReader(value)
        guard (try? reader.skip(2)) != nil,
            let lifetime = try? reader.readUInt32()
        else { return nil }
        var domains: [String] = []
        while !reader.isAtEnd {
            var labels: [String] = []
            var sawEnd = false
            while !reader.isAtEnd {
                guard let len = try? reader.readUInt8() else { break }
                if len == 0 {
                    sawEnd = true
                    break
                }
                // Compression pointers (top 2 bits set) are forbidden in DNSSL.
                guard (len & 0xC0) == 0,
                    let labelBytes = try? reader.readBytes(Int(len))
                else {
                    sawEnd = false
                    break
                }
                labels.append(String(decoding: labelBytes, as: UTF8.self))
            }
            if !labels.isEmpty && sawEnd {
                domains.append(labels.joined(separator: "."))
            } else if labels.isEmpty && sawEnd {
                // Zero-byte padding at end of option.
                continue
            } else {
                break
            }
        }
        self.lifetime = lifetime
        self.domains = domains
    }
}

/// The prefix-information option of a Router Advertisement (RFC 4861 §4.6.2).
public struct NDPPrefixInformation: Sendable, Hashable {
    public let prefixLength: UInt8
    public let onLink: Bool
    public let autonomous: Bool
    public let validLifetime: UInt32
    public let preferredLifetime: UInt32
    public let prefix: IPv6Address

    init?(_ value: Data) {
        var reader = ByteReader(value)
        guard let prefixLength = try? reader.readUInt8(),
            let flags = try? reader.readUInt8(),
            let valid = try? reader.readUInt32(),
            let preferred = try? reader.readUInt32(),
            (try? reader.skip(4)) != nil,  // reserved2
            let prefix = try? reader.readIPv6Address()
        else { return nil }
        self.prefixLength = prefixLength
        self.onLink = flags & 0x80 != 0
        self.autonomous = flags & 0x40 != 0
        self.validLifetime = valid
        self.preferredLifetime = preferred
        self.prefix = prefix
    }
}

/// A Router Advertisement (ICMPv6 type 134).
public struct NDPRouterAdvertisement: Sendable {
    public let hopLimit: UInt8
    public let managedAddressConfig: Bool
    public let otherConfig: Bool
    public let routerLifetime: UInt16
    public let reachableTime: UInt32
    public let retransTimer: UInt32
    public let options: [NDPOption]

    /// The advertised on-link/autoconf prefixes.
    public var prefixes: [NDPPrefixInformation] {
        options.compactMap(\.prefixInformation)
    }
    /// The advertised link MTU, if an MTU option is present.
    public var mtu: UInt32? { options.compactMap(\.mtu).first }
    /// The router's link-layer (MAC) address, if advertised.
    public var sourceLinkLayerAddress: MACAddress? {
        options.first { $0.type == 1 }?.linkLayerAddress
    }
    /// Route Information options (type 24, RFC 4191).
    public var routes: [NDPRouteInformation] {
        options.compactMap(\.routeInformation)
    }
    /// Recursive DNS Server options (type 25, RFC 8106).
    public var rdnss: [NDPRDNSS] {
        options.compactMap(\.rdnss)
    }
    /// DNS Search List options (type 31, RFC 8106).
    public var dnssl: [NDPDNSSL] {
        options.compactMap(\.dnssl)
    }
}

/// An NDP Redirect message (ICMPv6 type 137, RFC 4861 §4.5).
public struct NDPRedirect: Sendable {
    /// Better first-hop target address on the link.
    public let targetAddress: IPv6Address
    /// Original destination address being redirected.
    public let destinationAddress: IPv6Address
    public let options: [NDPOption]

    /// Target link-layer address (option type 2), if present.
    public var targetLinkLayerAddress: MACAddress? {
        options.first { $0.type == 2 }?.linkLayerAddress
    }
    /// Redirected original packet bytes (option type 4), if present.
    public var redirectedHeader: Data? {
        options.compactMap(\.redirectedHeader).first
    }
}

/// A Neighbor Solicitation (type 135) or Advertisement (type 136).
public struct NDPNeighborMessage: Sendable {
    public let isAdvertisement: Bool
    /// Advertisement flags (meaningless for solicitations).
    public let router: Bool
    public let solicited: Bool
    public let override: Bool
    /// The target address being resolved or advertised.
    public let targetAddress: IPv6Address
    public let options: [NDPOption]

    /// The target's link-layer address (target option for advertisements,
    /// source option for solicitations), if present.
    public var linkLayerAddress: MACAddress? {
        let wanted: UInt8 = isAdvertisement ? 2 : 1
        return options.first { $0.type == wanted }?.linkLayerAddress
    }
}

extension ICMPv6 {
    /// Whether this is a Neighbor Discovery message (types 133–137).
    public var isNeighborDiscovery: Bool { (133...137).contains(type) }

    /// The Neighbor Discovery options carried after the message's fixed fields,
    /// for any NDP message type.
    public var ndpOptions: [NDPOption] {
        guard isNeighborDiscovery else { return [] }
        // The fixed body length before options differs per type.
        let fixed: Int
        switch type {
        case 133: fixed = 4  // Router Solicitation: reserved
        case 134: fixed = 12  // Router Advertisement
        case 135: fixed = 20  // Neighbor Solicitation: reserved + target
        case 136: fixed = 20  // Neighbor Advertisement: flags + target
        case 137: fixed = 36  // Redirect: reserved + target + destination
        default: return []
        }
        guard payload.count > fixed else { return [] }
        return Self.parseNDPOptions(payload.dropFirst(fixed))
    }

    /// The decoded Router Advertisement, if this is one (type 134).
    public var routerAdvertisement: NDPRouterAdvertisement? {
        guard type == 134 else { return nil }
        var reader = ByteReader(payload)
        guard let hopLimit = try? reader.readUInt8(),
            let flags = try? reader.readUInt8(),
            let lifetime = try? reader.readUInt16(),
            let reachable = try? reader.readUInt32(),
            let retrans = try? reader.readUInt32()
        else { return nil }
        return NDPRouterAdvertisement(
            hopLimit: hopLimit,
            managedAddressConfig: flags & 0x80 != 0,
            otherConfig: flags & 0x40 != 0,
            routerLifetime: lifetime,
            reachableTime: reachable,
            retransTimer: retrans,
            options: ndpOptions)
    }

    /// The decoded Neighbor Solicitation, if this is one (type 135).
    public var neighborSolicitation: NDPNeighborMessage? {
        neighborMessage(advertisement: false, type: 135)
    }

    /// The decoded Neighbor Advertisement, if this is one (type 136).
    public var neighborAdvertisement: NDPNeighborMessage? {
        neighborMessage(advertisement: true, type: 136)
    }

    /// The decoded NDP Redirect message, if this is one (type 137, RFC 4861 §4.5).
    public var redirect: NDPRedirect? {
        guard type == 137 else { return nil }
        var reader = ByteReader(payload)
        guard (try? reader.skip(4)) != nil,  // reserved
            let target = try? reader.readIPv6Address(),
            let destination = try? reader.readIPv6Address()
        else { return nil }
        return NDPRedirect(
            targetAddress: target,
            destinationAddress: destination,
            options: ndpOptions)
    }

    private func neighborMessage(advertisement: Bool, type expected: UInt8) -> NDPNeighborMessage? {
        guard type == expected else { return nil }
        var reader = ByteReader(payload)
        guard let flags = try? reader.readUInt32(),
            let target = try? reader.readIPv6Address()
        else { return nil }
        return NDPNeighborMessage(
            isAdvertisement: advertisement,
            router: flags & 0x8000_0000 != 0,
            solicited: flags & 0x4000_0000 != 0,
            override: flags & 0x2000_0000 != 0,
            targetAddress: target,
            options: ndpOptions)
    }

    static func parseNDPOptions(_ data: Data) -> [NDPOption] {
        var options: [NDPOption] = []
        var reader = ByteReader(data)
        while reader.remaining >= 2 {
            guard let type = try? reader.readUInt8(), let units = try? reader.readUInt8(),
                units > 0
            else { break }
            let valueLength = Int(units) * 8 - 2
            guard let value = try? reader.readBytes(valueLength) else { break }
            options.append(NDPOption(type: type, value: value))
        }
        return options
    }
}
