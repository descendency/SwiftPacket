import Foundation

// MARK: - Contents of BGP messages

/// An address family with its subsequent one, such as IPv4 unicast.
public struct BGPFamily: Hashable, Sendable, CustomStringConvertible {
    public let afi: UInt16
    public let safi: UInt8
    public init(afi: UInt16, safi: UInt8) {
        self.afi = afi
        self.safi = safi
    }
    public static let ipv4Unicast = BGPFamily(afi: 1, safi: 1)
    public static let ipv6Unicast = BGPFamily(afi: 2, safi: 1)
    public static let evpn = BGPFamily(afi: 25, safi: 70)

    public var description: String {
        let afis: [UInt16: String] = [1: "IPv4", 2: "IPv6", 25: "L2VPN", 16388: "BGP-LS"]
        let safis: [UInt8: String] = [
            1: "unicast", 2: "multicast", 4: "labeled unicast", 65: "VPLS", 70: "EVPN", 71: "link-state",
            73: "SR policy", 128: "VPN", 132: "route target", 133: "flow specification",
            134: "VPN flow specification",
        ]
        return "\(afis[afi] ?? "AFI-\(afi)") \(safis[safi] ?? "SAFI-\(safi)")"
    }

    init(_ reader: inout ByteReader, reserved: Bool = false) throws {
        afi = try reader.readUInt16()
        if reserved { try reader.skip(1) }
        safi = try reader.readUInt8()
    }
}

/// What two peers agreed on, without which an UPDATE is ambiguous.
public struct BGPSessionOptions: Hashable, Sendable {
    /// Whether AS numbers in AS_PATH and AGGREGATOR have four bytes (RFC 6793).
    public var fourOctetAS: Bool
    /// Families whose routes have a path identifier in front (RFC 7911).
    public var addPathFamilies: Set<BGPFamily>

    public init(fourOctetAS: Bool = true, addPathFamilies: Set<BGPFamily> = []) {
        self.fourOctetAS = fourOctetAS
        self.addPathFamilies = addPathFamilies
    }

    /// The options for the messages that go from the sender of `sender` to that of `receiver`.
    public init(sender: BGPOpen, receiver: BGPOpen) {
        fourOctetAS = sender.has(65) && receiver.has(65)
        func modes(_ open: BGPOpen) -> [BGPFamily: UInt8] {
            var result: [BGPFamily: UInt8] = [:]
            for case .addPath(let list) in open.capabilities.map(\.value) {
                for item in list { result[item.family] = item.mode }
            }
            return result
        }
        let receives = modes(receiver)
        addPathFamilies = Set(
            modes(sender).filter { $0.value & 2 != 0 && (receives[$0.key] ?? 0) & 1 != 0 }.keys)
    }
}

/// The body of an OPEN message.
public struct BGPOpen: Hashable, Sendable {
    public let version: UInt8
    /// The two-byte field, which is 23456 for a larger number.
    public let shortAS: UInt16
    /// Seconds. Zero turns the timers off.
    public let holdTime: UInt16
    public let identifier: IPv4Address
    public let capabilities: [BGPCapability]
    /// Types of optional parameters other than capabilities.
    public let otherParameterTypes: [UInt8]

    /// The AS number, from the four-octet capability if there is one.
    public var autonomousSystem: UInt32 {
        for case .fourOctetAS(let number) in capabilities.map(\.value) { return number }
        return UInt32(shortAS)
    }
    public func has(_ capability: UInt8) -> Bool { capabilities.contains { $0.code == capability } }
}

/// An optional ability that an OPEN message announces (RFC 5492).
public struct BGPCapability: Hashable, Sendable {
    public enum Value: Hashable, Sendable {
        case multiprotocol(BGPFamily)
        case extendedNextHop([ExtendedNextHop])
        case outboundRouteFilter([OutboundFilter])
        /// 0 provider, 1 route server, 2 its client, 3 customer, 4 peer (RFC 9234).
        case role(UInt8)
        case gracefulRestart(GracefulRestart)
        case fourOctetAS(UInt32)
        /// 1 receives, 2 sends and 3 does both.
        case addPath([AddPath])
        case longLivedRestart([LongLivedRestart])
        case hostName(host: String, domain: String)
        /// A capability without a value, an unknown one, or one that breaks its format.
        case other
    }
    public struct ExtendedNextHop: Hashable, Sendable {
        public let family: BGPFamily
        public let nextHopAFI: UInt16
    }
    public struct OutboundFilter: Hashable, Sendable {
        public let family: BGPFamily
        /// Filter types with the direction: 1 receives, 2 sends, 3 both.
        public let types: [UInt8: UInt8]
    }
    public struct GracefulRestart: Hashable, Sendable {
        public let isRestarting: Bool
        public let seconds: UInt16
        /// Families, and whether their forwarding went on during the restart.
        public let families: [BGPFamily: Bool]
    }
    public struct AddPath: Hashable, Sendable {
        public let family: BGPFamily
        public let mode: UInt8
    }
    public struct LongLivedRestart: Hashable, Sendable {
        public let family: BGPFamily
        public let forwardingPreserved: Bool
        public let staleSeconds: UInt32
    }

    public let code: UInt8
    public let bytes: Data
    public let value: Value

    /// The name that IANA registers, for a known capability.
    public var name: String? {
        [
            1: "Multiprotocol Extensions", 2: "Route Refresh", 3: "Outbound Route Filtering",
            5: "Extended Next Hop Encoding", 6: "Extended Message", 7: "BGPsec", 9: "BGP Role",
            64: "Graceful Restart", 65: "Four-Octet AS", 69: "ADD-PATH", 70: "Enhanced Route Refresh",
            71: "Long-Lived Graceful Restart", 73: "FQDN",
        ][code]
    }

    init(code: UInt8, bytes: Data) {
        self.code = code
        self.bytes = bytes
        value = (try? Self.value(code, bytes)) ?? .other
    }

    private static func value(_ code: UInt8, _ bytes: Data) throws -> Value {
        var reader = ByteReader(bytes)
        func list<T>(_ next: (inout ByteReader) throws -> T) throws -> [T] {
            var result: [T] = []
            while !reader.isAtEnd { result.append(try next(&reader)) }
            return result
        }
        switch code {
        case 1: return .multiprotocol(try BGPFamily(&reader, reserved: true))
        case 3:
            return .outboundRouteFilter(
                try list { reader in
                    let family = try BGPFamily(&reader, reserved: true)
                    var types: [UInt8: UInt8] = [:]
                    for _ in 0..<(try reader.readUInt8()) { types[try reader.readUInt8()] = try reader.readUInt8() }
                    return OutboundFilter(family: family, types: types)
                })
        case 5:
            return .extendedNextHop(
                try list { reader in
                    let (afi, safi) = (try reader.readUInt16(), try reader.readUInt16())
                    return ExtendedNextHop(
                        family: BGPFamily(afi: afi, safi: UInt8(truncatingIfNeeded: safi)),
                        nextHopAFI: try reader.readUInt16())
                })
        case 9: return .role(try reader.readUInt8())
        case 64:
            let head = try reader.readUInt16()
            var families: [BGPFamily: Bool] = [:]
            while !reader.isAtEnd { families[try BGPFamily(&reader)] = try reader.readUInt8() & 0x80 != 0 }
            return .gracefulRestart(
                GracefulRestart(isRestarting: head & 0x8000 != 0, seconds: head & 0x0FFF, families: families))
        case 65: return .fourOctetAS(try reader.readUInt32())
        case 69:
            return .addPath(try list { AddPath(family: try BGPFamily(&$0), mode: try $0.readUInt8()) })
        case 71:
            return .longLivedRestart(
                try list {
                    LongLivedRestart(
                        family: try BGPFamily(&$0), forwardingPreserved: try $0.readUInt8() & 0x80 != 0,
                        staleSeconds: try $0.readUInt24())
                })
        case 73:
            func text() throws -> String {
                String(decoding: try reader.readBytes(Int(try reader.readUInt8())), as: UTF8.self)
            }
            return .hostName(host: try text(), domain: try text())
        default: return .other
        }
    }
}

/// The addresses that begin with the same bits.
public struct BGPPrefix: Hashable, Sendable, CustomStringConvertible {
    public let length: UInt8
    /// The bytes that hold the first `length` bits.
    public let bytes: Data
    public let isIPv6: Bool
    /// Tells several paths to the same prefix apart (RFC 7911).
    public let pathID: UInt32?

    public var description: String {
        let full = bytes + Data(repeating: 0, count: (isIPv6 ? 16 : 4) - bytes.count)
        let address = isIPv6 ? IPv6Address(full)?.description : IPv4Address(full)?.description
        return "\(address ?? "")/\(length)"
    }

    init(_ reader: inout ByteReader, bits: Int, isIPv6: Bool, pathID: UInt32? = nil) throws {
        guard bits >= 0, bits <= (isIPv6 ? 128 : 32) else {
            throw DecodingError.invalidValue(field: "BGP prefix length", value: UInt64(max(0, bits)))
        }
        length = UInt8(bits)
        bytes = try reader.readBytes((bits + 7) / 8)
        self.isIPv6 = isIPv6
        self.pathID = pathID
    }
}

/// Eight bytes that keep the routes of customers apart (RFC 4364 §4.2).
public struct BGPRouteDistinguisher: Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt64
    public var description: String {
        switch rawValue >> 48 {
        case 0: return "\(rawValue >> 32 & 0xFFFF):\(rawValue & 0xFFFF_FFFF)"
        case 1: return "\(IPv4Address(rawValue: UInt32(truncatingIfNeeded: rawValue >> 16))):\(rawValue & 0xFFFF)"
        default: return "\(rawValue >> 16 & 0xFFFF_FFFF):\(rawValue & 0xFFFF)"
        }
    }
}

/// A route of any family.
public enum BGPRoute: Hashable, Sendable {
    case prefix(BGPPrefix)
    case labeled(labels: [UInt32], BGPPrefix)
    case vpn(labels: [UInt32], BGPRouteDistinguisher, BGPPrefix)
    case evpn(BGPEVPNRoute)
    case flowSpecification([BGPFlowComponent])
    /// `nil` stands for every target.
    case routeTarget(originAS: UInt32?, target: Data)
    /// 1 node, 2 link, 3 IPv4 and 4 IPv6 topology prefix (RFC 9552).
    case linkState(type: UInt16, Data)
    /// The routes of a family that this library does not know, as one value.
    case other(Data)

    static func list(_ data: Data, _ family: BGPFamily, addPath: Bool, isWithdrawal: Bool) throws -> [BGPRoute] {
        var reader = ByteReader(data)
        var routes: [BGPRoute] = []
        let isIPv6 = family.afi == 2
        while !reader.isAtEnd {
            let pathID = addPath ? try reader.readUInt32() : nil
            switch (family.afi, family.safi) {
            case (1...2, 1...2):
                let bits = Int(try reader.readUInt8())
                routes.append(.prefix(try BGPPrefix(&reader, bits: bits, isIPv6: isIPv6, pathID: pathID)))
            case (1...2, 4), (1...2, 128):
                var bits = Int(try reader.readUInt8())
                var labels: [UInt32] = []
                var isLast = false
                while !isLast {
                    let raw = try reader.readUInt24()
                    labels.append(raw >> 4)
                    bits -= 24
                    // A withdrawal has a fixed value without the mark of the last label.
                    isLast = raw & 1 != 0 || isWithdrawal && (raw == 0x80_0000 || raw == 0)
                }
                if family.safi == 128 {
                    let distinguisher = BGPRouteDistinguisher(rawValue: try reader.readUInt64())
                    routes.append(
                        .vpn(
                            labels: labels, distinguisher,
                            try BGPPrefix(&reader, bits: bits - 64, isIPv6: isIPv6, pathID: pathID)))
                } else {
                    routes.append(
                        .labeled(
                            labels: labels, try BGPPrefix(&reader, bits: bits, isIPv6: isIPv6, pathID: pathID)))
                }
            case (25, 70):
                let type = try reader.readUInt8()
                routes.append(.evpn(try BGPEVPNRoute(type: type, try reader.readBytes(Int(try reader.readUInt8())))))
            case (1...2, 133):
                var length = Int(try reader.readUInt8())
                if length >= 0xF0 { length = (length & 0x0F) << 8 | Int(try reader.readUInt8()) }
                routes.append(
                    .flowSpecification(
                        try BGPFlowComponent.list(try reader.readBytes(length), isIPv6: isIPv6)))
            case (1, 132):
                let bits = Int(try reader.readUInt8())
                guard bits == 0 || (32...96).contains(bits) else {
                    throw DecodingError.invalidValue(field: "route target length", value: UInt64(bits))
                }
                routes.append(
                    bits == 0
                        ? .routeTarget(originAS: nil, target: Data())
                        : .routeTarget(
                            originAS: try reader.readUInt32(), target: try reader.readBytes((bits - 32 + 7) / 8)))
            case (16388, 71):
                let type = try reader.readUInt16()
                routes.append(.linkState(type: type, try reader.readBytes(Int(try reader.readUInt16()))))
            default:
                routes.append(.other(reader.readRemaining()))
            }
        }
        return routes
    }
}

/// A route of an Ethernet VPN (RFC 7432, RFC 9136).
public struct BGPEVPNRoute: Hashable, Sendable {
    public enum Kind: Hashable, Sendable {
        case ethernetAutoDiscovery(segment: Data, tag: UInt32, label: UInt32)
        case macIPAdvertisement(segment: Data, tag: UInt32, MACAddress, ip: Data, labels: [UInt32])
        case inclusiveMulticast(tag: UInt32, originator: Data)
        case ethernetSegment(segment: Data, originator: Data)
        case ipPrefix(segment: Data, tag: UInt32, prefixLength: UInt8, prefix: Data, gateway: Data, label: UInt32)
        case other(type: UInt8, Data)
    }
    public let distinguisher: BGPRouteDistinguisher?
    public let kind: Kind

    init(type: UInt8, _ data: Data) throws {
        var reader = ByteReader(data)
        guard (1...5).contains(type) else {
            distinguisher = nil
            kind = .other(type: type, data)
            return
        }
        distinguisher = BGPRouteDistinguisher(rawValue: try reader.readUInt64())
        func address() throws -> Data { try reader.readBytes(Int(try reader.readUInt8()) / 8) }
        switch type {
        case 1:
            kind = .ethernetAutoDiscovery(
                segment: try reader.readBytes(10), tag: try reader.readUInt32(), label: try reader.readUInt24() >> 4)
        case 2:
            let (segment, tag) = (try reader.readBytes(10), try reader.readUInt32())
            guard try reader.readUInt8() == 48, let mac = MACAddress(try reader.readBytes(6)) else {
                throw DecodingError.malformed("EVPN MAC length")
            }
            let ip = try address()
            var labels: [UInt32] = []
            while !reader.isAtEnd { labels.append(try reader.readUInt24() >> 4) }
            kind = .macIPAdvertisement(segment: segment, tag: tag, mac, ip: ip, labels: labels)
        case 3: kind = .inclusiveMulticast(tag: try reader.readUInt32(), originator: try address())
        case 4: kind = .ethernetSegment(segment: try reader.readBytes(10), originator: try address())
        default:
            let (segment, tag) = (try reader.readBytes(10), try reader.readUInt32())
            let length = try reader.readUInt8()
            let size = reader.remaining == 11 ? 4 : 16
            kind = .ipPrefix(
                segment: segment, tag: tag, prefixLength: length, prefix: try reader.readBytes(size),
                gateway: try reader.readBytes(size), label: try reader.readUInt24() >> 4)
        }
    }
}

/// One condition of a flow specification (RFC 8955 §4.2).
public enum BGPFlowComponent: Hashable, Sendable {
    /// 1 destination, 2 source.
    case prefix(type: UInt8, length: UInt8, offset: UInt8, Data)
    /// 3 protocol, 4 port, 5 destination port, 6 source port, 7 ICMP type, 8 ICMP code, 9 TCP flags,
    /// 10 packet length, 11 DSCP, 12 fragment. The bits of an operator are those of the RFC.
    case match(type: UInt8, [Test])
    public struct Test: Hashable, Sendable {
        public let `operator`: UInt8
        public let value: UInt64
    }

    static func list(_ data: Data, isIPv6: Bool) throws -> [BGPFlowComponent] {
        var reader = ByteReader(data)
        var result: [BGPFlowComponent] = []
        while !reader.isAtEnd {
            let type = try reader.readUInt8()
            if type <= 2 {
                let length = try reader.readUInt8()
                let offset = isIPv6 ? try reader.readUInt8() : 0
                guard length >= offset else { throw DecodingError.malformed("flow specification prefix") }
                result.append(
                    .prefix(
                        type: type, length: length, offset: offset, try reader.readBytes((Int(length - offset) + 7) / 8)))
                continue
            }
            var tests: [Test] = []
            repeat {
                let code = try reader.readUInt8()
                let value = try reader.readBytes(1 << Int(code >> 4 & 3)).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
                tests.append(Test(operator: code, value: value))
            } while tests.last!.operator & 0x80 == 0
            result.append(.match(type: type, tests))
        }
        return result
    }
}

/// A mark on routes, written as two numbers (RFC 1997).
public struct BGPCommunity: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    /// The name of a community that every network knows.
    public var name: String? {
        [
            0xFFFF_0000: "GRACEFUL_SHUTDOWN", 0xFFFF_0001: "ACCEPT_OWN", 0xFFFF_0006: "LLGR_STALE",
            0xFFFF_0007: "NO_LLGR", 0xFFFF_029A: "BLACKHOLE", 0xFFFF_FF01: "NO_EXPORT",
            0xFFFF_FF02: "NO_ADVERTISE", 0xFFFF_FF03: "NO_EXPORT_SUBCONFED", 0xFFFF_FF04: "NOPEER",
        ][rawValue]
    }
    public var description: String { name ?? "\(rawValue >> 16):\(rawValue & 0xFFFF)" }
}

public struct BGPLargeCommunity: Hashable, Sendable, CustomStringConvertible {
    public let global, local1, local2: UInt32
    public var description: String { "\(global):\(local1):\(local2)" }
}

/// A part of an AS path.
public struct BGPPathSegment: Hashable, Sendable {
    public enum Kind: UInt8, Hashable, Sendable {
        case set = 1
        case sequence = 2
        case confederationSequence = 3
        case confederationSet = 4
    }
    public let kind: Kind
    public let numbers: [UInt32]
}

/// One path attribute of an UPDATE message.
public struct BGPPathAttribute: Hashable, Sendable {
    public enum Origin: UInt8, Hashable, Sendable {
        case igp = 0
        case egp = 1
        case incomplete = 2
    }
    public struct TLV: Hashable, Sendable {
        public let type: UInt16
        public let value: Data
    }
    public enum Value: Hashable, Sendable {
        case origin(Origin)
        case asPath([BGPPathSegment])
        case nextHop(IPv4Address)
        case multiExitDiscriminator(UInt32)
        case localPreference(UInt32)
        case atomicAggregate
        case aggregator(UInt32, IPv4Address)
        case communities([BGPCommunity])
        case originatorID(IPv4Address)
        case clusterList([IPv4Address])
        /// The next hop has 4 or 16 bytes, twice 16 with a link-local address, and 8 more
        /// before each for VPN routes.
        case reachable(BGPFamily, nextHop: Data, [BGPRoute])
        case unreachable(BGPFamily, [BGPRoute])
        case extendedCommunities([UInt64])
        case as4Path([BGPPathSegment])
        case as4Aggregator(UInt32, IPv4Address)
        case pmsiTunnel(flags: UInt8, type: UInt8, label: UInt32, identifier: Data)
        case tunnelEncapsulation([TLV])
        case accumulatedIGPMetric(UInt64)
        case linkState([TLV])
        case largeCommunities([BGPLargeCommunity])
        case onlyToCustomer(UInt32)
        case prefixSID([TLV])
        /// An unknown attribute, or one that breaks its format.
        case other
    }

    public let flags: UInt8
    public let code: UInt8
    public let bytes: Data
    public let value: Value

    public var isOptional: Bool { flags & 0x80 != 0 }
    public var isTransitive: Bool { flags & 0x40 != 0 }
    public var isPartial: Bool { flags & 0x20 != 0 }

    /// The name that IANA registers, for a known attribute.
    public var name: String? { Self.names[code] }
    private static let names: [UInt8: String] = [
        1: "ORIGIN", 2: "AS_PATH", 3: "NEXT_HOP", 4: "MULTI_EXIT_DISC", 5: "LOCAL_PREF", 6: "ATOMIC_AGGREGATE",
        7: "AGGREGATOR", 8: "COMMUNITIES", 9: "ORIGINATOR_ID", 10: "CLUSTER_LIST", 14: "MP_REACH_NLRI",
        15: "MP_UNREACH_NLRI", 16: "EXTENDED_COMMUNITIES", 17: "AS4_PATH", 18: "AS4_AGGREGATOR", 22: "PMSI_TUNNEL",
        23: "TUNNEL_ENCAPSULATION", 26: "AIGP", 29: "BGP-LS", 32: "LARGE_COMMUNITY", 33: "BGPsec_PATH",
        35: "ONLY_TO_CUSTOMER", 40: "PREFIX_SID", 128: "ATTR_SET",
    ]

    init(flags: UInt8, code: UInt8, bytes: Data, options: BGPSessionOptions) {
        self.flags = flags
        self.code = code
        self.bytes = bytes
        value = (try? Self.value(code, bytes, options)) ?? .other
    }

    private static func value(_ code: UInt8, _ bytes: Data, _ options: BGPSessionOptions) throws -> Value {
        var reader = ByteReader(bytes)
        func all<T>(_ next: (inout ByteReader) throws -> T) throws -> [T] {
            var result: [T] = []
            while !reader.isAtEnd { result.append(try next(&reader)) }
            return result
        }
        func number(_ wide: Bool, _ reader: inout ByteReader) throws -> UInt32 {
            wide ? try reader.readUInt32() : UInt32(try reader.readUInt16())
        }
        func address(_ reader: inout ByteReader) throws -> IPv4Address { IPv4Address(rawValue: try reader.readUInt32()) }
        func path(_ wide: Bool) throws -> [BGPPathSegment] {
            try all { reader in
                guard let kind = BGPPathSegment.Kind(rawValue: try reader.readUInt8()) else {
                    throw DecodingError.malformed("AS path segment")
                }
                let count = try reader.readUInt8()
                return BGPPathSegment(kind: kind, numbers: try (0..<count).map { _ in try number(wide, &reader) })
            }
        }
        func parts(shortType: Bool) throws -> [TLV] {
            try all { reader in
                let type = shortType ? UInt16(try reader.readUInt8()) : try reader.readUInt16()
                return TLV(type: type, value: try reader.readBytes(Int(try reader.readUInt16())))
            }
        }
        let value: Value
        switch code {
        case 1:
            guard let origin = Origin(rawValue: try reader.readUInt8()) else { return .other }
            value = .origin(origin)
        case 2: value = .asPath(try path(options.fourOctetAS))
        case 3: value = .nextHop(try address(&reader))
        case 4: value = .multiExitDiscriminator(try reader.readUInt32())
        case 5: value = .localPreference(try reader.readUInt32())
        case 6: value = .atomicAggregate
        case 7: value = .aggregator(try number(options.fourOctetAS, &reader), try address(&reader))
        case 8: value = .communities(try all { BGPCommunity(rawValue: try $0.readUInt32()) })
        case 9: value = .originatorID(try address(&reader))
        case 10: value = .clusterList(try all(address))
        case 14:
            let family = try BGPFamily(&reader)
            let hop = try reader.readBytes(Int(try reader.readUInt8()))
            try reader.skip(1)
            value = .reachable(
                family, nextHop: hop,
                try BGPRoute.list(
                    reader.readRemaining(), family, addPath: options.addPathFamilies.contains(family),
                    isWithdrawal: false))
        case 15:
            let family = try BGPFamily(&reader)
            value = .unreachable(
                family,
                try BGPRoute.list(
                    reader.readRemaining(), family, addPath: options.addPathFamilies.contains(family),
                    isWithdrawal: true))
        case 16: value = .extendedCommunities(try all { try $0.readUInt64() })
        case 17: value = .as4Path(try path(true))
        case 18: value = .as4Aggregator(try reader.readUInt32(), try address(&reader))
        case 22:
            value = .pmsiTunnel(
                flags: try reader.readUInt8(), type: try reader.readUInt8(), label: try reader.readUInt24() >> 4,
                identifier: reader.readRemaining())
        case 23: value = .tunnelEncapsulation(try parts(shortType: false))
        case 26:
            guard try reader.readUInt8() == 1, try reader.readUInt16() == 11 else { return .other }
            value = .accumulatedIGPMetric(try reader.readUInt64())
        case 29: value = .linkState(try parts(shortType: false))
        case 32:
            value = .largeCommunities(
                try all {
                    BGPLargeCommunity(
                        global: try $0.readUInt32(), local1: try $0.readUInt32(), local2: try $0.readUInt32())
                })
        case 35: value = .onlyToCustomer(try reader.readUInt32())
        case 40: value = .prefixSID(try parts(shortType: true))
        default: return .other
        }
        return reader.isAtEnd ? value : .other
    }
}

/// The body of an UPDATE message.
public struct BGPUpdate: Hashable, Sendable {
    /// Routes of IPv4 unicast that are gone. Other families use an attribute.
    public let withdrawn: [BGPPrefix]
    public let attributes: [BGPPathAttribute]
    /// New routes of IPv4 unicast.
    public let announced: [BGPPrefix]

    public func attribute(_ code: UInt8) -> BGPPathAttribute? { attributes.first { $0.code == code } }

    /// The family whose first transfer this message ends (RFC 4724 §2).
    public var endOfRIB: BGPFamily? {
        guard withdrawn.isEmpty, announced.isEmpty else { return nil }
        if attributes.isEmpty { return .ipv4Unicast }
        guard attributes.count == 1, case .unreachable(let family, let routes) = attributes[0].value,
            routes.isEmpty
        else { return nil }
        return family
    }
}

/// The body of a NOTIFICATION message, which ends the session.
public struct BGPNotification: Hashable, Sendable {
    public let code: UInt8
    public let subcode: UInt8
    public let data: Data

    /// What went wrong, such as `Cease/Administrative Shutdown`.
    public var name: String {
        guard let entry = Self.names[code] else { return "Error \(code)/\(subcode)" }
        guard let detail = entry.details[subcode] else {
            return subcode == 0 ? entry.name : "\(entry.name)/\(subcode)"
        }
        return "\(entry.name)/\(detail)"
    }

    /// Why an operator closed the session (RFC 9003).
    public var shutdownReason: String? {
        guard code == 6, subcode == 2 || subcode == 4, let count = data.first, count > 0,
            data.count == Int(count) + 1
        else { return nil }
        return String(decoding: data.dropFirst(), as: UTF8.self)
    }

    private static let names: [UInt8: (name: String, details: [UInt8: String])] = [
        1: ("Message Header Error", [1: "Connection Not Synchronized", 2: "Bad Message Length", 3: "Bad Message Type"]),
        2: (
            "OPEN Message Error",
            [
                1: "Unsupported Version Number", 2: "Bad Peer AS", 3: "Bad BGP Identifier",
                4: "Unsupported Optional Parameter", 6: "Unacceptable Hold Time", 7: "Unsupported Capability",
                11: "Role Mismatch",
            ]
        ),
        3: (
            "UPDATE Message Error",
            [
                1: "Malformed Attribute List", 2: "Unrecognized Well-known Attribute",
                3: "Missing Well-known Attribute", 4: "Attribute Flags Error", 5: "Attribute Length Error",
                6: "Invalid ORIGIN Attribute", 8: "Invalid NEXT_HOP Attribute", 9: "Optional Attribute Error",
                10: "Invalid Network Field", 11: "Malformed AS_PATH",
            ]
        ),
        4: ("Hold Timer Expired", [:]),
        5: (
            "Finite State Machine Error",
            [
                1: "Unexpected Message in OpenSent", 2: "Unexpected Message in OpenConfirm",
                3: "Unexpected Message in Established",
            ]
        ),
        6: (
            "Cease",
            [
                1: "Maximum Number of Prefixes Reached", 2: "Administrative Shutdown", 3: "Peer De-configured",
                4: "Administrative Reset", 5: "Connection Rejected", 6: "Other Configuration Change",
                7: "Connection Collision Resolution", 8: "Out of Resources", 9: "Hard Reset", 10: "BFD Down",
            ]
        ),
        7: ("ROUTE-REFRESH Message Error", [1: "Invalid Message Length"]),
    ]
}

/// The body of a ROUTE-REFRESH message.
public struct BGPRouteRefresh: Hashable, Sendable {
    public enum Kind: UInt8, Hashable, Sendable {
        case request = 0
        /// The start and end of the answer (RFC 7313).
        case begin = 1
        case end = 2
    }
    public struct FilterGroup: Hashable, Sendable {
        /// 64 filters by prefix (RFC 5292).
        public let type: UInt8
        public let entries: Data
    }
    public let family: BGPFamily
    public let kindCode: UInt8
    /// Filters come when the receiver shall send routes: 1 at once, 2 later (RFC 5291).
    public let whenToRefresh: UInt8?
    public let filters: [FilterGroup]
    public var kind: Kind? { Kind(rawValue: kindCode) }
}

extension BGPMessage {
    /// The body of an OPEN message. `nil` for others and for a broken one.
    public var open: BGPOpen? {
        guard type == .open else { return nil }
        return try? Self.readOpen(body)
    }

    private static func readOpen(_ body: Data) throws -> BGPOpen {
        var reader = ByteReader(body)
        let (version, number, hold) = (try reader.readUInt8(), try reader.readUInt16(), try reader.readUInt16())
        let identifier = IPv4Address(rawValue: try reader.readUInt32())
        var count = Int(try reader.readUInt8())
        // RFC 9072: 255 twice means that longer lengths follow.
        var isExtended = false
        if count == 255, (try? reader.peekUInt8()) == 255 {
            try reader.skip(1)
            count = Int(try reader.readUInt16())
            isExtended = true
        }
        var parameters = ByteReader(try reader.readBytes(count))
        var capabilities: [BGPCapability] = []
        var others: [UInt8] = []
        while !parameters.isAtEnd {
            let type = try parameters.readUInt8()
            let size = isExtended ? Int(try parameters.readUInt16()) : Int(try parameters.readUInt8())
            var list = ByteReader(try parameters.readBytes(size))
            guard type == 2 else {
                others.append(type)
                continue
            }
            while !list.isAtEnd {
                let code = try list.readUInt8()
                capabilities.append(BGPCapability(code: code, bytes: try list.readBytes(Int(try list.readUInt8()))))
            }
        }
        return BGPOpen(
            version: version, shortAS: number, holdTime: hold, identifier: identifier, capabilities: capabilities,
            otherParameterTypes: others)
    }

    /// The body of an UPDATE message. `nil` for others and if its lengths do not add up. An
    /// attribute that breaks its own format has the value `other`.
    public func update(options: BGPSessionOptions = BGPSessionOptions()) -> BGPUpdate? {
        guard type == .update else { return nil }
        return try? Self.readUpdate(body, options)
    }

    private static func readUpdate(_ body: Data, _ options: BGPSessionOptions) throws -> BGPUpdate {
        var reader = ByteReader(body)
        let addPath = options.addPathFamilies.contains(.ipv4Unicast)
        func prefixes(_ data: Data) throws -> [BGPPrefix] {
            var list = ByteReader(data)
            var result: [BGPPrefix] = []
            while !list.isAtEnd {
                let pathID = addPath ? try list.readUInt32() : nil
                let bits = Int(try list.readUInt8())
                result.append(try BGPPrefix(&list, bits: bits, isIPv6: false, pathID: pathID))
            }
            return result
        }
        let withdrawn = try prefixes(try reader.readBytes(Int(try reader.readUInt16())))
        var list = ByteReader(try reader.readBytes(Int(try reader.readUInt16())))
        var attributes: [BGPPathAttribute] = []
        while !list.isAtEnd {
            let (flags, code) = (try list.readUInt8(), try list.readUInt8())
            let count = flags & 0x10 != 0 ? Int(try list.readUInt16()) : Int(try list.readUInt8())
            attributes.append(
                BGPPathAttribute(flags: flags, code: code, bytes: try list.readBytes(count), options: options))
        }
        return BGPUpdate(
            withdrawn: withdrawn, attributes: attributes, announced: try prefixes(reader.readRemaining()))
    }

    /// The body of a NOTIFICATION message.
    public var notification: BGPNotification? {
        guard type == .notification, body.count >= 2 else { return nil }
        let start = body.startIndex
        return BGPNotification(code: body[start], subcode: body[start + 1], data: Data(body.dropFirst(2)))
    }

    /// The body of a ROUTE-REFRESH message.
    public var routeRefresh: BGPRouteRefresh? {
        guard type == .routeRefresh else { return nil }
        var reader = ByteReader(body)
        guard let afi = try? reader.readUInt16(), let kind = try? reader.readUInt8(), let safi = try? reader.readUInt8()
        else { return nil }
        var groups: [BGPRouteRefresh.FilterGroup] = []
        let when = try? reader.readUInt8()
        while !reader.isAtEnd {
            guard let type = try? reader.readUInt8(), let count = try? reader.readUInt16(),
                let entries = try? reader.readBytes(Int(count))
            else { return nil }
            groups.append(.init(type: type, entries: entries))
        }
        return BGPRouteRefresh(
            family: BGPFamily(afi: afi, safi: safi), kindCode: kind, whenToRefresh: when, filters: groups)
    }
}
