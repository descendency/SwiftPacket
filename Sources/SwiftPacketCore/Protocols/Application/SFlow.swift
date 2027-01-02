import Foundation

// MARK: - sFlow v5 (UDP 6343)

public struct SFlow: Layer {
    public static let layerType = LayerType.sflow

    public let version: UInt32
    public let agentIPv4: IPv4Address?
    public let agentIPv6: IPv6Address?
    public let subAgentID: UInt32
    public let sequenceNumber: UInt32
    public let uptimeMilliseconds: UInt32
    public let sampleCount: UInt32

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SFlowDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt32()
        guard version == 5 else {
            throw DecodingError.invalidValue(field: "sFlow version", value: UInt64(version))
        }
        let addrType = try reader.readUInt32()
        var v4: IPv4Address?
        var v6: IPv6Address?
        switch addrType {
        case 1: v4 = try reader.readIPv4Address()
        case 2: v6 = try reader.readIPv6Address()
        default: throw DecodingError.invalidValue(field: "sFlow address type", value: UInt64(addrType))
        }
        let subAgentID = try reader.readUInt32()
        let seq = try reader.readUInt32()
        let uptime = try reader.readUInt32()
        let samples = try reader.readUInt32()

        let layer = SFlow(
            version: version, agentIPv4: v4, agentIPv6: v6,
            subAgentID: subAgentID, sequenceNumber: seq,
            uptimeMilliseconds: uptime, sampleCount: samples, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Samples

/// A kind of record. The number belongs to a company, and those of company 0 to sFlow.org.
public struct SFlowFormat: Sendable, Hashable {
    public let enterprise: UInt32
    public let number: UInt16

    public init(enterprise: UInt32, number: UInt16) {
        self.enterprise = enterprise
        self.number = number
    }
    init(_ word: UInt32) { self.init(enterprise: word >> 12, number: UInt16(word & 0xFFF)) }
}

/// What a sample is about.
public struct SFlowDataSource: Sendable, Hashable {
    /// 0 for an interface, 1 for a VLAN and 2 for a physical entity.
    public let type: UInt32
    public let index: UInt32
}

/// Where a packet came from or went to.
public enum SFlowInterface: Sendable, Hashable {
    /// The number of one interface, or 0 if it is not known.
    case index(UInt32)
    /// The packet was not sent on. Up to 255 the reason is a code of ICMP.
    case discarded(reason: UInt32)
    /// The packet left through so many interfaces, or 0 if the number is not known.
    case multiple(UInt32)
    case other(format: UInt32, value: UInt32)

    init(format: UInt32, value: UInt32) {
        switch format {
        case 0: self = .index(value)
        case 1: self = .discarded(reason: value)
        case 2: self = .multiple(value)
        default: self = .other(format: format, value: value)
        }
    }
}

/// What an agent says about one packet, or about the counters of one source.
public struct SFlowSample: Sendable, Hashable {
    public enum Kind: Sendable, Hashable { case flow, counters, discarded }

    public let kind: Kind
    /// Whether the numbers of sources and interfaces have words of their own.
    public let isExpanded: Bool
    /// Counts the samples of this kind and source.
    public let sequenceNumber: UInt32
    public let source: SFlowDataSource
    /// One of this many packets is sampled. Only in flow samples.
    public internal(set) var samplingRate: UInt32?
    /// The packets that could have been sampled so far. Only in flow samples.
    public internal(set) var samplePool: UInt32?
    /// The samples that the agent lost so far. Not in counter samples.
    public internal(set) var drops: UInt32?
    public internal(set) var input: SFlowInterface?
    public internal(set) var output: SFlowInterface?
    public internal(set) var flowRecords: [SFlowFlowRecord] = []
    public internal(set) var counterRecords: [SFlowCounterRecord] = []
}

/// The header fields of a packet that an agent read itself.
public struct SFlowPacketFields: Sendable, Hashable {
    /// The length of the IP packet.
    public let length: UInt32
    public let proto: IPProtocol
    public let source: SFlowAddress
    public let destination: SFlowAddress
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let tcpFlags: UInt8
    /// The type of service, or the traffic class of IPv6.
    public let typeOfService: UInt8
}

public enum SFlowAddress: Sendable, Hashable, CustomStringConvertible {
    case unknown
    case ipv4(IPv4Address)
    case ipv6(IPv6Address)

    public var description: String {
        switch self {
        case .unknown: return "unknown"
        case .ipv4(let address): return address.description
        case .ipv6(let address): return address.description
        }
    }
}

/// What an agent knows about a sampled packet.
public enum SFlowFlowRecord: Sendable, Hashable {
    public struct Header: Sendable, Hashable {
        /// 1 for Ethernet, 11 for IPv4, 12 for IPv6 and 13 for MPLS.
        public let proto: UInt32
        /// The length of the frame, with its checksum.
        public let frameLength: UInt32
        /// The bytes of the frame that `bytes` leaves out at both ends, such as the checksum.
        public let stripped: UInt32
        /// The start of the packet.
        public let bytes: Data

        /// How to decode `bytes`, if this library can.
        public var linkType: LinkType? {
            switch proto {
            case 1: return .ethernet
            case 11, 12: return .raw
            default: return nil
            }
        }
    }
    public struct Ethernet: Sendable, Hashable {
        public let length: UInt32
        public let source: MACAddress
        public let destination: MACAddress
        public let type: UInt32
    }
    public struct Switch: Sendable, Hashable {
        public let sourceVLAN, sourcePriority, destinationVLAN, destinationPriority: UInt32
    }
    public struct Router: Sendable, Hashable {
        public let nextHop: SFlowAddress
        public let sourcePrefixLength, destinationPrefixLength: UInt32
    }
    public struct Gateway: Sendable, Hashable {
        public struct Segment: Sendable, Hashable {
            /// Whether the order of the numbers has a meaning.
            public let isOrdered: Bool
            public let numbers: [UInt32]
        }
        public let nextHop: SFlowAddress
        public let autonomousSystem, sourceAS, sourcePeerAS: UInt32
        public let path: [Segment]
        public let communities: [UInt32]
        public let localPreference: UInt32
    }
    public struct User: Sendable, Hashable { public let source, destination: String }
    public struct URL: Sendable, Hashable {
        /// Whether the source of the packet is the server.
        public let isFromServer: Bool
        public let url, host: String
    }
    public struct MPLS: Sendable, Hashable {
        public let nextHop: SFlowAddress
        /// Whole entries of the stack, with label, class and time to live.
        public let incoming, outgoing: [UInt32]
    }
    public struct NAT: Sendable, Hashable { public let source, destination: SFlowAddress }

    case header(Header)
    case ethernet(Ethernet)
    case ip(SFlowPacketFields)
    case `switch`(Switch)
    case router(Router)
    case gateway(Gateway)
    case user(User)
    case url(URL)
    case mpls(MPLS)
    case nat(NAT)
    case other(SFlowFormat, Data)
}

/// Counters of one source.
public enum SFlowCounterRecord: Sendable, Hashable {
    /// The counters of RFC 2233.
    public struct Interface: Sendable, Hashable {
        public let index, type: UInt32
        /// Bits per second.
        public let speed: UInt64
        /// 1 for full duplex, 2 for half duplex, 3 for in, 4 for out, and 0 if not known.
        public let direction: UInt32
        public let isEnabled, isUp: Bool
        public let inOctets: UInt64
        public let inUnicast, inMulticast, inBroadcast, inDiscards, inErrors, inUnknownProtocols: UInt32
        public let outOctets: UInt64
        public let outUnicast, outMulticast, outBroadcast, outDiscards, outErrors: UInt32
        public let isPromiscuous: Bool
    }
    public struct VLAN: Sendable, Hashable {
        public let id: UInt32
        public let octets: UInt64
        public let unicast, multicast, broadcast, discards: UInt32
    }
    public struct Processor: Sendable, Hashable {
        /// The load of the last 5 seconds, minute and 5 minutes, in hundredths of a percent. Nil if not known.
        public let load5Seconds, load1Minute, load5Minutes: UInt32?
        public let totalMemory, freeMemory: UInt64
    }

    case interface(Interface)
    /// The counters of RFC 2358 in their order, from `dot3StatsAlignmentErrors` on. See ``ethernetNames``.
    case ethernet([UInt32])
    case vlan(VLAN)
    case processor(Processor)
    case portName(String)
    case other(SFlowFormat, Data)

    public static let ethernetNames = [
        "dot3StatsAlignmentErrors", "dot3StatsFCSErrors", "dot3StatsSingleCollisionFrames",
        "dot3StatsMultipleCollisionFrames", "dot3StatsSQETestErrors", "dot3StatsDeferredTransmissions",
        "dot3StatsLateCollisions", "dot3StatsExcessiveCollisions", "dot3StatsInternalMacTransmitErrors",
        "dot3StatsCarrierSenseErrors", "dot3StatsFrameTooLongs", "dot3StatsInternalMacReceiveErrors",
        "dot3StatsSymbolErrors",
    ]
}

extension SFlow {
    /// Reads the samples. Those of other companies are left out.
    public func samples() throws -> [SFlowSample] {
        var reader = ByteReader(bytes)
        try reader.skip(agentIPv4 == nil ? 40 : 28)
        var result: [SFlowSample] = []
        for _ in 0..<sampleCount {
            let format = SFlowFormat(try reader.readUInt32())
            var body = ByteReader(try reader.readOpaque())
            guard format.enterprise == 0, let sample = try SFlowSample(&body, format.number) else { continue }
            result.append(sample)
        }
        return result
    }
}

extension SFlowSample {
    fileprivate init?(_ reader: inout ByteReader, _ format: UInt16) throws {
        switch format {
        case 1, 3: kind = .flow
        case 2, 4: kind = .counters
        case 5: kind = .discarded
        default: return nil
        }
        isExpanded = format > 2
        sequenceNumber = try reader.readUInt32()
        let word = try reader.readUInt32()
        source = isExpanded
            ? SFlowDataSource(type: word, index: try reader.readUInt32())
            : SFlowDataSource(type: word >> 24, index: word & 0xFF_FFFF)
        switch kind {
        case .counters:
            try reader.readRecords { counterRecords.append(try SFlowCounterRecord($0, &$1)) }
            return
        case .flow:
            samplingRate = try reader.readUInt32()
            samplePool = try reader.readUInt32()
            drops = try reader.readUInt32()
            input = try reader.readInterface(isExpanded)
            output = try reader.readInterface(isExpanded)
        case .discarded:
            drops = try reader.readUInt32()
            input = .index(try reader.readUInt32())
            // The interface that the packet would have taken is not as useful as the reason.
            _ = try reader.readUInt32()
            output = .discarded(reason: try reader.readUInt32())
        }
        try reader.readRecords { flowRecords.append(try SFlowFlowRecord($0, &$1)) }
    }
}

extension SFlowFlowRecord {
    fileprivate init(_ format: SFlowFormat, _ reader: inout ByteReader) throws {
        guard format.enterprise == 0 else {
            self = .other(format, reader.readRemaining())
            return
        }
        switch format.number {
        case 1:
            self = .header(
                Header(
                    proto: try reader.readUInt32(), frameLength: try reader.readUInt32(),
                    stripped: try reader.readUInt32(), bytes: try reader.readOpaque()))
        case 2:
            let length = try reader.readUInt32()
            let source = try reader.readPaddedMAC()
            let destination = try reader.readPaddedMAC()
            self = .ethernet(
                Ethernet(length: length, source: source, destination: destination, type: try reader.readUInt32()))
        case 3, 4:
            let length = try reader.readUInt32()
            let proto = IPProtocol(rawValue: UInt8(truncatingIfNeeded: try reader.readUInt32()))
            let isV4 = format.number == 3
            let source: SFlowAddress = isV4 ? .ipv4(try reader.readIPv4Address()) : .ipv6(try reader.readIPv6Address())
            let destination: SFlowAddress =
                isV4 ? .ipv4(try reader.readIPv4Address()) : .ipv6(try reader.readIPv6Address())
            self = .ip(
                SFlowPacketFields(
                    length: length, proto: proto, source: source, destination: destination,
                    sourcePort: UInt16(truncatingIfNeeded: try reader.readUInt32()),
                    destinationPort: UInt16(truncatingIfNeeded: try reader.readUInt32()),
                    tcpFlags: UInt8(truncatingIfNeeded: try reader.readUInt32()),
                    typeOfService: UInt8(truncatingIfNeeded: try reader.readUInt32())))
        case 1001:
            self = .switch(
                Switch(
                    sourceVLAN: try reader.readUInt32(), sourcePriority: try reader.readUInt32(),
                    destinationVLAN: try reader.readUInt32(), destinationPriority: try reader.readUInt32()))
        case 1002:
            self = .router(
                Router(
                    nextHop: try reader.readSFlowAddress(), sourcePrefixLength: try reader.readUInt32(),
                    destinationPrefixLength: try reader.readUInt32()))
        case 1003:
            let nextHop = try reader.readSFlowAddress()
            let (own, source, peer) = (try reader.readUInt32(), try reader.readUInt32(), try reader.readUInt32())
            var path: [Gateway.Segment] = []
            for _ in 0..<(try reader.readUInt32()) {
                let kind = try reader.readUInt32()
                path.append(Gateway.Segment(isOrdered: kind == 2, numbers: try reader.readWords()))
            }
            self = .gateway(
                Gateway(
                    nextHop: nextHop, autonomousSystem: own, sourceAS: source, sourcePeerAS: peer, path: path,
                    communities: try reader.readWords(), localPreference: try reader.readUInt32()))
        case 1004:
            // The character sets have no use, since nearly all agents send UTF-8.
            _ = try reader.readUInt32()
            let source = String(decoding: try reader.readOpaque(), as: UTF8.self)
            _ = try reader.readUInt32()
            self = .user(User(source: source, destination: String(decoding: try reader.readOpaque(), as: UTF8.self)))
        case 1005:
            self = .url(
                URL(
                    isFromServer: try reader.readUInt32() == 1,
                    url: String(decoding: try reader.readOpaque(), as: UTF8.self),
                    host: String(decoding: try reader.readOpaque(), as: UTF8.self)))
        case 1006:
            self = .mpls(
                MPLS(
                    nextHop: try reader.readSFlowAddress(), incoming: try reader.readWords(),
                    outgoing: try reader.readWords()))
        case 1007:
            self = .nat(NAT(source: try reader.readSFlowAddress(), destination: try reader.readSFlowAddress()))
        default: self = .other(format, reader.readRemaining())
        }
    }
}

extension SFlowCounterRecord {
    fileprivate init(_ format: SFlowFormat, _ reader: inout ByteReader) throws {
        guard format.enterprise == 0 else {
            self = .other(format, reader.readRemaining())
            return
        }
        switch format.number {
        case 1:
            let (index, type) = (try reader.readUInt32(), try reader.readUInt32())
            let speed = try reader.readUInt64()
            let (direction, status) = (try reader.readUInt32(), try reader.readUInt32())
            let inOctets = try reader.readUInt64()
            let incoming = try reader.readWords(6)
            let outOctets = try reader.readUInt64()
            let outgoing = try reader.readWords(5)
            self = .interface(
                Interface(
                    index: index, type: type, speed: speed, direction: direction, isEnabled: status & 1 != 0,
                    isUp: status & 2 != 0, inOctets: inOctets, inUnicast: incoming[0], inMulticast: incoming[1],
                    inBroadcast: incoming[2], inDiscards: incoming[3], inErrors: incoming[4],
                    inUnknownProtocols: incoming[5], outOctets: outOctets, outUnicast: outgoing[0],
                    outMulticast: outgoing[1], outBroadcast: outgoing[2], outDiscards: outgoing[3],
                    outErrors: outgoing[4], isPromiscuous: try reader.readUInt32() == 1))
        case 2: self = .ethernet(try reader.readWords(Self.ethernetNames.count))
        case 5:
            let (id, octets) = (try reader.readUInt32(), try reader.readUInt64())
            let counts = try reader.readWords(4)
            self = .vlan(
                VLAN(
                    id: id, octets: octets, unicast: counts[0], multicast: counts[1], broadcast: counts[2],
                    discards: counts[3]))
        case 1001:
            let loads = try reader.readWords(3).map { $0 == .max ? nil : $0 }
            self = .processor(
                Processor(
                    load5Seconds: loads[0], load1Minute: loads[1], load5Minutes: loads[2],
                    totalMemory: try reader.readUInt64(), freeMemory: try reader.readUInt64()))
        case 1005: self = .portName(String(decoding: try reader.readOpaque(), as: UTF8.self))
        default: self = .other(format, reader.readRemaining())
        }
    }
}

/// The forms of XDR (RFC 4506), where everything fills words of four bytes.
extension ByteReader {
    fileprivate mutating func readOpaque() throws -> Data {
        let count = Int(try readUInt32())
        let bytes = try readBytes(count)
        try skip((4 - count % 4) % 4)
        return bytes
    }

    fileprivate mutating func readWords(_ count: Int) throws -> [UInt32] {
        // Checks the length before it takes memory for it.
        var words = ByteReader(try readBytes(count * 4))
        return try (0..<count).map { _ in try words.readUInt32() }
    }

    fileprivate mutating func readWords() throws -> [UInt32] { try readWords(Int(try readUInt32())) }

    fileprivate mutating func readPaddedMAC() throws -> MACAddress {
        let address = try readMACAddress()
        try skip(2)
        return address
    }

    fileprivate mutating func readSFlowAddress() throws -> SFlowAddress {
        switch try readUInt32() {
        case 0: return .unknown
        case 1: return .ipv4(try readIPv4Address())
        case 2: return .ipv6(try readIPv6Address())
        case let type: throw DecodingError.invalidValue(field: "sFlow address type", value: UInt64(type))
        }
    }

    fileprivate mutating func readInterface(_ isExpanded: Bool) throws -> SFlowInterface {
        let word = try readUInt32()
        return isExpanded
            ? SFlowInterface(format: word, value: try readUInt32())
            : SFlowInterface(format: word >> 30, value: word & 0x3FFF_FFFF)
    }

    fileprivate mutating func readRecords(_ read: (SFlowFormat, inout ByteReader) throws -> Void) throws {
        for _ in 0..<(try readUInt32()) {
            let format = SFlowFormat(try readUInt32())
            var body = ByteReader(try readOpaque())
            try read(format, &body)
        }
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension SFlow: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
