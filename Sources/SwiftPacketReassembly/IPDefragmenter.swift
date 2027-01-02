import Foundation
import SwiftPacketCore

/// The outcome of feeding a packet to ``IPDefragmenter``.
public enum DefragmentationResult: Sendable {
    /// The packet was not a fragment; use it as-is.
    case passThrough(Packet)
    /// The packet was a fragment and has been buffered; the datagram is not
    /// yet complete, so there is nothing to process.
    case incomplete
    /// A fragmented datagram is now complete; here is the reassembled,
    /// re-decoded packet.
    case reassembled(Packet)

    /// The packet ready to process — the original for ``passThrough`` or the
    /// reassembled one for ``reassembled``; `nil` while ``incomplete``.
    public var packet: Packet? {
        switch self {
        case .passThrough(let packet), .reassembled(let packet): return packet
        case .incomplete: return nil
        }
    }
}

/// The outcome of feeding a ``CapturedPacket`` to ``IPDefragmenter``. Mirrors
/// ``DefragmentationResult`` but carries ``CapturedPacket`` so a reassembled
/// datagram keeps flowing through the capture pipeline.
public enum CapturedReassemblyResult: Sendable {
    /// Not a fragment; use it as-is.
    case passThrough(CapturedPacket)
    /// Buffered; the datagram is not yet complete.
    case incomplete
    /// A reassembled datagram, as a bare-IP ``CapturedPacket`` (link type
    /// ``LinkType/raw``).
    case reassembled(CapturedPacket)

    /// The captured packet ready to process, or `nil` while ``incomplete``.
    public var captured: CapturedPacket? {
        switch self {
        case .passThrough(let packet), .reassembled(let packet): return packet
        case .incomplete: return nil
        }
    }
}

/// The outcome of feeding a ``DecodedStack`` to ``IPDefragmenter/Engine``.
/// The stack itself stays with the caller, so a pass-through carries nothing;
/// a completed datagram comes back as a bare-IP ``CapturedPacket`` to decode
/// into a stack again (for example with `StackDecoder.decode(_:into:)`).
public enum StackReassemblyResult: Sendable {
    /// Not a fragment; keep using the stack as decoded.
    case passThrough
    /// Buffered; the datagram is not yet complete.
    case incomplete
    /// A reassembled datagram (link type ``LinkType/raw``), stamped with the
    /// time of the fragment that completed it.
    case reassembled(CapturedPacket)

    /// The reassembled datagram, or `nil` for the other cases.
    public var captured: CapturedPacket? {
        if case .reassembled(let captured) = self { return captured }
        return nil
    }
}

/// Reassembles fragmented IPv4 and IPv6 datagrams (RFC 791 / RFC 8200).
///
/// Feed every packet through `process(_:using:now:)`;
/// non-fragments pass straight through, fragments are buffered by their
/// datagram key (source, destination, identification, protocol), and once a
/// datagram is whole the reassembled bytes are re-decoded and returned.
/// Overlapping data is resolved by ``Configuration/overlapPolicy``
/// (first-fragment-wins by default, the conservative choice against overlap
/// evasion), and incomplete datagrams are evicted after a timeout or when the
/// buffer caps are hit, so a flood of first-fragments cannot exhaust memory.
///
/// Timeouts follow packet time: a packet with capture metadata is timed by
/// its own timestamp unless you pass `now`, so replaying an old capture ages
/// fragments by the capture's clock (rules in ``TCPReassembler/Engine``).
///
/// An `actor` that owns one ``Engine`` and forwards every call to it (one
/// actor hop per call), so it is safe to share across the concurrent tasks
/// draining a capture. A single-threaded loop can use ``Engine`` directly.
public actor IPDefragmenter {
    /// Policy controlling which fragment wins when two fragments cover
    /// overlapping byte offsets.
    public enum OverlapPolicy: Sendable, Hashable {
        /// Earlier-arriving fragment wins (RFC 5722 / Windows / default).
        case firstWins
        /// Later-arriving fragment overwrites earlier overlapping bytes.
        case lastWins
        /// BSD model: fragments starting at a smaller offset win; ties are
        /// broken in favor of the earlier arrival.
        case bsd
        /// Linux model: fragments starting at a smaller offset win; ties at the
        /// same offset are broken in favor of the later arrival.
        case linux
    }

    /// Bounds on buffering, guarding against resource exhaustion; shared by
    /// ``IPDefragmenter`` and its ``Engine``.
    public struct Configuration: Sendable {
        /// Largest reassembled datagram to allow (default 64 KiB, the IPv4
        /// maximum; raise for IPv6 jumbo-ish datagrams).
        public var maximumDatagramBytes: Int
        /// Most fragments to hold for one datagram before dropping it.
        public var maximumFragmentsPerDatagram: Int
        /// How long an incomplete datagram may sit before eviction, in
        /// seconds of packet time.
        public var reassemblyTimeout: TimeInterval
        /// Most in-flight datagrams to track at once; beyond it the least
        /// recently active datagram is dropped (O(1) per eviction).
        public var maximumDatagrams: Int
        /// How overlapping fragment byte ranges are resolved (default `.firstWins`).
        public var overlapPolicy: OverlapPolicy

        public init(
            maximumDatagramBytes: Int = 65_535,
            maximumFragmentsPerDatagram: Int = 1024,
            reassemblyTimeout: TimeInterval = 30,
            maximumDatagrams: Int = 4096,
            overlapPolicy: OverlapPolicy = .firstWins
        ) {
            self.maximumDatagramBytes = maximumDatagramBytes
            self.maximumFragmentsPerDatagram = maximumFragmentsPerDatagram
            self.reassemblyTimeout = reassemblyTimeout
            self.maximumDatagrams = maximumDatagrams
            self.overlapPolicy = overlapPolicy
        }
    }

    private var engine: Engine

    public init(configuration: Configuration = Configuration()) {
        self.engine = Engine(configuration: configuration)
    }

    /// The number of incomplete datagrams currently buffered.
    public var pendingCount: Int { engine.pendingCount }

    /// Fast, zero-allocation byte-level pre-check returning `false` when
    /// `captured` is guaranteed *not* to be an IPv4 or IPv6 fragment.
    ///
    /// Pipelines processing high-volume streams can use this to bypass both
    /// full decoding and actor hops for the common unfragmented case:
    /// `if IPDefragmenter.mayBeFragment(pkt) { ... }`.
    ///
    /// Conservatively returns `true` for stacked VLANs/MPLS/PPPoE/tunnels,
    /// IPv6 extension headers, and unrecognized link types so no fragment is
    /// ever missed. Tunnels over UDP are recognized by the ports that
    /// ``DecoderRegistry/standard`` decodes them on; if you register one on
    /// another port, decode the packet and pass that to the defragmenter.
    public nonisolated static func mayBeFragment(_ captured: CapturedPacket) -> Bool {
        let data = captured.data
        let base = data.startIndex
        let count = data.count

        let ipOffset: Int
        let etherType: UInt16

        switch captured.linkType {
        case .ethernet:
            guard count >= 14 else { return false }
            var off = 12
            var et = UInt16(data[base + off]) << 8 | UInt16(data[base + off + 1])
            off += 2
            if et == 0x8100 {
                guard count >= off + 4 else { return false }
                et = UInt16(data[base + off + 2]) << 8 | UInt16(data[base + off + 3])
                off += 4
            }
            ipOffset = off
            etherType = et

        case .linuxSLL:
            guard count >= 16 else { return false }
            etherType = UInt16(data[base + 14]) << 8 | UInt16(data[base + 15])
            ipOffset = 16

        case .linuxSLL2:
            guard count >= 20 else { return false }
            etherType = UInt16(data[base]) << 8 | UInt16(data[base + 1])
            ipOffset = 20

        case .null, .loop:
            guard count >= 4 else { return false }
            let af =
                UInt32(data[base]) | UInt32(data[base + 1]) << 8
                | UInt32(data[base + 2]) << 16 | UInt32(data[base + 3]) << 24
            let afBE =
                UInt32(data[base]) << 24 | UInt32(data[base + 1]) << 16
                | UInt32(data[base + 2]) << 8 | UInt32(data[base + 3])
            ipOffset = 4
            if af == 2 || afBE == 2 {
                etherType = 0x0800
            } else if af == 24 || af == 28 || af == 30 || afBE == 24 || afBE == 28 || afBE == 30 {
                etherType = 0x86DD
            } else {
                return false
            }

        case .raw, .ipv4, .ipv6:
            guard count >= 1 else { return false }
            let version = data[base] >> 4
            ipOffset = 0
            if version == 4 {
                etherType = 0x0800
            } else if version == 6 {
                etherType = 0x86DD
            } else {
                return false
            }

        default:
            return true
        }

        switch etherType {
        case 0x0800:  // IPv4: flags+offset at bytes 6–7
            guard count >= ipOffset + 20 else { return false }
            let frag =
                UInt16(data[base + ipOffset + 6]) << 8 | UInt16(data[base + ipOffset + 7])
            if frag & 0x3FFF != 0 { return true }
            let headerLength = Int(data[base + ipOffset] & 0x0F) * 4
            return mayCarryIP(data[base + ipOffset + 9], in: data, at: ipOffset + headerLength)
        case 0x86DD:  // IPv6: next-header at byte 6
            guard count >= ipOffset + 40 else { return false }
            return mayCarryIP(data[base + ipOffset + 6], in: data, at: ipOffset + 40)
        case 0x8100, 0x88A8, 0x8847, 0x8848, 0x8864, 0x8926, 0x88E7, 0..<1536:
            // Stacked VLAN / QinQ / MPLS / PPPoE / VN-Tag / PBB / SNAP — let full decode inspect.
            return true
        default:
            return false  // non-IP (ARP, LLDP, EAPOL, …)
        }
    }

    /// Whether what follows an IP header can hold another IP header, so that a
    /// fragment may be inside. `offset` is where it starts in `data`.
    private static func mayCarryIP(_ proto: UInt8, in data: Data, at offset: Int) -> Bool {
        switch proto {
        case 1, 2, 6, 58, 59, 132:  // ICMP, IGMP, TCP, ICMPv6, NoNextHeader, SCTP
            return false
        case 17:
            guard data.count >= offset + 4 else { return false }
            let ports = data.startIndex + offset
            let source = UInt16(data[ports]) << 8 | UInt16(data[ports + 1])
            let destination = UInt16(data[ports + 2]) << 8 | UInt16(data[ports + 3])
            return isTunnelPort(source) || isTunnelPort(destination)
        default:
            return true  // an extension header or a tunnel
        }
    }

    /// L2TP, GTP-U, VXLAN and Geneve.
    private static func isTunnelPort(_ port: UInt16) -> Bool {
        port == 1701 || port == 2152 || port == 4789 || port == 6081
    }

    /// Processes one packet, reassembling IP fragments.
    ///
    /// - Parameters:
    ///   - packet: The decoded packet to inspect.
    ///   - registry: Used to re-decode a completed datagram; defaults to
    ///     ``DecoderRegistry/standard``.
    ///   - now: Reference time for fragment-timeout eviction. When `nil` (the
    ///     default) the packet's capture timestamp is used, then the latest
    ///     time already seen, then the wall clock.
    public func process(
        _ packet: Packet,
        using registry: DecoderRegistry = .standard,
        now: Date? = nil
    ) -> DefragmentationResult {
        engine.process(packet, using: registry, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(
        _ packet: Packet, using registry: DecoderRegistry = .standard, nowNanoseconds: Int64
    ) -> DefragmentationResult {
        engine.process(packet, using: registry, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a captured packet, yielding a reassembled ``CapturedPacket``
    /// so the result flows through the same capture pipeline (decode, write,
    /// etc.). The reassembled packet is a bare IP datagram, so its
    /// ``CapturedPacket/linkType`` is ``LinkType/raw`` and its timestamp is
    /// carried over from the fragment that completed it.
    ///
    /// Timeout eviction defaults to the packet's own capture timestamp so
    /// offline pcap replays age out fragments deterministically.
    public func process(
        _ captured: CapturedPacket,
        using registry: DecoderRegistry = .standard,
        now: Date? = nil
    ) -> CapturedReassemblyResult {
        engine.process(captured, using: registry, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes a captured packet at an explicit time in nanoseconds.
    public func process(
        _ captured: CapturedPacket, using registry: DecoderRegistry = .standard, nowNanoseconds: Int64
    ) -> CapturedReassemblyResult {
        engine.process(captured, using: registry, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> StackReassemblyResult {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }
}

extension IPDefragmenter {
    /// The synchronous engine behind ``IPDefragmenter``: the same state and
    /// results, as a value you own and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``IPDefragmenter`` actor). Time
    /// follows the rules of ``TCPReassembler/Engine``; stale datagrams are
    /// evicted on every call, which costs O(evicted) because datagrams are
    /// kept in last-activity order, and the datagram cap evicts the least
    /// recently active one in O(1).
    ///
    /// Fragment payloads and the header template are retained as slices of
    /// the packet's bytes, except for a `DecodedStack` with
    /// ``PacketBufferOwnership/borrowed`` bytes, which are copied.
    public struct Engine: Sendable {
        /// An IPv4 address is held in the low bits of an IPv6 one; `isIPv6`
        /// tells the two apart. IPv6 fragments of one datagram may differ in
        /// their next header (RFC 8200 §4.5), so `proto` is 0 for them.
        fileprivate struct Key: Hashable, Sendable {
            let source: IPv6Address
            let destination: IPv6Address
            let identification: UInt32
            let proto: UInt8
            let isIPv6: Bool

            func hash(into hasher: inout Hasher) {
                hasher.combine(source.high)
                hasher.combine(source.low)
                hasher.combine(destination.high)
                hasher.combine(destination.low)
                let version: UInt64 = isIPv6 ? 1 : 0
                hasher.combine(UInt64(identification) << 16 | UInt64(proto) << 8 | version)
            }
        }

        /// The outermost header in a packet that marks it as a fragment.
        private enum Fragment {
            case ipv4(IPv4)
            /// With the IPv6 header it belongs to.
            case ipv6(IPv6, IPv6Fragment)
        }

        /// A run of reassembled bytes at a fixed offset within the datagram.
        fileprivate struct Piece: Sendable {
            let offset: Int
            let data: Data
        }

        fileprivate struct Datagram: Sendable {
            var pieces: [Piece] = []
            /// The total datagram length once the last fragment (more=false)
            /// is seen; `nil` until then.
            var totalLength: Int?
            var receivedBytes = 0
            var lastActivity: Int64
            /// Template for rebuilding the reassembled datagram's header: what
            /// precedes the fragment's payload, without the fragment header.
            var headerTemplate: Data
            /// For IPv6, the real transport protocol from the fragment header.
            var finalProtocol: UInt8
        }

        /// The reassembly outcome, independent of how the result is wrapped.
        private enum CoreResult {
            case notFragment
            case incomplete
            /// A reassembled IP datagram, and whether it is IPv6.
            case complete(Data, isIPv6: Bool)
        }

        /// The buffering limits and overlap policy.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var datagrams = LRUTable<Key, Datagram>()
        private var clock: ReassemblyClock

        public init(configuration: Configuration = Configuration()) {
            self.configuration = configuration
            self.timeoutNanoseconds = ReassemblyClock.nanoseconds(configuration.reassemblyTimeout)
            self.clock = ReassemblyClock(timeout: timeoutNanoseconds)
        }

        /// The number of incomplete datagrams currently buffered.
        public var pendingCount: Int { datagrams.count }

        /// Processes one packet, reassembling IP fragments. A reassembled
        /// packet carries the completing fragment's capture time (with link
        /// type ``LinkType/raw``) when the input had capture metadata.
        public mutating func process(
            _ packet: Packet, using registry: DecoderRegistry = .standard, nowNanoseconds: Int64? = nil
        ) -> DefragmentationResult {
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            evictStale(now: now)
            switch core(Self.fragment(in: packet), now: now, copy: false) {
            case .notFragment:
                return .passThrough(packet)
            case .incomplete:
                return .incomplete
            case let .complete(bytes, isIPv6):
                let decoded = Packet.decode(bytes, startingAt: isIPv6 ? .ipv6 : .ipv4, using: registry)
                guard let info = packet.captureInfo else { return .reassembled(decoded) }
                return .reassembled(
                    Packet(
                        data: decoded.data, layers: decoded.layers,
                        captureInfo: Self.info(for: bytes, at: info.timestampNanoseconds), linkType: .raw))
            }
        }

        /// Processes a captured packet (see
        /// the `CapturedPacket` overload of `IPDefragmenter.process(_:using:now:)`).
        /// Packets that ``IPDefragmenter/mayBeFragment(_:)`` rules out pass
        /// through without being decoded.
        public mutating func process(
            _ captured: CapturedPacket, using registry: DecoderRegistry = .standard,
            nowNanoseconds: Int64? = nil
        ) -> CapturedReassemblyResult {
            let now = resolve(nowNanoseconds, captured.info.timestampNanoseconds)
            evictStale(now: now)
            guard IPDefragmenter.mayBeFragment(captured) else { return .passThrough(captured) }
            let packet = captured.decoded(using: registry)
            switch core(Self.fragment(in: packet), now: now, copy: false) {
            case .notFragment:
                return .passThrough(captured)
            case .incomplete:
                return .incomplete
            case let .complete(bytes, _):
                return .reassembled(
                    CapturedPacket(
                        data: bytes, info: Self.info(for: bytes, at: captured.info.timestampNanoseconds),
                        linkType: .raw))
            }
        }

        /// Processes a stack filled by `StackDecoder`. The IP headers are
        /// read outermost first, as on the `Packet` path.
        ///
        /// - Parameter ownership: whether retained fragment bytes may stay
        ///   slices of the stack's bytes (``PacketBufferOwnership/owned``) or
        ///   must be copied (``PacketBufferOwnership/borrowed``, the default).
        ///   The returned datagram is always owned.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> StackReassemblyResult {
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            evictStale(now: now)
            guard stack.mayHaveFragment else { return .passThrough }
            switch core(Self.fragment(in: stack), now: now, copy: ownership == .borrowed) {
            case .notFragment:
                return .passThrough
            case .incomplete:
                return .incomplete
            case let .complete(bytes, _):
                return .reassembled(
                    CapturedPacket(
                        data: bytes, info: Self.info(for: bytes, at: stack.timestampNanoseconds ?? now),
                        linkType: .raw))
            }
        }

        private static func info(for bytes: Data, at nanoseconds: Int64) -> CaptureInfo {
            CaptureInfo(timestampNanoseconds: nanoseconds, captureLength: bytes.count, originalLength: bytes.count)
        }

        @inline(__always)
        private mutating func resolve(_ explicit: Int64?, _ packet: Int64?) -> Int64 {
            let (now, adjustment) = clock.advance(explicit: explicit, packet: packet)
            if adjustment != .none { datagrams.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) } }
            return now
        }

        private static func fragment(in packet: Packet) -> Fragment? {
            var enclosing: IPv6?
            for layer in packet.layers {
                let type = type(of: layer)
                if type == IPv4.self {
                    if let ipv4 = cast(layer, to: IPv4.self), isFragment(ipv4) { return .ipv4(ipv4) }
                } else if type == IPv6.self {
                    enclosing = cast(layer, to: IPv6.self)
                } else if type == IPv6Fragment.self {
                    if let enclosing, let fragment = cast(layer, to: IPv6Fragment.self) { return .ipv6(enclosing, fragment) }
                }
            }
            return nil
        }

        /// The same for a stack, which holds the outermost and the innermost IP
        /// header only: a fragment that belongs to one between is not found.
        private static func fragment(in stack: DecodedStack) -> Fragment? {
            if stack.outerIPv4 != nil, isFragment(stack.outerIPv4!) { return .ipv4(stack.outerIPv4!) }
            if stack.ipv4 != nil, isFragment(stack.ipv4!) { return .ipv4(stack.ipv4!) }
            guard stack.ipv6 != nil || stack.outerIPv6 != nil, !stack.overflow.isEmpty, let fragment = stack.layer(IPv6Fragment.self) else {
                return nil
            }
            let isIP = { (type: LayerType) in type == .ipv4 || type == .ipv6 }
            let types = stack.layerTypes
            let before = types.prefix { $0 != .ipv6Fragment }.filter(isIP).count
            let enclosing =
                stack.isTunneled && before == 1
                ? stack.outerIPv6 : before == types.filter(isIP).count ? stack.ipv6 : nil
            return enclosing.map { .ipv6($0, fragment) }
        }

        @inline(__always)
        private static func isFragment(_ ipv4: borrowing IPv4) -> Bool { ipv4.moreFragments || ipv4.fragmentOffset > 0 }

        private mutating func core(_ fragment: Fragment?, now: Int64, copy: Bool) -> CoreResult {
            switch fragment {
            case nil: return .notFragment
            case .ipv4(let ipv4): return handleIPv4(ipv4, now: now, copy: copy)
            case .ipv6(let ipv6, let fragment): return handleIPv6(ipv6, fragment, now: now, copy: copy)
            }
        }

        // MARK: - IPv4

        private mutating func handleIPv4(_ ipv4: IPv4, now: Int64, copy: Bool) -> CoreResult {
            // Bytes the capture cut off would leave a hole, or a last fragment
            // that ends too early.
            guard ipv4.uncapturedBytes == 0 else { return .incomplete }
            let key = Key(
                source: IPv6Address(high: 0, low: UInt64(ipv4.sourceAddress.rawValue)),
                destination: IPv6Address(high: 0, low: UInt64(ipv4.destinationAddress.rawValue)),
                identification: UInt32(ipv4.identification),
                proto: ipv4.proto.rawValue,
                isIPv6: false)

            return insert(
                key: key,
                offsetBytes: Int(ipv4.fragmentOffset) * 8,
                payload: ipv4.payload,
                isLast: !ipv4.moreFragments,
                now: now,
                copy: copy,
                headerTemplate: ipv4.layerContents,
                finalProtocol: ipv4.proto.rawValue)
        }

        /// Turns the first fragment's header, at the start of `bytes`, into the
        /// whole datagram's: patches total length, clears the fragment fields,
        /// and recomputes the header checksum. Returns `false` if the total
        /// length would exceed IPv4's 65,535-byte limit.
        private static func patchIPv4(_ bytes: inout Data, headerLength: Int) -> Bool {
            guard headerLength >= 20, bytes.count <= 65_535 else { return false }
            bytes[2] = UInt8(bytes.count >> 8)
            bytes[3] = UInt8(bytes.count & 0xFF)
            bytes[6] = 0  // clear flags (incl. MF) and the high fragment-offset bits
            bytes[7] = 0  // clear the low fragment-offset bits
            bytes[10] = 0  // zero the checksum before recomputing
            bytes[11] = 0
            let checksum = internetChecksum(bytes.prefix(headerLength))
            bytes[10] = UInt8(checksum >> 8)
            bytes[11] = UInt8(checksum & 0xFF)
            return true
        }

        // MARK: - IPv6

        private mutating func handleIPv6(_ ipv6: IPv6, _ fragment: IPv6Fragment, now: Int64, copy: Bool) -> CoreResult {
            // Extension headers before the fragment header stay in the datagram.
            let extensions = ipv6.payload.count - fragment.payload.count - 8
            guard extensions >= 0, ipv6.uncapturedBytes == 0,
                // All but the last hold a multiple of 8 bytes (RFC 8200 §4.5).
                !fragment.moreFragments || fragment.payload.count % 8 == 0
            else { return .incomplete }
            var header = ipv6.layerContents.prefix(40)
            if extensions > 0 { header = Data(header) + ipv6.payload.prefix(extensions) }

            if !fragment.moreFragments, fragment.fragmentOffset == 0 {
                // A whole datagram that only has a fragment header. It has
                // nothing to do with others of the same identification
                // (RFC 6946).
                var bytes = Data(header) + fragment.payload
                let isValid = Self.patchIPv6(
                    &bytes, headerLength: header.count, finalProtocol: fragment.nextHeader.rawValue)
                return isValid ? .complete(bytes, isIPv6: true) : .incomplete
            }

            let key = Key(
                source: ipv6.sourceAddress,
                destination: ipv6.destinationAddress,
                identification: fragment.identification,
                proto: 0,
                isIPv6: true)

            return insert(
                key: key,
                offsetBytes: Int(fragment.fragmentOffset) * 8,
                payload: fragment.payload,
                isLast: !fragment.moreFragments,
                now: now,
                copy: copy,
                headerTemplate: header,
                finalProtocol: fragment.nextHeader.rawValue)
        }

        /// Turns the first fragment's headers, at the start of `bytes`, into
        /// the whole datagram's: sets the last next-header field to what
        /// followed the fragment header, and patches the payload length.
        /// Returns `false` if that would exceed 65,535 bytes.
        private static func patchIPv6(_ bytes: inout Data, headerLength: Int, finalProtocol: UInt8) -> Bool {
            let length = bytes.count - 40
            guard headerLength >= 40, length <= 65_535 else { return false }
            bytes[4] = UInt8(length >> 8)
            bytes[5] = UInt8(length & 0xFF)
            var field = 6
            var start = 40
            while start + 1 < headerLength {
                let isAH = bytes[field] == 51  // counts its length in 4-byte units
                field = start
                let units = Int(bytes[start + 1])
                start += isAH ? (units + 2) * 4 : (units + 1) * 8
            }
            bytes[field] = finalProtocol
            return true
        }

        // MARK: - Shared insertion / reassembly

        private mutating func insert(
            key: Key,
            offsetBytes: Int,
            payload: Data,
            isLast: Bool,
            now: Int64,
            copy: Bool,
            headerTemplate: Data,
            finalProtocol: UInt8
        ) -> CoreResult {
            // Reject obviously malformed or oversized fragments outright.
            let maxPayload = min(configuration.maximumDatagramBytes, 65_535)
            guard offsetBytes >= 0, offsetBytes + payload.count <= maxPayload else {
                return .incomplete
            }
            let payload = copy ? Data(payload) : payload

            let slot: Int
            if let known = datagrams.slot(for: key) {
                slot = known
                datagrams[slot].lastActivity = now
                datagrams.touch(slot)
            } else {
                slot = datagrams.insert(
                    key,
                    Datagram(
                        lastActivity: now, headerTemplate: copy ? Data(headerTemplate) : headerTemplate,
                        finalProtocol: finalProtocol))
            }
            // The first fragment (offset 0) carries the header we rebuild from.
            if offsetBytes == 0 {
                datagrams[slot].headerTemplate = copy ? Data(headerTemplate) : headerTemplate
                datagrams[slot].finalProtocol = finalProtocol
            }
            if isLast {
                datagrams[slot].totalLength = offsetBytes + payload.count
            }
            datagrams[slot].pieces.append(Piece(offset: offsetBytes, data: payload))
            datagrams[slot].receivedBytes += payload.count

            // Enforce caps: drop a datagram that is trying to exhaust us.
            if datagrams[slot].pieces.count > configuration.maximumFragmentsPerDatagram
                || datagrams[slot].receivedBytes > configuration.maximumDatagramBytes * 2
            {
                datagrams.remove(at: slot)
                return .incomplete
            }

            // Fast interval check before allocating the reassembly buffer,
            // preventing O(fragments × totalLength) memory/CPU amplification.
            if let total = datagrams[slot].totalLength, datagrams[slot].receivedBytes >= total,
                Self.coversCompleteRange(datagrams[slot].pieces, total: total)
            {
                let datagram = datagrams.remove(at: slot)
                var bytes = reassemble(datagram.pieces, total: total, after: datagram.headerTemplate)
                let headerLength = datagram.headerTemplate.count
                let isValid =
                    key.isIPv6
                    ? Self.patchIPv6(&bytes, headerLength: headerLength, finalProtocol: datagram.finalProtocol)
                    : Self.patchIPv4(&bytes, headerLength: headerLength)
                return isValid ? .complete(bytes, isIPv6: key.isIPv6) : .incomplete
            }

            while datagrams.count > configuration.maximumDatagrams {
                datagrams.removeOldest()
            }
            return .incomplete
        }

        /// Cheap O(k log k) interval-coverage check: returns `true` iff the union
        /// of `[piece.offset, piece.offset + piece.data.count)` covers `0..<total`.
        private static func coversCompleteRange(_ pieces: [Piece], total: Int) -> Bool {
            // Mostly they arrived in order.
            var next = 0
            for piece in pieces where piece.offset <= next { next = max(next, piece.offset + piece.data.count) }
            if next >= total { return true }
            let sorted = pieces
                .map { (start: $0.offset, end: $0.offset + $0.data.count) }
                .sorted { $0.start < $1.start }
            var covered = 0
            for range in sorted {
                if range.start > covered { return false }
                if range.end > covered { covered = range.end }
                if covered >= total { return true }
            }
            return covered >= total
        }

        /// Returns `header` followed by the fully reassembled payload of
        /// `pieces`, which must cover `0..<total` with no gaps, resolving
        /// overlaps according to ``Configuration/overlapPolicy``.
        private func reassemble(_ pieces: [Piece], total: Int, after header: Data) -> Data {
            // Pieces are copied whole, so the one that should win an overlap
            // has to be copied last.
            let order: [Int]
            switch configuration.overlapPolicy {
            case .firstWins:
                order = pieces.indices.reversed()
            case .lastWins:
                order = Array(pieces.indices)
            case .bsd:
                // The lowest offset wins, then the earliest arrival.
                order = pieces.indices.sorted {
                    (pieces[$0].offset, $0) > (pieces[$1].offset, $1)
                }
            case .linux:
                // The lowest offset wins, then the latest arrival.
                order = pieces.indices.sorted {
                    (pieces[$0].offset, -$0) > (pieces[$1].offset, -$1)
                }
            }
            var datagram = Data(count: header.count + total)
            datagram.withUnsafeMutableBytes { (datagram: UnsafeMutableRawBufferPointer) in
                header.withUnsafeBytes { datagram.copyMemory(from: $0) }
                let buffer = UnsafeMutableRawBufferPointer(rebasing: datagram[header.count...])
                for index in order {
                    let piece = pieces[index]
                    guard piece.offset < total else { continue }
                    piece.data.withUnsafeBytes { bytes in
                        let count = min(bytes.count, total - piece.offset)
                        UnsafeMutableRawBufferPointer(rebasing: buffer[piece.offset...])
                            .copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes[..<count]))
                    }
                }
            }
            return datagram
        }

        // MARK: - Eviction

        /// Drops every datagram idle longer than the timeout. They form a
        /// prefix of the last-activity order, so this stops at the first live
        /// one.
        private mutating func evictStale(now: Int64) {
            let timeout = timeoutNanoseconds
            while let slot = datagrams.oldest,
                ReassemblyClock.isIdle(last: datagrams[slot].lastActivity, now: now, timeout: timeout)
            {
                datagrams.remove(at: slot)
            }
        }
    }
}
