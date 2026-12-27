import Foundation
import SwiftPacketCore

/// The outcome of feeding a packet to ``IPDefragmenter``.
public enum DefragmentationResult: Sendable {
    /// The packet was not a fragment (or set Don't-Fragment); use it as-is.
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
    /// ever missed.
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

        case .raw:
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
            return (frag & 0x3FFF) != 0
        case 0x86DD:  // IPv6: next-header at byte 6
            guard count >= ipOffset + 40 else { return false }
            let nextHeader = data[base + ipOffset + 6]
            switch nextHeader {
            case 6, 17, 58, 59, 132:  // TCP, UDP, ICMPv6, NoNextHeader, SCTP
                return false
            default:
                return true  // possible extension header chain or tunnel
            }
        case 0x8100, 0x88A8, 0x8847, 0x8848, 0x8864:
            // Stacked VLAN / QinQ / MPLS / PPPoE — let full decode inspect.
            return true
        default:
            return false  // non-IP (ARP, LLDP, EAPOL, …)
        }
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
        fileprivate struct Key: Hashable, Sendable {
            let source: [UInt8]
            let destination: [UInt8]
            let identification: UInt32
            let proto: UInt8
            let isIPv6: Bool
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
            /// Template for rebuilding the reassembled datagram's header.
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
            switch core(ipv4: packet.layer(IPv4.self), ipv6: packet.layer(IPv6.self),
                        fragment: { packet.layer(IPv6Fragment.self) }, now: now, copy: false)
            {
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
            switch core(ipv4: packet.layer(IPv4.self), ipv6: packet.layer(IPv6.self),
                        fragment: { packet.layer(IPv6Fragment.self) }, now: now, copy: false)
            {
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
            switch core(ipv4: stack.outerIPv4 ?? stack.ipv4, ipv6: stack.outerIPv6 ?? stack.ipv6,
                        fragment: { stack.layer(IPv6Fragment.self) }, now: now,
                        copy: ownership == .borrowed)
            {
            case .notFragment:
                return .passThrough
            case .incomplete:
                return .incomplete
            case let .complete(bytes, _):
                return .reassembled(
                    CapturedPacket(data: bytes, info: Self.info(for: bytes, at: now), linkType: .raw))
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

        private mutating func core(
            ipv4: IPv4?, ipv6: IPv6?, fragment: () -> IPv6Fragment?, now: Int64, copy: Bool
        ) -> CoreResult {
            if let ipv4, ipv4.moreFragments || ipv4.fragmentOffset > 0 {
                return handleIPv4(ipv4, now: now, copy: copy)
            }
            if let ipv6, let fragment = fragment() {
                return handleIPv6(ipv6, fragment, now: now, copy: copy)
            }
            return .notFragment
        }

        // MARK: - IPv4

        private mutating func handleIPv4(_ ipv4: IPv4, now: Int64, copy: Bool) -> CoreResult {
            let key = Key(
                source: ipv4.sourceAddress.octets,
                destination: ipv4.destinationAddress.octets,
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
                finalProtocol: ipv4.proto.rawValue,
                rebuild: Self.rebuildIPv4)
        }

        /// Rebuilds a complete IPv4 datagram from the first fragment's header plus
        /// the reassembled payload: patches total length, clears the fragment
        /// fields, and recomputes the header checksum. Returns `nil` if the
        /// resulting total length would exceed IPv4's 65,535-byte header limit.
        private static func rebuildIPv4(header: Data, payload: Data, finalProtocol: UInt8) -> Data? {
            var bytes = [UInt8](header)
            guard bytes.count >= 20 else { return nil }
            let total = bytes.count + payload.count
            guard total <= 65_535 else { return nil }
            bytes[2] = UInt8((total >> 8) & 0xFF)
            bytes[3] = UInt8(total & 0xFF)
            bytes[6] = 0  // clear flags (incl. MF) and the high fragment-offset bits
            bytes[7] = 0  // clear the low fragment-offset bits
            bytes[10] = 0  // zero the checksum before recomputing
            bytes[11] = 0
            let checksum = internetChecksum(bytes)
            bytes[10] = UInt8(checksum >> 8)
            bytes[11] = UInt8(checksum & 0xFF)
            return Data(bytes) + payload
        }

        // MARK: - IPv6

        private mutating func handleIPv6(_ ipv6: IPv6, _ fragment: IPv6Fragment, now: Int64, copy: Bool) -> CoreResult {
            let key = Key(
                source: ipv6.sourceAddress.bytes,
                destination: ipv6.destinationAddress.bytes,
                identification: fragment.identification,
                proto: fragment.nextHeader.rawValue,
                isIPv6: true)

            return insert(
                key: key,
                offsetBytes: Int(fragment.fragmentOffset) * 8,
                payload: fragment.payload,
                isLast: !fragment.moreFragments,
                now: now,
                copy: copy,
                headerTemplate: ipv6.layerContents,
                finalProtocol: fragment.nextHeader.rawValue,
                rebuild: Self.rebuildIPv6)
        }

        /// Rebuilds a complete IPv6 datagram: the 40-byte base header with the
        /// fragment extension removed, next-header set to the real transport, and
        /// payload length patched. Returns `nil` if payload exceeds IPv6's 16-bit
        /// payload-length field (65,535 bytes).
        private static func rebuildIPv6(header: Data, payload: Data, finalProtocol: UInt8) -> Data? {
            guard header.count >= 40, payload.count <= 65_535 else { return nil }
            var bytes = [UInt8](header.prefix(40))
            bytes[4] = UInt8((payload.count >> 8) & 0xFF)
            bytes[5] = UInt8(payload.count & 0xFF)
            bytes[6] = finalProtocol  // next header: skip the fragment extension
            return Data(bytes) + payload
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
            finalProtocol: UInt8,
            rebuild: (Data, Data, UInt8) -> Data?
        ) -> CoreResult {
            // Reject obviously malformed or oversized fragments outright.
            let maxPayload = min(configuration.maximumDatagramBytes, 65_535)
            guard offsetBytes >= 0, offsetBytes + payload.count <= maxPayload else {
                return .incomplete
            }
            let payload = copy ? Data(payload) : payload

            // Take the datagram out of the table (rather than copying it) so its
            // `pieces` array is uniquely referenced and appends happen in place.
            // Every path below either writes it back or intentionally drops it.
            var datagram =
                datagrams.take(key)
                ?? Datagram(
                    lastActivity: now, headerTemplate: copy ? Data(headerTemplate) : headerTemplate,
                    finalProtocol: finalProtocol)
            datagram.lastActivity = now
            // The first fragment (offset 0) carries the header we rebuild from.
            if offsetBytes == 0 {
                datagram.headerTemplate = copy ? Data(headerTemplate) : headerTemplate
                datagram.finalProtocol = finalProtocol
            }
            if isLast {
                datagram.totalLength = offsetBytes + payload.count
            }

            datagram.pieces.append(Piece(offset: offsetBytes, data: payload))
            datagram.receivedBytes += payload.count

            // Enforce caps: drop a datagram that is trying to exhaust us.
            if datagram.pieces.count > configuration.maximumFragmentsPerDatagram
                || datagram.receivedBytes > configuration.maximumDatagramBytes * 2
            {
                return .incomplete  // already removed from the table
            }

            // Fast interval check before allocating the reassembly buffer,
            // preventing O(fragments × totalLength) memory/CPU amplification.
            if let total = datagram.totalLength,
                Self.coversCompleteRange(datagram.pieces, total: total),
                let assembled = reassemble(datagram.pieces, total: total)
            {
                guard let bytes = rebuild(datagram.headerTemplate, assembled, datagram.finalProtocol)
                else { return .incomplete }
                return .complete(bytes, isIPv6: key.isIPv6)
            }

            datagrams.append(key, datagram)
            while datagrams.count > configuration.maximumDatagrams {
                datagrams.removeOldest()
            }
            return .incomplete
        }

        /// Cheap O(k log k) interval-coverage check: returns `true` iff the union
        /// of `[piece.offset, piece.offset + piece.data.count)` covers `0..<total`.
        private static func coversCompleteRange(_ pieces: [Piece], total: Int) -> Bool {
            if total == 0 { return true }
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

        /// Returns the fully reassembled payload if `pieces` cover `0..<total`
        /// with no gaps, resolving overlaps according to
        /// ``Configuration/overlapPolicy``.
        private func reassemble(_ pieces: [Piece], total: Int) -> Data? {
            guard total >= 0, total <= min(configuration.maximumDatagramBytes, 65_535) else {
                return nil
            }
            var filled = [Bool](repeating: false, count: total)
            var buffer = [UInt8](repeating: 0, count: total)

            switch configuration.overlapPolicy {
            case .firstWins:
                for piece in pieces {
                    for (index, byte) in piece.data.enumerated() {
                        let position = piece.offset + index
                        guard position < total else { break }
                        if !filled[position] {
                            filled[position] = true
                            buffer[position] = byte
                        }
                    }
                }
            case .lastWins:
                for piece in pieces {
                    for (index, byte) in piece.data.enumerated() {
                        let position = piece.offset + index
                        guard position < total else { break }
                        filled[position] = true
                        buffer[position] = byte
                    }
                }
            case .bsd:
                let ordered = pieces.enumerated().sorted { lhs, rhs in
                    if lhs.element.offset != rhs.element.offset {
                        return lhs.element.offset < rhs.element.offset
                    }
                    return lhs.offset < rhs.offset
                }
                for (_, piece) in ordered {
                    for (index, byte) in piece.data.enumerated() {
                        let position = piece.offset + index
                        guard position < total else { break }
                        if !filled[position] {
                            filled[position] = true
                            buffer[position] = byte
                        }
                    }
                }
            case .linux:
                let ordered = pieces.enumerated().sorted { lhs, rhs in
                    if lhs.element.offset != rhs.element.offset {
                        return lhs.element.offset < rhs.element.offset
                    }
                    return lhs.offset > rhs.offset
                }
                for (_, piece) in ordered {
                    for (index, byte) in piece.data.enumerated() {
                        let position = piece.offset + index
                        guard position < total else { break }
                        if !filled[position] {
                            filled[position] = true
                            buffer[position] = byte
                        }
                    }
                }
            }
            return filled.allSatisfy { $0 } ? Data(buffer) : nil
        }

        // MARK: - Eviction

        /// Drops every datagram idle longer than the timeout. They form a
        /// prefix of the last-activity order, so this stops at the first live
        /// one.
        private mutating func evictStale(now: Int64) {
            let timeout = timeoutNanoseconds
            while let idle = datagrams.withOldest({ _, datagram in
                ReassemblyClock.isIdle(last: datagram.lastActivity, now: now, timeout: timeout)
            }), idle {
                datagrams.removeOldest()
            }
        }
    }
}
