import Foundation
import SwiftPacketCore

/// Identifies one direction of a TCP conversation — the half-stream carrying
/// bytes from a specific source endpoint to a specific destination.
public struct TCPStreamKey: Hashable, Sendable, CustomStringConvertible {
    /// The directional network flow (source → destination IP).
    public let network: Flow
    /// The directional transport flow (source → destination port).
    public let transport: Flow

    public init(network: Flow, transport: Flow) {
        self.network = network
        self.transport = transport
    }

    /// The bidirectional connection this half-stream belongs to; equal for
    /// both directions.
    public var connection: ConnectionKey {
        ConnectionKey(network: network, transport: transport, proto: .tcp)
    }

    /// The key for the opposite direction.
    public var reversed: TCPStreamKey {
        TCPStreamKey(network: network.reversed, transport: transport.reversed)
    }

    public var description: String { "\(network) \(transport)" }
}

/// A run of in-order stream bytes produced by ``TCPReassembler``.
public struct TCPSegmentDelivery: Sendable {
    /// The half-stream (direction) these bytes belong to.
    public let stream: TCPStreamKey
    /// The reassembled, in-order bytes. Empty when ``isEnd`` marks a bare
    /// teardown or ``gapLength`` reports a skipped hole with no trailing data.
    ///
    /// - Important: Often a slice of the packet's own bytes rather than a
    ///   copy, so its `startIndex` is usually not zero: index it from
    ///   `data.startIndex` (or iterate it) rather than from `0`. On the
    ///   borrowed-buffer path (``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
    ///   with ``PacketBufferOwnership/borrowed``) a slice aliases the borrowed
    ///   receive buffer and is valid only inside the borrow callback; copy it
    ///   (`Data(delivery.data)`) to keep it.
    public let data: Data
    /// The absolute TCP sequence number of the first byte of ``data``.
    public let sequenceNumber: UInt32
    /// Bytes of unrecoverable gap that immediately precede ``data`` (data that
    /// was never captured and has been skipped). Zero in the normal case.
    public let gapLength: Int
    /// Whether the stream closed here (FIN or RST seen and drained).
    public let isEnd: Bool
    /// Where the engine keeps the stream, so that an engine built on it can
    /// keep its own state in the same place (see `SlotTable`).
    let slot: Int

    /// Whether a gap preceded these bytes.
    public var hasGap: Bool { gapLength > 0 }
}


/// Reassembles TCP segments into ordered, per-direction byte streams.
///
/// Feed every packet through ``process(_:now:)``; the reassembler tracks each
/// half-connection's sequence space, delivers bytes in order, buffers
/// out-of-order segments, discards retransmits and already-seen overlaps, and
/// reports teardown on FIN/RST. Call ``flush(force:now:)`` periodically to
/// skip past unrecoverable gaps (data that was dropped by the capture) and to
/// evict idle streams, and ``close(now:)`` at end-of-capture to drain
/// everything.
///
/// Capture starting mid-connection is handled: a stream with no observed SYN
/// simply adopts the first segment's sequence number as its origin.
///
/// Timeouts follow packet time: a packet decoded from a `CapturedPacket`
/// carries its capture timestamp, and that is "now" unless you pass one, so
/// replaying an old capture ages streams by the capture's clock. See
/// ``Engine`` for the full rules.
///
/// An `actor` that owns one ``Engine`` and forwards every call to it (one
/// actor hop per call). Deliveries are returned to the caller rather than
/// pushed to a delegate, which keeps ordering explicit and sidesteps
/// re-entrancy. A single-threaded decode loop can use ``Engine`` directly and
/// skip the hop.
public actor TCPReassembler {
    /// Policy controlling how overlapping out-of-order TCP segments are
    /// resolved while buffered prior to delivery.
    public enum OverlapPolicy: Sendable, Hashable {
        /// Earlier-arriving buffered bytes win overlaps (default).
        case firstWins
        /// Later-arriving buffered bytes overwrite overlapping ranges of
        /// previously buffered (not yet delivered) segments.
        case lastWins
    }

    /// Limits and policy shared by ``TCPReassembler`` and its ``Engine`` (and
    /// by the stream assemblers built on them).
    public struct Configuration: Sendable {
        /// Most out-of-order bytes to buffer per half-stream before forcing a
        /// gap flush.
        public var maximumBufferedBytes: Int
        /// How long a half-stream may be idle before eviction, in seconds of
        /// packet time (see ``TCPReassembler/Engine``).
        public var streamTimeout: TimeInterval
        /// Most half-streams to track at once; beyond it the least recently
        /// active stream is dropped (O(1) per eviction). If a dropped stream
        /// carries on, it is picked up again from its next segment, like a
        /// capture that starts mid-connection; the bytes in between are not
        /// reported as a gap.
        public var maximumStreams: Int
        /// How overlapping buffered out-of-order segments are resolved.
        public var overlapPolicy: OverlapPolicy

        public init(
            maximumBufferedBytes: Int = 4 << 20,
            streamTimeout: TimeInterval = 60,
            maximumStreams: Int = 65_536,
            overlapPolicy: OverlapPolicy = .firstWins
        ) {
            self.maximumBufferedBytes = maximumBufferedBytes
            self.streamTimeout = streamTimeout
            self.maximumStreams = maximumStreams
            self.overlapPolicy = overlapPolicy
        }
    }

    private var engine: Engine

    public init(configuration: Configuration = Configuration()) {
        self.engine = Engine(configuration: configuration)
    }

    /// The number of half-streams currently tracked.
    public var streamCount: Int { engine.streamCount }

    /// Processes one packet; returns any in-order bytes it made deliverable.
    ///
    /// A packet with no TCP layer, or a TCP layer with no network/port flow,
    /// yields no deliveries.
    ///
    /// - Parameter now: the packet's time. When `nil` (the default) the
    ///   packet's capture timestamp is used, then the latest time already
    ///   seen, then the wall clock (see ``Engine``).
    public func process(_ packet: Packet, now: Date? = nil) -> [TCPSegmentDelivery] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds since the Unix
    /// epoch.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [TCPSegmentDelivery] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder`. The stack must own its
    /// bytes (decoded from a `CapturedPacket` or `Data`): a stack decoded from
    /// a `BorrowedPacketView` cannot outlive its synchronous borrow callback,
    /// so feed those to an ``Engine`` inside the callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [TCPSegmentDelivery] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Skips past unrecoverable gaps and evicts idle streams.
    ///
    /// - Parameters:
    ///   - force: when `true`, every stream with buffered data waiting behind
    ///     a gap is advanced to its next available bytes (reporting the
    ///     skipped ``TCPSegmentDelivery/gapLength``), even if not yet idle.
    ///     Use this when a stream has stalled and you would rather have the
    ///     bytes after the hole than wait for data that was dropped by the
    ///     capture.
    ///   - now: the time to measure idleness against; `nil` uses the latest
    ///     packet time seen (the wall clock if none has been).
    public func flush(force: Bool = false, now: Date? = nil) -> [TCPSegmentDelivery] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [TCPSegmentDelivery] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains and removes every stream (end of capture).
    public func close(now: Date? = nil) -> [TCPSegmentDelivery] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [TCPSegmentDelivery] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension TCPReassembler {
    /// The synchronous TCP reassembly engine behind ``TCPReassembler``: the
    /// same state and results, as a value you own and call without `await`.
    ///
    /// Use it from a single-threaded decode loop, or embed it in your own
    /// state (the stream assemblers embed one each). Every method is
    /// `mutating` and returns or appends its deliveries; nothing is
    /// delivered asynchronously.
    ///
    /// ```swift
    /// var tcp = TCPReassembler.Engine()
    /// var deliveries: [TCPSegmentDelivery] = []
    /// for captured in packets {
    ///     deliveries.removeAll(keepingCapacity: true)
    ///     tcp.process(captured.decoded(using: .standard), into: &deliveries)
    ///     for delivery in deliveries { consume(delivery) }
    /// }
    /// let rest = tcp.close()
    /// ```
    ///
    /// ## Thread safety
    ///
    /// An engine is a plain value with no internal locking: it is `Sendable`
    /// (you can move it between tasks), but one instance must not be mutated
    /// from two threads at once. Wrap it in your own isolation (an actor, a
    /// mutex, a serial queue) or use the ``TCPReassembler`` actor.
    ///
    /// ## Time
    ///
    /// Time is `Int64` nanoseconds since the Unix epoch, the scale of
    /// `CaptureInfo.timestampNanoseconds`. A call's time is the explicit
    /// `nowNanoseconds` if given, else the packet's capture timestamp, else
    /// the latest time the engine has seen, else (only before any timestamp
    /// has been seen) the wall clock. `flush` and `close` without a time use
    /// the latest time seen. The engine's clock is the maximum time seen: a
    /// segment stamped earlier than it (merged or non-monotonic captures)
    /// counts as active at the current clock time, so one early timestamp can
    /// neither underflow an idle check nor evict everything. If 16 times in a
    /// row are more than the timeout behind the clock, it moves back to them,
    /// so one bogus far-future timestamp cannot disable idle eviction.
    ///
    /// ## Where streams begin and end
    ///
    /// A FIN or RST ends a half-stream, and the engine remembers it for the
    /// stream timeout (up to `maximumStreams` of them), so the final ACK and
    /// late retransmits are ignored instead of starting a new stream. Data past
    /// the end is still delivered, as a new stream picked up mid-connection,
    /// because a RST may have been injected and the connection still alive. A SYN
    /// with a new initial sequence number means the addresses and ports are
    /// being reused: a stream still tracked under them is drained and ended
    /// first, then the new one starts.
    ///
    /// ## Input
    ///
    /// ``process(_:nowNanoseconds:into:)`` takes a decoded `Packet`;
    /// ``process(_:ownership:nowNanoseconds:into:)`` takes a `DecodedStack`
    /// from `StackDecoder`, keyed by the stack's own flow accessors (the
    /// innermost IP header when tunneled, where the `Packet` path keys on the
    /// outermost). Out-of-order segments are retained as slices of the
    /// packet's bytes, except on the ``PacketBufferOwnership/borrowed`` path,
    /// where they are copied first.
    ///
    /// ## Cost
    ///
    /// An in-order segment on a stream with nothing buffered is delivered
    /// directly as a slice of the payload, without touching the out-of-order
    /// buffer. Buffered segments are kept sorted by sequence number, so
    /// draining takes them from the end. Stream lookup is a hash probe and
    /// the stream cap evicts the least recently active stream in O(1); idle
    /// eviction happens only in ``flush(force:nowNanoseconds:into:)`` and
    /// visits the idle streams (all streams when `force` is `true`).
    public struct Engine: Sendable {
        /// One out-of-order segment awaiting its turn.
        fileprivate struct Segment: Sendable {
            let sequence: UInt32
            let data: Data
            /// Arrival order within the stream; earliest wins ties under
            /// ``OverlapPolicy/firstWins``.
            let arrival: UInt64
        }

        fileprivate struct HalfStream: Sendable {
            let key: TCPStreamKey
            /// Where the stream is in the table.
            var slot: Int
            /// Next in-order absolute sequence number expected; `nil` until the
            /// first segment (or SYN) fixes the origin.
            var nextSequence: UInt32?
            /// The first `nextSequence` this stream had.
            var origin: UInt32?
            /// Where data starts according to the SYN (its number plus one);
            /// `nil` when no SYN has been seen.
            var synSequence: UInt32?
            /// Buffered segments sorted by *descending* sequence number (ties:
            /// latest arrival first), so the next to drain is at the end.
            var buffered: [Segment] = []
            var bufferedBytes = 0
            var arrivals: UInt64 = 0
            /// Absolute sequence position of a seen FIN, if any.
            var finSequence: UInt32?
            var closed = false
            var lastActivity: Int64
        }

        /// What is remembered about a half-stream after it ended, so that its
        /// stragglers (the last ACK, retransmits) are recognized instead of
        /// starting a new stream.
        fileprivate struct ClosedStream: Sendable {
            /// The sequence number after everything the stream delivered (and
            /// its FIN, if it had one); for a RST with no stream to end, the
            /// RST's own.
            let finalSequence: UInt32
            /// Whether anything before `finalSequence` was tracked, so that
            /// bytes before it are known to be repeats.
            let wasTracked: Bool
            let synSequence: UInt32?
            var lastActivity: Int64
        }

        /// A stream that is no longer tracked, and where it was.
        struct StreamPlace: Sendable {
            let key: TCPStreamKey
            let slot: Int
        }

        /// How far from a closed stream's final sequence number a segment may
        /// end and still be taken for a straggler. Far wider than any normal
        /// send window, yet a small part (under 1%) of the sequence space, so
        /// a new connection whose SYN was missed is rarely mistaken for one.
        private static let stragglerWindow: UInt32 = 1 << 24
        /// How far before the first captured data a SYN may start and still be
        /// that stream's own, captured late.
        fileprivate static let lateSYNWindow: UInt32 = 1 << 20

        /// The limits and overlap policy this engine was created with.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var streams = LRUTable<StreamAddress, HalfStream>()
        /// Recently ended streams: at most `maximumStreams`, each kept for the
        /// stream timeout.
        private var closed = LRUTable<StreamAddress, ClosedStream>()
        /// Streams the cap evicted since ``takeEvicted()``, recorded only for
        /// an owning stream engine (which must drop its own state for them).
        var recordsEvictions = false
        private var evicted: [StreamPlace] = []
        private var clock: ReassemblyClock

        public init(configuration: Configuration = Configuration()) {
            self.configuration = configuration
            self.timeoutNanoseconds = ReassemblyClock.nanoseconds(configuration.streamTimeout)
            self.clock = ReassemblyClock(timeout: timeoutNanoseconds)
        }

        /// The number of half-streams currently tracked.
        public var streamCount: Int { streams.count }

        mutating func reserveCapacity(_ count: Int) {
            let limit = min(count, configuration.maximumStreams)
            streams.reserveCapacity(limit)
            closed.reserveCapacity(limit)
        }

        // MARK: Public entry points

        /// Processes one packet, appending any deliveries it made possible to
        /// `deliveries` (which is not cleared first).
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into deliveries: inout [TCPSegmentDelivery]
        ) {
            guard let segment = TCPInput(packet) else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &deliveries)
        }

        /// Processes one packet and returns the deliveries it made possible.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [TCPSegmentDelivery] {
            var out: [TCPSegmentDelivery] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &out)
            return out
        }

        /// Processes a stack filled by `StackDecoder`, appending deliveries to
        /// `deliveries`.
        ///
        /// - Parameter ownership: whether the stack's bytes may be retained
        ///   as slices (``PacketBufferOwnership/owned``) or must be copied
        ///   when retained (``PacketBufferOwnership/borrowed``, the default).
        ///   On the borrowed path the returned deliveries may alias the
        ///   borrowed buffer: use them before the borrow callback returns.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into deliveries: inout [TCPSegmentDelivery]
        ) {
            guard let segment = TCPInput(stack) else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: ownership == .borrowed, into: &deliveries)
        }

        /// Processes a stack filled by `StackDecoder` and returns the
        /// deliveries (see ``process(_:ownership:nowNanoseconds:into:)``).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [TCPSegmentDelivery] {
            var out: [TCPSegmentDelivery] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &out)
            return out
        }

        /// Skips past unrecoverable gaps and evicts idle streams, appending
        /// the resulting deliveries (see ``TCPReassembler/flush(force:now:)``).
        /// Results are ordered by stream, least recently active first.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into deliveries: inout [TCPSegmentDelivery]
        ) {
            flush(force: force, at: resolve(nowNanoseconds, nil), into: &deliveries)
        }

        /// Skips past unrecoverable gaps and evicts idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [TCPSegmentDelivery] {
            var out: [TCPSegmentDelivery] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &out)
            return out
        }

        /// Drains and removes every stream (end of capture), appending the
        /// deliveries, least recently active stream first.
        public mutating func close(nowNanoseconds: Int64? = nil, into deliveries: inout [TCPSegmentDelivery]) {
            _ = resolve(nowNanoseconds, nil)
            closeAll(into: &deliveries)
        }

        /// Drains and removes every stream (end of capture).
        public mutating func close(nowNanoseconds: Int64? = nil) -> [TCPSegmentDelivery] {
            var out: [TCPSegmentDelivery] = []
            close(nowNanoseconds: nowNanoseconds, into: &out)
            return out
        }

        // MARK: Composition (used by the stream engines, which own the clock)

        @inline(__always)
        private mutating func resolve(_ explicit: Int64?, _ packet: Int64?) -> Int64 {
            let (now, adjustment) = clock.advance(explicit: explicit, packet: packet)
            if adjustment != .none { restamp(adjustment, now: now) }
            return now
        }

        /// Adjusts every last-activity time after the owning clock jumped.
        mutating func restamp(_ adjustment: ReassemblyClock.Adjustment, now: Int64) {
            streams.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) }
            closed.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) }
        }

        var hasEvictions: Bool { !evicted.isEmpty }

        /// The streams evicted by the cap since the last call.
        mutating func takeEvicted() -> [StreamPlace] {
            if evicted.isEmpty { return [] }
            defer { evicted.removeAll(keepingCapacity: true) }
            return evicted
        }

        // MARK: Connection boundaries

        /// Whether `tcp` is left over from a stream that has already ended: a
        /// retransmit of delivered bytes, a bare ACK such as the final one, a
        /// repeated RST. Such segments carry nothing new. Data past the end is
        /// not a straggler, and neither is a SYN with a different initial
        /// sequence number, which starts a new connection.
        ///
        /// A straggler counts as activity: the stream stays remembered while
        /// they keep coming, as they do for as long as the other direction of a
        /// half-closed connection carries data.
        mutating func takeStraggler(_ tcp: TCPInput, now: Int64) -> Bool {
            guard !closed.isEmpty, let slot = closed.slot(for: tcp.address), isRepeat(tcp, of: slot, now: now) else {
                return false
            }
            closed[slot].lastActivity = now
            closed.touch(slot)
            return true
        }

        /// Whether `tcp` has nothing that the ended stream in `slot` did not.
        private func isRepeat(_ tcp: TCPInput, of slot: Int, now: Int64) -> Bool {
            let ended = closed[slot]
            if ReassemblyClock.isIdle(last: ended.lastActivity, now: now, timeout: timeoutNanoseconds) {
                return false
            }
            if tcp.rst { return true }
            if tcp.syn { return ended.synSequence == tcp.sequenceNumber &+ 1 }
            let end = tcp.sequenceNumber &+ UInt32(tcp.payload.count) &+ (tcp.fin ? 1 : 0)
            let past = Int32(bitPattern: end &- ended.finalSequence)
            let carriesNothingNew = tcp.payload.isEmpty || (ended.wasTracked && past <= 0)
            return carriesNothingNew && past.magnitude <= Self.stragglerWindow
        }

        /// Where the stream of `address` is tracked, if it is; valid until it
        /// ends. A tracked stream is never also a remembered, ended one.
        func slot(for address: StreamAddress) -> Int? { streams.slot(for: address) }

        /// Whether `tcp` is the SYN of a new connection reusing the addresses
        /// and ports of the stream tracked in `slot`.
        func startsNewConnection(_ tcp: TCPInput, on slot: Int) -> Bool {
            streams[slot].isEnded(byNewConnection: tcp)
        }

        /// Whether the stream of `address` ended recently enough to still be
        /// remembered.
        func hasEnded(_ address: StreamAddress) -> Bool { closed.slot(for: address) != nil }

        /// When `tcp` is the SYN with which a client starts a new connection on
        /// addresses and ports used before, ends both directions of the old one
        /// and returns `true`.
        mutating func endConnection(
            reusedBy tcp: TCPInput, now: Int64, into out: inout [TCPSegmentDelivery]
        ) -> Bool {
            guard tcp.syn, !tcp.ack, !tcp.rst else { return false }
            if let slot = streams.slot(for: tcp.address) {
                guard startsNewConnection(tcp, on: slot) else { return false }
            } else {
                guard let ended = closed.slot(for: tcp.address), !isRepeat(tcp, of: ended, now: now) else {
                    return false
                }
            }
            finish(tcp.address, now: now, reportingEnd: true, into: &out)
            finish(tcp.address.reversed, now: now, reportingEnd: true, into: &out)
            return true
        }

        /// Ends a tracked stream from outside: delivers what is buffered (gaps
        /// reported) and, with `reportingEnd`, its end.
        mutating func finish(
            _ address: StreamAddress, now: Int64, reportingEnd: Bool, into out: inout [TCPSegmentDelivery]
        ) {
            guard let slot = streams.slot(for: address) else { return }
            streams[slot].end(reportingEnd: reportingEnd, out: &out)
            remember(address, streams.remove(at: slot), fallback: 0, now: now)
        }

        /// Records that `stream` has ended.
        private mutating func remember(_ address: StreamAddress, _ stream: HalfStream, fallback: UInt32, now: Int64) {
            closed.append(
                address,
                ClosedStream(
                    finalSequence: stream.finSequence.map { $0 &+ 1 } ?? stream.nextSequence ?? fallback,
                    wasTracked: stream.nextSequence != nil,
                    synSequence: stream.synSequence, lastActivity: now))
            while closed.count > configuration.maximumStreams { closed.removeOldest() }
        }

        /// Ingests one TCP segment at an already-resolved time.
        mutating func ingest(
            _ tcp: TCPInput, now: Int64, copyRetained: Bool, into out: inout [TCPSegmentDelivery]
        ) {
            ingest(tcp, slot: streams.slot(for: tcp.address), now: now, copyRetained: copyRetained, into: &out)
        }

        /// The same, for a caller that has looked up ``slot(for:)`` already.
        mutating func ingest(
            _ tcp: TCPInput, slot tracked: Int?, now: Int64, copyRetained: Bool,
            into out: inout [TCPSegmentDelivery]
        ) {
            let slot: Int
            if let tracked {
                slot = tracked
                if tcp.syn, streams[slot].isEnded(byNewConnection: tcp) {
                    streams[slot].end(reportingEnd: true, out: &out)
                    streams[slot] = HalfStream(key: tcp.stream, slot: slot, lastActivity: now)
                } else {
                    streams[slot].lastActivity = now
                }
            } else {
                if takeStraggler(tcp, now: now) { return }
                var stream = HalfStream(key: tcp.stream, slot: -1, lastActivity: now)
                if !closed.isEmpty, let ended = closed.slot(for: tcp.address) {
                    let last = closed.remove(at: ended)
                    if !ReassemblyClock.isIdle(last: last.lastActivity, now: now, timeout: timeoutNanoseconds) {
                        stream.resume(last, with: tcp)
                    }
                }
                slot = streams.insert(tcp.address, stream)
                streams[slot].slot = slot
            }

            streams[slot].ingest(tcp, copyRetained: copyRetained, limits: configuration, out: &out)

            if streams[slot].closed {
                remember(tcp.address, streams.remove(at: slot), fallback: tcp.sequenceNumber, now: now)
            } else if tracked != nil {
                streams.touch(slot)
            } else {
                while streams.count > configuration.maximumStreams, let oldest = streams.oldest {
                    if recordsEvictions {
                        evicted.append(StreamPlace(key: streams[oldest].key, slot: oldest))
                    }
                    streams.remove(at: oldest)
                }
            }
        }

        /// ``flush(force:nowNanoseconds:into:)`` at an already-resolved time.
        mutating func flush(force: Bool, at now: Int64, into out: inout [TCPSegmentDelivery]) {
            // Streams are ordered by last activity, so the idle ones form a
            // prefix. Ingest keeps every stream within maximumBufferedBytes,
            // so without `force` nothing past that prefix needs work.
            while let slot = closed.oldest,
                ReassemblyClock.isIdle(last: closed[slot].lastActivity, now: now, timeout: timeoutNanoseconds)
            {
                closed.remove(at: slot)
            }
            while let slot = streams.oldest,
                ReassemblyClock.isIdle(last: streams[slot].lastActivity, now: now, timeout: timeoutNanoseconds)
            {
                // Drains everything buffered, so the stream goes either way.
                streams[slot].end(reportingEnd: true, out: &out)
                if streams[slot].finSequence != nil {
                    remember(streams.key(at: slot), streams[slot], fallback: 0, now: now)
                }
                streams.remove(at: slot)
            }
            guard force else { return }
            for slot in streams.slotsOldestFirst() {
                streams[slot].skipGap(toEnd: true, out: &out)
                if streams[slot].closed {
                    remember(streams.key(at: slot), streams.remove(at: slot), fallback: 0, now: now)
                }
            }
        }

        /// Drains and removes every stream. Returns where they were, least
        /// recently active first.
        @discardableResult
        mutating func closeAll(into out: inout [TCPSegmentDelivery]) -> [StreamPlace] {
            let places = streams.slotsOldestFirst().map { StreamPlace(key: streams[$0].key, slot: $0) }
            for place in places {
                streams[place.slot].skipGap(drainAll: true, toEnd: true, out: &out)
            }
            streams.removeAll()
            closed.removeAll()
            return places
        }
    }
}

// MARK: - One half-stream

extension TCPReassembler.Engine.HalfStream {
    fileprivate typealias Segment = TCPReassembler.Engine.Segment
    fileprivate typealias Limits = TCPReassembler.Configuration

    /// Starts this new stream where the ended one, `last`, stopped if `tcp`
    /// repeats its last bytes before going on (after an injected RST, say).
    fileprivate mutating func resume(_ last: TCPReassembler.Engine.ClosedStream, with tcp: TCPInput) {
        guard last.wasTracked, !tcp.syn, !tcp.rst, Self.lt(tcp.sequenceNumber, last.finalSequence),
            last.finalSequence &- tcp.sequenceNumber < UInt32(tcp.payload.count)
        else { return }
        nextSequence = last.finalSequence
        origin = last.finalSequence
    }

    /// Ends the stream, after a hole of `gap` bytes. What is buffered beyond
    /// the end is not part of it.
    private mutating func close(at sequence: UInt32, gap: Int = 0, out: inout [TCPSegmentDelivery]) {
        closed = true
        buffered.removeAll()
        bufferedBytes = 0
        out.append(
            TCPSegmentDelivery(
                stream: key, data: Data(), sequenceNumber: sequence, gapLength: gap, isEnd: true, slot: slot))
    }

    /// Whether `tcp` is the SYN of a new connection that reuses this stream's
    /// addresses and ports.
    fileprivate func isEnded(byNewConnection tcp: TCPInput) -> Bool {
        guard tcp.syn, !tcp.rst, let origin else { return false }
        let start = tcp.sequenceNumber &+ 1
        if let synSequence { return start != synSequence }
        return origin &- start > TCPReassembler.Engine.lateSYNWindow
    }

    /// Delivers what is buffered (gaps reported) and, with `reportingEnd`, the
    /// stream's end.
    fileprivate mutating func end(
        reportingEnd: Bool, out: inout [TCPSegmentDelivery]
    ) {
        skipGap(drainAll: true, toEnd: true, out: &out)
        guard !closed else { return }
        if reportingEnd {
            close(at: nextSequence ?? 0, out: &out)
        } else {
            closed = true
        }
    }

    // MARK: Sequence arithmetic (32-bit modular, RFC 1982)

    @inline(__always)
    private static func lt(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) < 0
    }
    @inline(__always)
    private static func le(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) <= 0
    }

    // MARK: Ingest

    /// Takes in one segment, delivering what it makes contiguous.
    fileprivate mutating func ingest(
        _ tcp: TCPInput, copyRetained: Bool, limits: Limits,
        out: inout [TCPSegmentDelivery]
    ) {
        if tcp.rst {
            // Abort the half-stream immediately, buffered segments and all.
            close(at: tcp.sequenceNumber, out: &out)
            return
        }

        // The SYN occupies one sequence number; data begins at seq+1.
        var dataSequence = tcp.sequenceNumber
        if tcp.syn {
            dataSequence = tcp.sequenceNumber &+ 1
            synSequence = dataSequence
        }
        if nextSequence == nil {
            // The SYN fixes the origin; in a mid-stream capture, the first
            // segment seen does.
            nextSequence = dataSequence
            origin = dataSequence
        }

        let payload = tcp.payload
        if let next = nextSequence, next == origin, dataSequence == next &+ 1, synSequence == nil,
            buffered.isEmpty, !payload.isEmpty || tcp.fin
        {
            // The capture began with a keep-alive probe, which has the number
            // of a byte already sent.
            nextSequence = dataSequence
            origin = dataSequence
        }
        // Ignore FINs behind delivered data. A retransmission cannot push
        // an already pending close farther into the stream.
        if tcp.fin, let next = nextSequence {
            let end = dataSequence &+ UInt32(payload.count) &+ UInt32(tcp.uncaptured)
            if Self.le(next, end), finSequence.map({ Self.lt(end, $0) }) ?? true {
                finSequence = end
            }
        }

        if !payload.isEmpty {
            if buffered.isEmpty, let next = nextSequence, Self.le(dataSequence, next) {
                // Fast path: nothing buffered and the segment starts at or
                // before the next expected byte. Deliver its fresh part
                // straight from the payload (a retransmit has none).
                let end = dataSequence &+ UInt32(payload.count)
                if Self.lt(next, end) {
                    let fresh = next == dataSequence ? payload : payload.dropFirst(Int(next &- dataSequence))
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: fresh, sequenceNumber: next, gapLength: 0, isEnd: false, slot: slot))
                    nextSequence = end
                }
            } else {
                insert(dataSequence, payload, copy: copyRetained, policy: limits.overlapPolicy)
                drain(out: &out)
                // Enforce the per-stream buffer cap on ingest (not only on
                // flush) so a lossy or malicious stream cannot grow
                // unboundedly.
                while bufferedBytes > limits.maximumBufferedBytes, !buffered.isEmpty {
                    skipGap(out: &out)
                }
            }
        }

        // A FIN whose sequence has been reached closes the stream. So does one
        // with only its own cut-off bytes missing: they will not come.
        if !closed, let fin = finSequence, let next = nextSequence {
            if Self.le(fin, next) {
                close(at: next, out: &out)
            } else if tcp.uncaptured > 0, fin == next &+ UInt32(tcp.uncaptured) {
                close(at: fin, gap: tcp.uncaptured, out: &out)
            }
        }
    }

    /// The index at which a segment starting at `sequence` keeps
    /// `buffered` sorted descending (after every segment that starts
    /// later, before every segment that starts at the same place or
    /// earlier, so equal starts stay latest-arrival-first).
    private static func insertionIndex(_ sequence: UInt32, in buffered: [Segment]) -> Int {
        var low = 0
        var high = buffered.count
        while low < high {
            let mid = (low + high) / 2
            if lt(sequence, buffered[mid].sequence) { low = mid + 1 } else { high = mid }
        }
        return low
    }

    /// Buffers a segment, applying ``Configuration/overlapPolicy`` when it
    /// overlaps already buffered segments.
    private mutating func insert(
        _ sequence: UInt32, _ data: Data, copy: Bool, policy: TCPReassembler.OverlapPolicy
    ) {
        let arrival = arrivals
        arrivals &+= 1
        if policy == .lastWins {
            // Trim any already-delivered prefix before clipping buffered
            // segments.
            var newStart = sequence
            var newData = data
            if let next = nextSequence, Self.lt(newStart, next) {
                let end = newStart &+ UInt32(newData.count)
                if Self.le(end, next) {
                    return  // Pure retransmit behind nextSequence; ignore.
                }
                newData = newData.dropFirst(Int(next &- newStart))
                newStart = next
            }
            guard !newData.isEmpty else { return }
            if copy { newData = Data(newData) }
            let newEnd = newStart &+ UInt32(newData.count)

            // Buffered segments never overlap under lastWins (each insert
            // clips them), so those this one overlaps are neighbours, and
            // clipping them in place keeps the descending order.
            let first = Self.insertionIndex(newEnd &- 1, in: buffered)
            var end = first
            var kept: [Segment] = []
            while end < buffered.count {
                let old = buffered[end]
                let oldStart = old.sequence
                let oldEnd = oldStart &+ UInt32(old.data.count)
                guard Self.lt(newStart, oldEnd) else { break }
                bufferedBytes -= old.data.count
                if Self.lt(newEnd, oldEnd) {
                    let right = old.data.dropFirst(Int(newEnd &- oldStart))
                    kept.append(Segment(sequence: newEnd, data: right, arrival: old.arrival))
                    bufferedBytes += right.count
                }
                if Self.lt(oldStart, newStart) {
                    let left = old.data.prefix(Int(newStart &- oldStart))
                    kept.append(Segment(sequence: oldStart, data: left, arrival: old.arrival))
                    bufferedBytes += left.count
                }
                end += 1
            }
            let segment = Segment(sequence: newStart, data: newData, arrival: arrival)
            bufferedBytes += newData.count
            if kept.isEmpty && first == end {
                buffered.insert(segment, at: first)
            } else {
                kept.insert(segment, at: Self.insertionIndex(newStart, in: kept))
                buffered.replaceSubrange(first..<end, with: kept)
            }
        } else {
            let segment = Segment(sequence: sequence, data: copy ? Data(data) : data, arrival: arrival)
            buffered.insert(segment, at: Self.insertionIndex(sequence, in: buffered))
            bufferedBytes += data.count
        }
    }

    /// Delivers every buffered byte that is now contiguous from
    /// `nextSequence`, trimming overlaps and dropping pure retransmits.
    ///
    /// Segments starting at or before the next expected byte form a
    /// suffix of `buffered`; among them the live ones (ending after it)
    /// all carry that byte, and the earliest-arriving one is delivered, up to
    /// where one that arrived even earlier begins: the first-arrival rule of
    /// ``OverlapPolicy/firstWins``.
    private mutating func drain(out: inout [TCPSegmentDelivery]) {
        guard var next = nextSequence else { return }

        while true {
            var low = buffered.count
            while low > 0, Self.le(buffered[low - 1].sequence, next) { low -= 1 }
            guard low < buffered.count else { break }

            // Compact the suffix: drop fully-old segments (retransmits
            // behind `next`), pick the earliest arrival among the rest.
            var write = low
            var best = -1
            for read in low..<buffered.count {
                let segment = buffered[read]
                let end = segment.sequence &+ UInt32(segment.data.count)
                if Self.le(end, next) {
                    bufferedBytes -= segment.data.count
                    continue
                }
                if write != read { buffered[write] = segment }
                if best < 0 || segment.arrival < buffered[best].arrival { best = write }
                write += 1
            }
            buffered.removeLast(buffered.count - write)
            guard best >= 0 else { break }

            let segment = buffered.remove(at: best)
            bufferedBytes -= segment.data.count
            var fresh = segment.data.dropFirst(Int(next &- segment.sequence))
            let end = next &+ UInt32(fresh.count)
            var later = low - 1
            while later >= 0, Self.lt(buffered[later].sequence, end) {
                if buffered[later].arrival < segment.arrival {
                    // Stop there, and keep the rest: it may reach further.
                    let start = buffered[later].sequence
                    let rest = fresh.dropFirst(Int(start &- next))
                    fresh = fresh.prefix(Int(start &- next))
                    buffered.insert(
                        Segment(sequence: start, data: rest, arrival: segment.arrival),
                        at: Self.insertionIndex(start, in: buffered))
                    bufferedBytes += rest.count
                    break
                }
                later -= 1
            }
            out.append(
                TCPSegmentDelivery(
                    stream: key, data: fresh, sequenceNumber: next, gapLength: 0, isEnd: false, slot: slot))
            next = next &+ UInt32(fresh.count)
        }
        nextSequence = next
    }

    /// Advances past the gap at `nextSequence` to the earliest buffered
    /// segment, delivering it (and everything now contiguous). With
    /// `drainAll`, repeats until the buffer is empty. With `toEnd`, once
    /// nothing is buffered, skips what is missing before a FIN too.
    fileprivate mutating func skipGap(
        drainAll: Bool = false, toEnd: Bool = false, out: inout [TCPSegmentDelivery]
    ) {
        guard nextSequence != nil else { return }

        repeat {
            // The earliest segment (lowest sequence, earliest arrival
            // among equals) is the last element.
            guard let earliest = buffered.last else { break }
            let next = nextSequence!

            // If the earliest segment is already contiguous, a plain drain
            // handles it; otherwise report and skip the hole.
            if Self.lt(next, earliest.sequence) {
                let gap = Int(earliest.sequence &- next)
                nextSequence = earliest.sequence
                let mark = out.count
                drain(out: &out)
                if out.count > mark {
                    let first = out[mark]
                    out[mark] = TCPSegmentDelivery(
                        stream: key, data: first.data, sequenceNumber: first.sequenceNumber,
                        gapLength: gap, isEnd: first.isEnd, slot: slot)
                } else {
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: Data(), sequenceNumber: earliest.sequence,
                            gapLength: gap, isEnd: false, slot: slot))
                }
            } else {
                drain(out: &out)
            }
        } while drainAll && !buffered.isEmpty

        if !closed, let fin = finSequence, let next = nextSequence {
            if Self.le(fin, next) {
                close(at: next, out: &out)
            } else if toEnd, buffered.isEmpty {
                close(at: fin, gap: Int(fin &- next), out: &out)
            }
        }
    }
}
