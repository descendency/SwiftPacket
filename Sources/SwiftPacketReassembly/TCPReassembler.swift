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

        /// How far from a closed stream's final sequence number a segment may
        /// end and still be taken for a straggler. Far wider than any normal
        /// send window, yet a small part (under 1%) of the sequence space, so
        /// a new connection whose SYN was missed is rarely mistaken for one.
        private static let stragglerWindow: UInt32 = 1 << 24
        /// How far before the first captured data a SYN may start and still be
        /// that stream's own, captured late.
        private static let lateSYNWindow: UInt32 = 1 << 20

        /// The limits and overlap policy this engine was created with.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var streams = LRUTable<TCPStreamKey, HalfStream>()
        /// Recently ended streams: at most `maximumStreams`, each kept for the
        /// stream timeout.
        private var closed = LRUTable<TCPStreamKey, ClosedStream>()
        /// Streams the cap evicted since ``takeEvicted()``, recorded only for
        /// an owning stream engine (which must drop its own state for them).
        var recordsEvictions = false
        private var evicted: [TCPStreamKey] = []
        private var clock: ReassemblyClock

        public init(configuration: Configuration = Configuration()) {
            self.configuration = configuration
            self.timeoutNanoseconds = ReassemblyClock.nanoseconds(configuration.streamTimeout)
            self.clock = ReassemblyClock(timeout: timeoutNanoseconds)
        }

        /// The number of half-streams currently tracked.
        public var streamCount: Int { streams.count }

        // MARK: Public entry points

        /// Processes one packet, appending any deliveries it made possible to
        /// `deliveries` (which is not cleared first).
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into deliveries: inout [TCPSegmentDelivery]
        ) {
            guard let tcp = packet.layer(TCP.self),
                let network = packet.networkFlow,
                let transport = packet.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(
                tcp, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: false, into: &deliveries)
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
            guard let tcp = stack.tcp,
                let network = stack.networkFlow,
                let transport = stack.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(
                tcp, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: ownership == .borrowed, into: &deliveries)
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

        /// The streams evicted by the cap since the last call.
        mutating func takeEvicted() -> [TCPStreamKey] {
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
        func isStraggler(_ tcp: TCP, key: TCPStreamKey, now: Int64) -> Bool {
            if closed.isEmpty { return false }
            guard let ended = closed.peek(key),
                !ReassemblyClock.isIdle(last: ended.lastActivity, now: now, timeout: timeoutNanoseconds)
            else { return false }
            if tcp.rst { return true }
            if tcp.syn { return ended.synSequence == tcp.sequenceNumber &+ 1 }
            let end = tcp.sequenceNumber &+ UInt32(tcp.payload.count) &+ (tcp.fin ? 1 : 0)
            let past = Int32(bitPattern: end &- ended.finalSequence)
            let carriesNothingNew = tcp.payload.isEmpty || (ended.wasTracked && past <= 0)
            return carriesNothingNew && past.magnitude <= Self.stragglerWindow
        }

        /// Whether `tcp` is the SYN of a new connection reusing the addresses
        /// and ports of a stream still being tracked.
        func startsNewConnection(_ tcp: TCP, key: TCPStreamKey) -> Bool {
            guard tcp.syn, !tcp.rst else { return false }
            guard let stream = streams.peek(key) else { return false }
            return Self.isNewConnection(tcp, on: stream)
        }

        private static func isNewConnection(_ tcp: TCP, on stream: HalfStream) -> Bool {
            guard tcp.syn, !tcp.rst, let origin = stream.origin else { return false }
            let start = tcp.sequenceNumber &+ 1
            if let known = stream.synSequence { return start != known }
            return origin &- start > lateSYNWindow
        }

        /// Whether `key` ended recently enough to still be remembered.
        func hasEnded(_ key: TCPStreamKey) -> Bool { closed.peek(key) != nil }

        /// Ends a tracked stream from outside: delivers what is buffered (gaps
        /// reported) and, with `reportingEnd`, its end.
        mutating func finish(
            _ key: TCPStreamKey, now: Int64, reportingEnd: Bool, into out: inout [TCPSegmentDelivery]
        ) {
            guard var stream = streams.take(key) else { return }
            end(&stream, key: key, reportingEnd: reportingEnd, out: &out)
            remember(key, stream, fallback: 0, now: now)
        }

        private func end(
            _ stream: inout HalfStream, key: TCPStreamKey, reportingEnd: Bool,
            out: inout [TCPSegmentDelivery]
        ) {
            skipGap(&stream, key: key, drainAll: true, out: &out)
            guard !stream.closed else { return }
            stream.closed = true
            if reportingEnd {
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: Data(), sequenceNumber: stream.nextSequence ?? 0,
                        gapLength: 0, isEnd: true))
            }
        }

        /// Records that `stream` has ended.
        private mutating func remember(_ key: TCPStreamKey, _ stream: HalfStream, fallback: UInt32, now: Int64) {
            closed.append(
                key,
                ClosedStream(
                    finalSequence: stream.finSequence.map { $0 &+ 1 } ?? stream.nextSequence ?? fallback,
                    wasTracked: stream.nextSequence != nil,
                    synSequence: stream.synSequence, lastActivity: now))
            while closed.count > configuration.maximumStreams { closed.removeOldest() }
        }

        /// Ingests one TCP segment at an already-resolved time.
        mutating func ingest(
            _ tcp: TCP, key: TCPStreamKey, now: Int64, copyRetained: Bool,
            into out: inout [TCPSegmentDelivery]
        ) {
            // Take the stream out (not a copy) so `buffered` stays uniquely
            // referenced and is mutated in place; it is written back below
            // unless it closed.
            var stream: HalfStream
            if let tracked = streams.take(key) {
                stream = tracked
                if tcp.syn, Self.isNewConnection(tcp, on: stream) {
                    end(&stream, key: key, reportingEnd: true, out: &out)
                    stream = HalfStream(lastActivity: now)
                }
            } else {
                if isStraggler(tcp, key: key, now: now) { return }
                if !closed.isEmpty { _ = closed.take(key) }
                stream = HalfStream(lastActivity: now)
            }
            stream.lastActivity = now

            ingest(into: &stream, key: key, tcp: tcp, copyRetained: copyRetained, out: &out)

            if stream.closed && stream.buffered.isEmpty {
                remember(key, stream, fallback: tcp.sequenceNumber, now: now)
            } else {
                streams.append(key, stream)
                while streams.count > configuration.maximumStreams {
                    if let oldest = streams.removeOldest(), recordsEvictions { evicted.append(oldest.key) }
                }
            }
        }

        /// ``flush(force:nowNanoseconds:into:)`` at an already-resolved time.
        mutating func flush(force: Bool, at now: Int64, into out: inout [TCPSegmentDelivery]) {
            // Streams are ordered by last activity, so the idle ones form a
            // prefix. Ingest keeps every stream within maximumBufferedBytes,
            // so without `force` nothing past that prefix needs work.
            while let expired = closed.withOldest({ _, ended in
                ReassemblyClock.isIdle(last: ended.lastActivity, now: now, timeout: timeoutNanoseconds)
            }), expired {
                closed.removeOldest()
            }
            for key in streams.keysOldestFirst() {
                guard let last = streams.peek(key)?.lastActivity else { continue }
                let idle = ReassemblyClock.isIdle(last: last, now: now, timeout: timeoutNanoseconds)
                if !idle && !force { break }
                guard var stream = streams.take(key) else { continue }
                let overCap = stream.bufferedBytes > configuration.maximumBufferedBytes
                if force || idle || overCap {
                    skipGap(&stream, key: key, drainAll: idle, out: &out)
                }
                if stream.closed && stream.buffered.isEmpty {
                    remember(key, stream, fallback: 0, now: now)
                    continue  // already removed
                } else if idle && stream.buffered.isEmpty {
                    if !stream.closed {
                        out.append(
                            TCPSegmentDelivery(
                                stream: key, data: Data(),
                                sequenceNumber: stream.nextSequence ?? 0,
                                gapLength: 0, isEnd: true))
                    }
                    // already removed
                } else {
                    // Re-appending in oldest-first order keeps the relative
                    // order (and `lastActivity` is unchanged).
                    streams.append(key, stream)
                }
            }
        }

        /// Drains and removes every stream.
        mutating func closeAll(into out: inout [TCPSegmentDelivery]) {
            for key in streams.keysOldestFirst() {
                guard var stream = streams.take(key) else { continue }
                skipGap(&stream, key: key, drainAll: true, out: &out)
            }
            streams.removeAll()
            closed.removeAll()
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

        private func ingest(
            into stream: inout HalfStream, key: TCPStreamKey, tcp: TCP, copyRetained: Bool,
            out: inout [TCPSegmentDelivery]
        ) {
            if tcp.rst {
                // Abort the half-stream immediately and release any buffered
                // OOO segments so the entry is removed.
                stream.buffered.removeAll()
                stream.bufferedBytes = 0
                if !stream.closed {
                    stream.closed = true
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: Data(), sequenceNumber: tcp.sequenceNumber,
                            gapLength: 0, isEnd: true))
                }
                return
            }

            // The SYN occupies one sequence number; data begins at seq+1.
            var dataSequence = tcp.sequenceNumber
            if tcp.syn {
                dataSequence = tcp.sequenceNumber &+ 1
                stream.synSequence = dataSequence
            }
            if stream.nextSequence == nil {
                // The SYN fixes the origin; in a mid-stream capture, the first
                // segment seen does.
                stream.nextSequence = dataSequence
                stream.origin = dataSequence
            }

            let payload = tcp.payload
            if tcp.fin {
                stream.finSequence = dataSequence &+ UInt32(payload.count)
            }

            if !payload.isEmpty {
                if stream.buffered.isEmpty, let next = stream.nextSequence, Self.le(dataSequence, next) {
                    // Fast path: nothing buffered and the segment starts at or
                    // before the next expected byte. Deliver its fresh part
                    // straight from the payload (a retransmit has none).
                    let end = dataSequence &+ UInt32(payload.count)
                    if Self.lt(next, end) {
                        let fresh = payload.dropFirst(Int(next &- dataSequence))
                        out.append(
                            TCPSegmentDelivery(
                                stream: key, data: fresh, sequenceNumber: next, gapLength: 0, isEnd: false))
                        stream.nextSequence = end
                    }
                } else {
                    insert(dataSequence, payload, copy: copyRetained, into: &stream)
                    drain(&stream, key: key, out: &out)
                    // Enforce the per-stream buffer cap on ingest (not only on
                    // flush) so a lossy or malicious stream cannot grow
                    // unboundedly.
                    while stream.bufferedBytes > configuration.maximumBufferedBytes, !stream.buffered.isEmpty {
                        skipGap(&stream, key: key, out: &out)
                    }
                }
            }

            // A FIN whose sequence has been reached closes the stream.
            if let fin = stream.finSequence, let next = stream.nextSequence,
                Self.le(fin, next), !stream.closed
            {
                stream.closed = true
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: Data(), sequenceNumber: next, gapLength: 0, isEnd: true))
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
        private func insert(_ sequence: UInt32, _ data: Data, copy: Bool, into stream: inout HalfStream) {
            let arrival = stream.arrivals
            stream.arrivals &+= 1
            if configuration.overlapPolicy == .lastWins {
                // Trim any already-delivered prefix before clipping buffered
                // segments.
                var newStart = sequence
                var newData = data
                if let next = stream.nextSequence, Self.lt(newStart, next) {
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
                let first = Self.insertionIndex(newEnd &- 1, in: stream.buffered)
                var end = first
                var kept: [Segment] = []
                while end < stream.buffered.count {
                    let old = stream.buffered[end]
                    let oldStart = old.sequence
                    let oldEnd = oldStart &+ UInt32(old.data.count)
                    guard Self.lt(newStart, oldEnd) else { break }
                    stream.bufferedBytes -= old.data.count
                    if Self.lt(newEnd, oldEnd) {
                        let right = old.data.dropFirst(Int(newEnd &- oldStart))
                        kept.append(Segment(sequence: newEnd, data: right, arrival: old.arrival))
                        stream.bufferedBytes += right.count
                    }
                    if Self.lt(oldStart, newStart) {
                        let left = old.data.prefix(Int(newStart &- oldStart))
                        kept.append(Segment(sequence: oldStart, data: left, arrival: old.arrival))
                        stream.bufferedBytes += left.count
                    }
                    end += 1
                }
                let segment = Segment(sequence: newStart, data: newData, arrival: arrival)
                stream.bufferedBytes += newData.count
                if kept.isEmpty && first == end {
                    stream.buffered.insert(segment, at: first)
                } else {
                    kept.insert(segment, at: Self.insertionIndex(newStart, in: kept))
                    stream.buffered.replaceSubrange(first..<end, with: kept)
                }
            } else {
                let segment = Segment(sequence: sequence, data: copy ? Data(data) : data, arrival: arrival)
                stream.buffered.insert(segment, at: Self.insertionIndex(sequence, in: stream.buffered))
                stream.bufferedBytes += data.count
            }
        }

        /// Delivers every buffered byte that is now contiguous from
        /// `nextSequence`, trimming overlaps and dropping pure retransmits.
        ///
        /// Segments starting at or before the next expected byte form a
        /// suffix of `buffered`; among them the live ones (ending after it)
        /// all carry that byte, and the earliest-arriving one is delivered —
        /// the first-arrival rule of ``OverlapPolicy/firstWins``.
        private func drain(_ stream: inout HalfStream, key: TCPStreamKey, out: inout [TCPSegmentDelivery]) {
            guard var next = stream.nextSequence else { return }

            while true {
                var low = stream.buffered.count
                while low > 0, Self.le(stream.buffered[low - 1].sequence, next) { low -= 1 }
                guard low < stream.buffered.count else { break }

                // Compact the suffix: drop fully-old segments (retransmits
                // behind `next`), pick the earliest arrival among the rest.
                var write = low
                var best = -1
                for read in low..<stream.buffered.count {
                    let segment = stream.buffered[read]
                    let end = segment.sequence &+ UInt32(segment.data.count)
                    if Self.le(end, next) {
                        stream.bufferedBytes -= segment.data.count
                        continue
                    }
                    if write != read { stream.buffered[write] = segment }
                    if best < 0 || segment.arrival < stream.buffered[best].arrival { best = write }
                    write += 1
                }
                stream.buffered.removeLast(stream.buffered.count - write)
                guard best >= 0 else { break }

                let segment = stream.buffered.remove(at: best)
                stream.bufferedBytes -= segment.data.count
                let fresh = segment.data.dropFirst(Int(next &- segment.sequence))
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: fresh, sequenceNumber: next, gapLength: 0, isEnd: false))
                next = next &+ UInt32(fresh.count)
            }
            stream.nextSequence = next
        }

        /// Advances past the gap at `nextSequence` to the earliest buffered
        /// segment, delivering it (and everything now contiguous). With
        /// `drainAll`, repeats until the buffer is empty.
        private func skipGap(
            _ stream: inout HalfStream, key: TCPStreamKey, drainAll: Bool = false,
            out: inout [TCPSegmentDelivery]
        ) {
            guard stream.nextSequence != nil else { return }

            repeat {
                // The earliest segment (lowest sequence, earliest arrival
                // among equals) is the last element.
                guard let earliest = stream.buffered.last else { break }
                let next = stream.nextSequence!

                // If the earliest segment is already contiguous, a plain drain
                // handles it; otherwise report and skip the hole.
                if Self.lt(next, earliest.sequence) {
                    let gap = Int(earliest.sequence &- next)
                    stream.nextSequence = earliest.sequence
                    let mark = out.count
                    drain(&stream, key: key, out: &out)
                    if out.count > mark {
                        let first = out[mark]
                        out[mark] = TCPSegmentDelivery(
                            stream: key, data: first.data, sequenceNumber: first.sequenceNumber,
                            gapLength: gap, isEnd: first.isEnd)
                    } else {
                        out.append(
                            TCPSegmentDelivery(
                                stream: key, data: Data(), sequenceNumber: earliest.sequence,
                                gapLength: gap, isEnd: false))
                    }
                } else {
                    drain(&stream, key: key, out: &out)
                }
            } while drainAll && !stream.buffered.isEmpty

            if let fin = stream.finSequence, let next = stream.nextSequence,
                Self.le(fin, next), !stream.closed
            {
                stream.closed = true
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: Data(), sequenceNumber: next, gapLength: 0, isEnd: true))
            }
        }
    }
}
