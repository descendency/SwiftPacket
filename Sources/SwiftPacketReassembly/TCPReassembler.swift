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
/// Feed every packet through ``process(_:)``; the reassembler tracks each
/// half-connection's sequence space, delivers bytes in order, buffers
/// out-of-order segments, discards retransmits and already-seen overlaps, and
/// reports teardown on FIN/RST. Call ``flush(force:)`` periodically to skip
/// past unrecoverable gaps (data that was dropped by the capture) and to evict
/// idle streams, and ``close()`` at end-of-capture to drain everything.
///
/// Capture starting mid-connection is handled: a stream with no observed SYN
/// simply adopts the first segment's sequence number as its origin.
///
/// An `actor`; deliveries are returned to the caller rather than pushed to a
/// delegate, which keeps ordering explicit and sidesteps re-entrancy.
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

    public struct Configuration: Sendable {
        /// Most out-of-order bytes to buffer per half-stream before forcing a
        /// gap flush.
        public var maximumBufferedBytes: Int
        /// How long a half-stream may be idle before eviction.
        public var streamTimeout: TimeInterval
        /// Most half-streams to track at once.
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

    private var core: TCPReassemblerCore

    public init(configuration: Configuration = Configuration()) {
        self.core = TCPReassemblerCore(configuration: configuration)
    }

    /// The number of half-streams currently tracked.
    public var streamCount: Int { core.streamCount }

    /// Processes one packet; returns any in-order bytes it made deliverable.
    ///
    /// A packet with no TCP layer, or a TCP layer with no network/port flow,
    /// yields no deliveries.
    public func process(_ packet: Packet, now: Date = Date()) -> [TCPSegmentDelivery] {
        core.process(packet, now: now)
    }

    /// Skips past unrecoverable gaps and evicts idle streams.
    ///
    /// - Parameter force: when `true`, every stream with buffered data waiting
    ///   behind a gap is advanced to its next available bytes (reporting the
    ///   skipped ``TCPSegmentDelivery/gapLength``), even if not yet idle. Use
    ///   this when a stream has stalled and you would rather have the bytes
    ///   after the hole than wait for data that was dropped by the capture.
    public func flush(force: Bool = false, now: Date = Date()) -> [TCPSegmentDelivery] {
        core.flush(force: force, now: now)
    }

    /// Drains and removes every stream (end of capture).
    public func close(now: Date = Date()) -> [TCPSegmentDelivery] {
        core.close(now: now)
    }
}

/// Non-actor core engine shared by ``TCPReassembler`` and
/// ``TCPConnectionAssembler``, avoiding actor-hop reentrancy.
struct TCPReassemblerCore: Sendable {
    /// One out-of-order segment awaiting its turn.
    private struct Segment: Sendable {
        let sequence: UInt32
        let data: Data
    }

    private struct HalfStream: Sendable {
        /// Next in-order absolute sequence number expected; `nil` until the
        /// first segment (or SYN) fixes the origin.
        var nextSequence: UInt32?
        var buffered: [Segment] = []
        var bufferedBytes = 0
        /// Absolute sequence position of a seen FIN, if any.
        var finSequence: UInt32?
        var closed = false
        var lastActivity: Date
    }

    private let configuration: TCPReassembler.Configuration
    private var streams: [TCPStreamKey: HalfStream] = [:]

    init(configuration: TCPReassembler.Configuration) {
        self.configuration = configuration
    }

    var streamCount: Int { streams.count }

    // MARK: - Sequence arithmetic (32-bit modular, RFC 1982)

    private static func lt(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) < 0
    }
    private static func le(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) <= 0
    }

    // MARK: - Ingest

    mutating func process(_ packet: Packet, now: Date = Date()) -> [TCPSegmentDelivery] {
        guard let tcp = packet.layer(TCP.self),
            let network = packet.networkFlow,
            let transport = packet.transportFlow
        else { return [] }

        let key = TCPStreamKey(network: network, transport: transport)
        // Take the stream out (not a copy) so `buffered` stays uniquely
        // referenced and is mutated in place; both branches below write back
        // or drop it.
        var stream = streams.removeValue(forKey: key) ?? HalfStream(lastActivity: now)
        stream.lastActivity = now

        let deliveries = ingest(into: &stream, key: key, tcp: tcp)

        if stream.closed && stream.buffered.isEmpty {
            streams[key] = nil
        } else {
            streams[key] = stream
            enforceStreamCap()
        }
        return deliveries
    }

    private mutating func ingest(into stream: inout HalfStream, key: TCPStreamKey, tcp: TCP)
        -> [TCPSegmentDelivery]
    {
        var out: [TCPSegmentDelivery] = []

        if tcp.rst {
            // Abort the half-stream immediately and release any buffered OOO
            // segments so the entry is removed from `streams`.
            stream.buffered.removeAll()
            stream.bufferedBytes = 0
            if !stream.closed {
                stream.closed = true
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: Data(), sequenceNumber: tcp.sequenceNumber,
                        gapLength: 0, isEnd: true))
            }
            return out
        }

        // The SYN occupies one sequence number; data begins at seq+1.
        var dataSequence = tcp.sequenceNumber
        if tcp.syn {
            if stream.nextSequence == nil { stream.nextSequence = tcp.sequenceNumber &+ 1 }
            dataSequence = tcp.sequenceNumber &+ 1
        }
        if stream.nextSequence == nil {
            // Mid-stream capture: adopt this segment as the origin.
            stream.nextSequence = dataSequence
        }

        let payload = tcp.payload
        if tcp.fin {
            stream.finSequence = dataSequence &+ UInt32(payload.count)
        }

        if !payload.isEmpty {
            insert(Segment(sequence: dataSequence, data: payload), into: &stream)
            out.append(contentsOf: drain(&stream, key: key))
            // Enforce the per-stream buffer cap on ingest (not only on flush)
            // so a lossy or malicious stream cannot grow unboundedly.
            while stream.bufferedBytes > configuration.maximumBufferedBytes, !stream.buffered.isEmpty {
                out.append(contentsOf: skipGap(&stream, key: key))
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
        return out
    }

    /// Buffers an out-of-order (or in-order) segment, applying
    /// ``TCPReassembler/Configuration/overlapPolicy`` when overlapping already
    /// buffered segments.
    private func insert(_ segment: Segment, into stream: inout HalfStream) {
        if configuration.overlapPolicy == .lastWins {
            // Trim any already-delivered prefix before clipping buffered segments.
            var newStart = segment.sequence
            var newData = segment.data
            if let next = stream.nextSequence, Self.lt(newStart, next) {
                let end = newStart &+ UInt32(newData.count)
                if Self.le(end, next) {
                    return  // Pure retransmit behind nextSequence; ignore.
                }
                let trim = Int(next &- newStart)
                newData = Data(newData.dropFirst(trim))
                newStart = next
            }
            guard !newData.isEmpty else { return }
            let newEnd = newStart &+ UInt32(newData.count)

            var updated: [Segment] = []
            updated.reserveCapacity(stream.buffered.count + 2)
            var updatedBytes = 0

            for old in stream.buffered {
                let oldStart = old.sequence
                let oldEnd = oldStart &+ UInt32(old.data.count)
                if Self.le(oldEnd, newStart) || Self.le(newEnd, oldStart) {
                    updated.append(old)
                    updatedBytes += old.data.count
                } else {
                    if Self.lt(oldStart, newStart) {
                        let keep = Int(newStart &- oldStart)
                        let left = Data(old.data.prefix(keep))
                        updated.append(Segment(sequence: oldStart, data: left))
                        updatedBytes += left.count
                    }
                    if Self.lt(newEnd, oldEnd) {
                        let drop = Int(newEnd &- oldStart)
                        let right = Data(old.data.dropFirst(drop))
                        updated.append(Segment(sequence: newEnd, data: right))
                        updatedBytes += right.count
                    }
                }
            }
            updated.append(Segment(sequence: newStart, data: newData))
            updatedBytes += newData.count
            stream.buffered = updated
            stream.bufferedBytes = updatedBytes
        } else {
            stream.buffered.append(segment)
            stream.bufferedBytes += segment.data.count
        }
    }

    /// Delivers every buffered byte that is now contiguous from
    /// `nextSequence`, trimming overlaps and dropping pure retransmits.
    private func drain(_ stream: inout HalfStream, key: TCPStreamKey) -> [TCPSegmentDelivery] {
        var out: [TCPSegmentDelivery] = []
        guard var next = stream.nextSequence else { return out }

        while true {
            // Find the buffered segment that carries `next` (its range spans
            // the next expected byte).
            guard
                let index = stream.buffered.firstIndex(where: { segment in
                    let end = segment.sequence &+ UInt32(segment.data.count)
                    return Self.le(segment.sequence, next) && Self.lt(next, end)
                })
            else { break }

            let segment = stream.buffered.remove(at: index)
            stream.bufferedBytes -= segment.data.count

            let alreadySeen = Int(next &- segment.sequence)  // overlap to trim
            let fresh = segment.data.dropFirst(alreadySeen)
            if !fresh.isEmpty {
                out.append(
                    TCPSegmentDelivery(
                        stream: key, data: Data(fresh), sequenceNumber: next,
                        gapLength: 0, isEnd: false))
                next = next &+ UInt32(fresh.count)
            }
        }

        stream.nextSequence = next
        // Discard any fully-old buffered segments (retransmits behind `next`).
        stream.buffered.removeAll { segment in
            let end = segment.sequence &+ UInt32(segment.data.count)
            if Self.le(end, next) {
                stream.bufferedBytes -= segment.data.count
                return true
            }
            return false
        }
        return out
    }

    // MARK: - Flush & close

    mutating func flush(force: Bool = false, now: Date = Date()) -> [TCPSegmentDelivery] {
        var out: [TCPSegmentDelivery] = []
        let deadline = now.addingTimeInterval(-configuration.streamTimeout)

        // Iterate a snapshot of the keys and take each stream out of the
        // dictionary before mutating it, so its `buffered` array is uniquely
        // referenced and `skipGap` edits it in place instead of copying it
        // (and so writing back doesn't copy a dictionary we're iterating).
        for key in Array(streams.keys) {
            guard var stream = streams.removeValue(forKey: key) else { continue }
            let idle = stream.lastActivity < deadline
            let overCap = stream.bufferedBytes > configuration.maximumBufferedBytes
            if force || idle || overCap {
                out.append(contentsOf: skipGap(&stream, key: key, drainAll: idle))
            }
            if stream.closed && stream.buffered.isEmpty {
                continue  // already removed above
            } else if idle && stream.buffered.isEmpty {
                if !stream.closed {
                    stream.closed = true
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: Data(),
                            sequenceNumber: stream.nextSequence ?? 0,
                            gapLength: 0, isEnd: true))
                }
                // already removed above
            } else {
                streams[key] = stream
            }
        }
        return out
    }

    mutating func close(now: Date = Date()) -> [TCPSegmentDelivery] {
        var out: [TCPSegmentDelivery] = []
        for (key, var stream) in streams {
            out.append(contentsOf: skipGap(&stream, key: key, drainAll: true))
        }
        streams.removeAll()
        return out
    }

    /// Advances past the gap at `nextSequence` to the earliest buffered
    /// segment, delivering it (and everything now contiguous). With
    /// `drainAll`, repeats until the buffer is empty.
    private func skipGap(_ stream: inout HalfStream, key: TCPStreamKey, drainAll: Bool = false)
        -> [TCPSegmentDelivery]
    {
        var out: [TCPSegmentDelivery] = []
        guard stream.nextSequence != nil else { return out }

        repeat {
            guard
                let earliest = stream.buffered.min(by: {
                    Self.lt($0.sequence, $1.sequence)
                })
            else { break }
            let next = stream.nextSequence!

            // If the earliest segment is already contiguous, a plain drain
            // handles it; otherwise report and skip the hole.
            if Self.lt(next, earliest.sequence) {
                let gap = Int(earliest.sequence &- next)
                stream.nextSequence = earliest.sequence
                let delivered = drain(&stream, key: key)
                if let first = delivered.first {
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: first.data, sequenceNumber: first.sequenceNumber,
                            gapLength: gap, isEnd: first.isEnd))
                    out.append(contentsOf: delivered.dropFirst())
                } else {
                    out.append(
                        TCPSegmentDelivery(
                            stream: key, data: Data(), sequenceNumber: earliest.sequence,
                            gapLength: gap, isEnd: false))
                }
            } else {
                out.append(contentsOf: drain(&stream, key: key))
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

        return out
    }

    private mutating func enforceStreamCap() {
        guard streams.count > configuration.maximumStreams else { return }
        if let oldest = streams.min(by: { $0.value.lastActivity < $1.value.lastActivity })?.key {
            streams[oldest] = nil
        }
    }
}
