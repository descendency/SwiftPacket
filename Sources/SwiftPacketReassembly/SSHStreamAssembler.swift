import Foundation
import SwiftPacketCore

/// An SSH handshake fact recovered from a reassembled TCP stream.
public struct SSHStreamEvent: Sendable {
    public enum Discovery: Sendable {
        /// The cleartext `SSH-<ver>-<software>` banner was parsed.
        case identification(SSHIdentification)
        /// The `SSH_MSG_KEXINIT` packet was parsed (exposing HASSH / HASSH-Server).
        case kexInit(SSHKEXInit)
    }

    public let stream: TCPStreamKey
    public let discovery: Discovery

    /// The bidirectional connection this event belongs to.
    public var connection: ConnectionKey { stream.connection }
}

/// Recovers SSH identification banners and `SSH_MSG_KEXINIT` packets (and thus
/// HASSH / HASSH-Server fingerprints) across TCP segments.
///
/// Mirrors ``TLSStreamAssembler``: feed every packet through ``process(_:now:)``
/// and read emitted ``SSHStreamEvent`` values. Non-SSH traffic and completed
/// handshakes release their buffers immediately.
///
/// An `actor` that owns one ``Engine`` and forwards every call to it (one
/// actor hop per call, no nested awaits). Timeouts follow packet time; see
/// ``TCPReassembler/Engine``.
public actor SSHStreamAssembler {
    public struct Configuration: Sendable {
        /// Maximum handshake bytes buffered per half-stream before dropping it.
        public var maximumHandshakeBytes: Int

        public init(maximumHandshakeBytes: Int = 65_536) {
            self.maximumHandshakeBytes = maximumHandshakeBytes
        }
    }

    private var engine: Engine

    /// The number of half-streams currently tracked.
    public var trackedStreamCount: Int { engine.trackedStreamCount }

    public init(
        configuration: Configuration = Configuration(),
        reassemblerConfiguration: TCPReassembler.Configuration = .init()
    ) {
        self.engine = Engine(configuration: configuration, reassemblerConfiguration: reassemblerConfiguration)
    }

    /// Processes one packet. `now` defaults to the packet's capture timestamp
    /// (see ``TCPReassembler/Engine`` for the full rules).
    public func process(_ packet: Packet, now: Date? = nil) -> [SSHStreamEvent] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [SSHStreamEvent] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [SSHStreamEvent] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Flushes reassembly and drops idle streams. `now` defaults to the
    /// latest packet time seen.
    public func flush(force: Bool = false, now: Date? = nil) -> [SSHStreamEvent] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [SSHStreamEvent] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains all streams at end-of-capture.
    public func close(now: Date? = nil) -> [SSHStreamEvent] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [SSHStreamEvent] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension SSHStreamAssembler {
    /// The synchronous engine behind ``SSHStreamAssembler``: a
    /// ``TCPReassembler/Engine`` stored inline plus per-stream handshake
    /// buffers, as a value you own and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``SSHStreamAssembler`` actor).
    /// Time, input and ownership rules are those of ``TCPReassembler/Engine``;
    /// handshake bytes are always copied into the engine's own buffers.
    public struct Engine: Sendable {
        fileprivate enum Phase: Sendable {
            case awaitingBanner
            case awaitingKEXInit
            case done
        }

        fileprivate struct StreamState: Sendable {
            var buffer = Data()
            var phase: Phase = .awaitingBanner

            var isDone: Bool { if case .done = phase { return true } else { return false } }

            /// Stops looking at the stream.
            mutating func giveUp() {
                phase = .done
                buffer = Data()
            }

            /// Takes in the next bytes of the stream.
            mutating func receive(
                _ delivery: TCPSegmentDelivery, maximumHandshakeBytes: Int, events: inout [SSHStreamEvent]
            ) {
                // Look at the delivery itself while nothing is buffered, so
                // only what has to wait for more bytes is copied.
                var window = delivery.data
                var owned = false
                if !buffer.isEmpty {
                    buffer.append(window)
                    window = buffer
                    buffer = Data()  // `window` now holds the only reference
                    owned = true
                }
                if window.count > maximumHandshakeBytes { return giveUp() }

                if case .awaitingBanner = phase {
                    if let banner = SSHIdentification.parseStreamWindow(window) {
                        events.append(SSHStreamEvent(stream: delivery.stream, discovery: .identification(banner)))
                        window = window.dropFirst(banner.bytesConsumed)
                        owned = false
                        phase = .awaitingKEXInit
                    } else if Self.cannotBeSSH(window) {
                        return giveUp()
                    }
                }

                if case .awaitingKEXInit = phase {
                    search: while true {
                        switch SSHBinaryPacket.parse(window) {
                        case .incomplete:
                            break search
                        case .packet(let code, _, let consumed) where SSHMessageCode.isIgnorable(code):
                            window = window.dropFirst(consumed)
                            owned = false
                        case .packet, .malformed:
                            // KEXINIT, or something that means it was missed.
                            if let kex = SSHKEXInit.parse(window) {
                                events.append(SSHStreamEvent(stream: delivery.stream, discovery: .kexInit(kex)))
                            }
                            return giveUp()
                        }
                    }
                }

                if !window.isEmpty { buffer = owned ? window : Data(window) }
            }

            private static func cannotBeSSH(_ data: Data) -> Bool {
                if data.count > SSHIdentification.bannerWindow { return true }
                // Reject leading binary bytes (control characters other than
                // CR/LF/TAB). Lines before the banner may be UTF-8.
                return data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
                    bytes.prefix(256).contains { byte in
                        (byte < 0x20 && byte != 0x09 && byte != 0x0D && byte != 0x0A) || byte == 0x7F
                    }
                }
            }
        }

        /// Handshake buffering limits.
        public let configuration: Configuration
        private var tcp: TCPReassembler.Engine
        private var clock: ReassemblyClock
        private var states = SlotTable<StreamState>()
        private var scratch: [TCPSegmentDelivery] = []

        public init(
            configuration: Configuration = Configuration(),
            reassemblerConfiguration: TCPReassembler.Configuration = .init()
        ) {
            self.configuration = configuration
            self.clock = ReassemblyClock(
                timeout: ReassemblyClock.nanoseconds(reassemblerConfiguration.streamTimeout))
            self.tcp = TCPReassembler.Engine(configuration: reassemblerConfiguration)
            self.tcp.recordsEvictions = true
        }

        /// The number of half-streams currently tracked.
        public var trackedStreamCount: Int { states.count }

        // MARK: Entry points

        /// Processes one packet, appending the handshake facts it completed.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [SSHStreamEvent]
        ) {
            guard let segment = TCPInput(packet) else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &events)
        }

        /// Processes one packet and returns the handshake facts it completed.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [SSHStreamEvent] {
            var events: [SSHStreamEvent] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes a stack filled by `StackDecoder`, appending the handshake
        /// facts it completed (see
        /// ``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
        /// for `ownership`).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into events: inout [SSHStreamEvent]
        ) {
            guard let segment = TCPInput(stack) else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: ownership == .borrowed, into: &events)
        }

        /// Processes a stack filled by `StackDecoder` and returns the handshake
        /// facts it completed.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [SSHStreamEvent] {
            var events: [SSHStreamEvent] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Flushes reassembly and drops idle streams, appending any facts.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into events: inout [SSHStreamEvent]
        ) {
            let now = resolve(nowNanoseconds, nil)
            tcp.flush(force: force, at: now, into: &scratch)
            consumeScratch(into: &events)
        }

        /// Flushes reassembly and drops idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [SSHStreamEvent] {
            var events: [SSHStreamEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains all streams at end-of-capture, appending any final facts.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [SSHStreamEvent]) {
            _ = resolve(nowNanoseconds, nil)
            tcp.closeAll(into: &scratch)
            consumeScratch(into: &events)
            finish()
        }

        /// Drains all streams at end-of-capture.
        public mutating func close(nowNanoseconds: Int64? = nil) -> [SSHStreamEvent] {
            var events: [SSHStreamEvent] = []
            close(nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        // MARK: Internals

        @inline(__always)
        private mutating func resolve(_ explicit: Int64?, _ packet: Int64?) -> Int64 {
            let (now, adjustment) = clock.advance(explicit: explicit, packet: packet)
            if adjustment != .none {
                tcp.restamp(adjustment, now: now)
            }
            return now
        }

        private mutating func ingest(
            _ segment: TCPInput, now: Int64, copyRetained: Bool, into events: inout [SSHStreamEvent]
        ) {
            tcp.ingest(segment, now: now, copyRetained: copyRetained, into: &scratch)
            consumeScratch(into: &events)
        }

        /// Handles and then clears the TCP deliveries in `scratch`.
        private mutating func consumeScratch(into events: inout [SSHStreamEvent]) {
            consume(scratch, evicted: tcp.takeEvicted(), into: &events)
            scratch.removeAll(keepingCapacity: true)
        }

        // MARK: Composition (used by `StreamAssembler.Engine`, which has its
        // own clock and TCP engine, and leaves the ones here unused)

        /// Handles a single delivery for ``StreamAssembler/Engine``, removing
        /// finished or non-SSH slots immediately and returning whether SSH
        /// still needs future segments on `delivery.slot`.
        mutating func handleForComposite(
            _ delivery: TCPSegmentDelivery, into events: inout [SSHStreamEvent]
        ) -> Bool {
            let slot = delivery.slot
            if delivery.hasGap || (delivery.isEnd && delivery.data.isEmpty) {
                states.remove(at: slot)
                return false
            }
            if !states.contains(slot) { states.insert(StreamState(), at: slot) }
            states.states[slot]!.receive(
                delivery, maximumHandshakeBytes: configuration.maximumHandshakeBytes, events: &events)
            if delivery.isEnd || states.states[slot]!.isDone {
                states.remove(at: slot)
                return false
            }
            return true
        }

        /// Handles streams evicted by the shared TCP engine's cap.
        mutating func evict(_ evicted: [TCPReassembler.Engine.StreamPlace]) {
            for stream in evicted { states.remove(at: stream.slot) }
        }

        /// Handles what one call on a TCP engine produced: its deliveries, and
        /// the streams its cap evicted.
        mutating func consume(
            _ deliveries: [TCPSegmentDelivery], evicted: [TCPReassembler.Engine.StreamPlace],
            into events: inout [SSHStreamEvent]
        ) {
            for delivery in deliveries {
                handle(delivery, events: &events)
            }
            // Keep only streams the TCP engine still tracks: it bounds them,
            // and a stream picked up again after eviction has bytes missing.
            for stream in evicted { states.remove(at: stream.slot) }
        }

        /// Drops all state at end of capture.
        mutating func finish() {
            states.removeAll()
        }

        private mutating func handle(_ delivery: TCPSegmentDelivery, events: inout [SSHStreamEvent]) {
            let slot = delivery.slot
            if delivery.isEnd && (delivery.data.isEmpty || delivery.hasGap) {
                states.remove(at: slot)
                return
            }
            if !states.contains(slot) { states.insert(StreamState(), at: slot) }
            if delivery.hasGap {
                states.states[slot]!.giveUp()
            } else if !states.states[slot]!.isDone {
                states.states[slot]!.receive(
                    delivery, maximumHandshakeBytes: configuration.maximumHandshakeBytes, events: &events)
            }
            if delivery.isEnd { states.remove(at: slot) }
        }
    }
}
