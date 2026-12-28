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
            var lastActivity: Int64
        }

        /// Handshake buffering limits.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var tcp: TCPReassembler.Engine
        private var clock: ReassemblyClock
        private var states: [TCPStreamKey: StreamState] = [:]
        private var scratch: [TCPSegmentDelivery] = []

        public init(
            configuration: Configuration = Configuration(),
            reassemblerConfiguration: TCPReassembler.Configuration = .init()
        ) {
            self.configuration = configuration
            self.timeoutNanoseconds = ReassemblyClock.nanoseconds(reassemblerConfiguration.streamTimeout)
            self.clock = ReassemblyClock(timeout: timeoutNanoseconds)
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
            guard let tcpLayer = packet.layer(TCP.self),
                let network = packet.networkFlow,
                let transport = packet.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            tcp.ingest(
                tcpLayer, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: false, into: &scratch)
            consumeScratch(now: now, into: &events)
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
            guard let tcpLayer = stack.tcp,
                let network = stack.networkFlow,
                let transport = stack.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            tcp.ingest(
                tcpLayer, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: ownership == .borrowed, into: &scratch)
            consumeScratch(now: now, into: &events)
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
            consumeScratch(now: now, into: &events)
            dropIdle(now: now)
        }

        /// Flushes reassembly and drops idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [SSHStreamEvent] {
            var events: [SSHStreamEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains all streams at end-of-capture, appending any final facts.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [SSHStreamEvent]) {
            let now = resolve(nowNanoseconds, nil)
            tcp.closeAll(into: &scratch)
            consumeScratch(now: now, into: &events)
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
                restamp(adjustment, now: now)
            }
            return now
        }

        /// Handles and then clears the TCP deliveries in `scratch`.
        private mutating func consumeScratch(now: Int64, into events: inout [SSHStreamEvent]) {
            consume(scratch, evicted: tcp.takeEvicted(), now: now, into: &events)
            scratch.removeAll(keepingCapacity: true)
        }

        // MARK: Composition (used by `StreamAssembler.Engine`, which has its
        // own clock and TCP engine, and leaves the ones here unused)

        /// Handles what one call on a TCP engine produced: its deliveries, and
        /// the streams its cap evicted.
        mutating func consume(
            _ deliveries: [TCPSegmentDelivery], evicted: [TCPStreamKey], now: Int64,
            into events: inout [SSHStreamEvent]
        ) {
            for delivery in deliveries {
                handle(delivery, now: now, events: &events)
            }
            // Keep only streams the TCP engine still tracks: it bounds them,
            // and a stream picked up again after eviction has bytes missing.
            for stream in evicted { states[stream] = nil }
        }

        /// Adjusts every last-activity time after the owning clock jumped.
        mutating func restamp(_ adjustment: ReassemblyClock.Adjustment, now: Int64) {
            for index in states.values.indices {
                adjustment.apply(to: &states.values[index].lastActivity, now: now)
            }
        }

        /// Drops the state of streams idle at `now`.
        mutating func dropIdle(now: Int64) {
            let timeout = timeoutNanoseconds
            states = states.filter {
                !ReassemblyClock.isIdle(last: $0.value.lastActivity, now: now, timeout: timeout)
            }
        }

        /// Drops all state at end of capture.
        mutating func finish() {
            states.removeAll()
        }

        private mutating func handle(_ delivery: TCPSegmentDelivery, now: Int64, events: inout [SSHStreamEvent]) {
            if delivery.isEnd && delivery.data.isEmpty {
                states[delivery.stream] = nil
                return
            }
            if delivery.hasGap {
                if delivery.isEnd {
                    states[delivery.stream] = nil
                } else {
                    var dropped = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
                    dropped.phase = .done
                    dropped.buffer = Data()
                    dropped.lastActivity = now
                    states[delivery.stream] = dropped
                }
                return
            }

            var state = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
            state.lastActivity = now

            if case .done = state.phase {
                states[delivery.stream] = delivery.isEnd ? nil : state
                return
            }

            if !delivery.data.isEmpty {
                state.buffer.append(delivery.data)
            }
            if state.buffer.count > configuration.maximumHandshakeBytes {
                state.phase = .done
                state.buffer = Data()
                states[delivery.stream] = delivery.isEnd ? nil : state
                return
            }

            if case .awaitingBanner = state.phase {
                if let banner = SSHIdentification.parse(state.buffer) {
                    events.append(
                        SSHStreamEvent(stream: delivery.stream, discovery: .identification(banner)))
                    state.buffer.removeFirst(banner.bytesConsumed)
                    state.phase = .awaitingKEXInit
                } else if Self.cannotBeSSH(state.buffer) {
                    state.phase = .done
                    state.buffer = Data()
                    states[delivery.stream] = delivery.isEnd ? nil : state
                    return
                }
            }

            if case .awaitingKEXInit = state.phase, state.buffer.count >= 5 {
                if let kex = SSHKEXInit.parse(state.buffer) {
                    events.append(SSHStreamEvent(stream: delivery.stream, discovery: .kexInit(kex)))
                    state.phase = .done
                    state.buffer = Data()
                } else {
                    // If the full declared binary packet is already present and
                    // it wasn't KEXINIT (or its length is absurd), stop tracking.
                    var reader = ByteReader(state.buffer)
                    if let length = try? reader.readUInt32(),
                        length > 35_000 || 4 + Int(length) <= state.buffer.count
                    {
                        state.phase = .done
                        state.buffer = Data()
                    }
                }
            }

            states[delivery.stream] = delivery.isEnd ? nil : state
        }

        private static func cannotBeSSH(_ data: Data) -> Bool {
            if data.count > 4096 { return true }
            // Reject leading binary bytes (NUL / control chars other than
            // CR/LF/TAB).
            for byte in data.prefix(256) {
                if byte == 0 || (byte < 0x20 && byte != 0x09 && byte != 0x0D && byte != 0x0A)
                    || byte >= 0x7F
                {
                    return true
                }
            }
            return false
        }
    }
}
