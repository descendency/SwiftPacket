import Foundation
import SwiftPacketCore

/// Something a ``StreamAssembler`` recovered from a TCP stream.
public enum StreamEvent: Sendable {
    /// A complete HTTP/1.x message.
    case http(HTTPStreamEvent)
    /// A TLS handshake fact.
    case tls(TLSHandshakeEvent)
    /// An SSH handshake fact.
    case ssh(SSHStreamEvent)

    /// The half-stream (direction) this was found on.
    public var stream: TCPStreamKey {
        switch self {
        case let .http(event): return event.stream
        case let .tls(event): return event.stream
        case let .ssh(event): return event.stream
        }
    }

    /// The bidirectional connection this belongs to.
    public var connection: ConnectionKey { stream.connection }
}

/// Recovers HTTP, TLS and SSH from TCP streams in one pass.
///
/// Gives the same events as an ``HTTPStreamAssembler``, a
/// ``TLSStreamAssembler`` and an ``SSHStreamAssembler`` fed the same packets.
/// Those each reassemble TCP for themselves, so running them side by side
/// repeats that work and keeps every stream's reassembly state once per
/// protocol; this reassembles once and shares the result. Use it when you want
/// more than one of the protocols, and the single-protocol types otherwise.
///
/// ```swift
/// let streams = StreamAssembler(configuration: .init(ssh: nil))  // HTTP and TLS
/// for try await captured in source.packets() {
///     for event in await streams.process(captured) {
///         switch event {
///         case let .http(http): print(http.message)
///         case let .tls(tls): print(tls.discovery)
///         case .ssh: break
///         }
///     }
/// }
/// ```
///
/// Each protocol's events come in the order its own assembler would give
/// them. When one call produces events for several protocols, they are grouped:
/// HTTP, then TLS, then SSH.
///
/// An `actor` that owns one ``Engine`` and forwards every call to it. Timeouts
/// follow packet time; see ``TCPReassembler/Engine``.
public actor StreamAssembler {
    /// Which protocols to recover, and their limits.
    public struct Configuration: Sendable {
        /// HTTP limits, or `nil` to ignore HTTP.
        public var http: HTTPStreamAssembler.Configuration?
        /// TLS limits, or `nil` to ignore TLS.
        public var tls: TLSStreamAssembler.Configuration?
        /// SSH limits, or `nil` to ignore SSH.
        public var ssh: SSHStreamAssembler.Configuration?

        public init(
            http: HTTPStreamAssembler.Configuration? = .init(),
            tls: TLSStreamAssembler.Configuration? = .init(),
            ssh: SSHStreamAssembler.Configuration? = .init()
        ) {
            self.http = http
            self.tls = tls
            self.ssh = ssh
        }
    }

    private var engine: Engine

    /// The number of TCP half-streams currently tracked, whatever they carry.
    public var streamCount: Int { engine.streamCount }

    public init(
        configuration: Configuration = Configuration(),
        reassemblerConfiguration: TCPReassembler.Configuration = .init()
    ) {
        self.engine = Engine(configuration: configuration, reassemblerConfiguration: reassemblerConfiguration)
    }

    /// Decodes the capture through transport and parses applications only
    /// after reassembly. For custom routes, pass a decoded packet or stack.
    public func process(_ captured: CapturedPacket, nowNanoseconds: Int64? = nil) -> [StreamEvent] {
        engine.process(captured, nowNanoseconds: nowNanoseconds)
    }

    /// Processes one packet. `now` defaults to the packet's capture timestamp
    /// (see ``TCPReassembler/Engine`` for the full rules).
    public func process(_ packet: Packet, now: Date? = nil) -> [StreamEvent] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [StreamEvent] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [StreamEvent] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Flushes reassembly and drops idle streams. `now` defaults to the
    /// latest packet time seen.
    public func flush(force: Bool = false, now: Date? = nil) -> [StreamEvent] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [StreamEvent] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains everything at end of capture.
    public func close(now: Date? = nil) -> [StreamEvent] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [StreamEvent] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension StreamAssembler {
    /// The synchronous engine behind ``StreamAssembler``: one
    /// ``TCPReassembler/Engine`` and the per-stream state of each protocol, as
    /// a value you own and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``StreamAssembler`` actor). Time,
    /// input and ownership rules are those of ``TCPReassembler/Engine``;
    /// events never alias the input.
    public struct Engine: Sendable {
        private static let bitHTTP: UInt8 = 1 << 0
        private static let bitTLS: UInt8 = 1 << 1
        private static let bitSSH: UInt8 = 1 << 2
        private static let bitInitialized: UInt8 = 1 << 7

        /// The protocols being recovered, and their limits.
        public let configuration: Configuration
        private var tcp: TCPReassembler.Engine

        package mutating func reserveTCP(_ count: Int) {
            tcp.reserveCapacity(count)
        }

        private var clock: ReassemblyClock
        private var http: HTTPStreamAssembler.Engine?
        private var tls: TLSStreamAssembler.Engine?
        private var ssh: SSHStreamAssembler.Engine?
        // Direct capture input needs transport and tunnel headers only.
        private static let inputDecoder = StackDecoder(registry: .standard.selectingApplications(.none))
        private var inputStack = DecodedStack()
        private let initialMask: UInt8
        /// Per-TCP-slot bitmask of protocols still interested in that stream
        /// (`0` = untracked, `bitInitialized` = all protocols ignored/done).
        /// Slots 0..<8 live inline in `inlineMask` (zero allocation for small
        /// engines); slots >= 8 spill into `activeMaskOverflow`.
        private var inlineMask: UInt64 = 0
        private var activeMaskOverflow: [UInt8] = []
        private var scratch: [TCPSegmentDelivery] = []
        private var httpEvents: [HTTPStreamEvent] = []
        private var tlsEvents: [TLSHandshakeEvent] = []
        private var sshEvents: [SSHStreamEvent] = []

        public init(
            configuration: Configuration = Configuration(),
            reassemblerConfiguration: TCPReassembler.Configuration = .init()
        ) {
            self.configuration = configuration
            self.clock = ReassemblyClock(
                timeout: ReassemblyClock.nanoseconds(reassemblerConfiguration.streamTimeout))
            self.tcp = TCPReassembler.Engine(configuration: reassemblerConfiguration)
            self.tcp.recordsEvictions = true
            self.http = configuration.http.map {
                .init(configuration: $0, reassemblerConfiguration: reassemblerConfiguration)
            }
            self.tls = configuration.tls.map {
                .init(configuration: $0, reassemblerConfiguration: reassemblerConfiguration)
            }
            self.ssh = configuration.ssh.map {
                .init(configuration: $0, reassemblerConfiguration: reassemblerConfiguration)
            }
            var mask = Self.bitInitialized
            if configuration.http != nil { mask |= Self.bitHTTP }
            if configuration.tls != nil { mask |= Self.bitTLS }
            if configuration.ssh != nil { mask |= Self.bitSSH }
            self.initialMask = mask
        }

        /// The number of TCP half-streams currently tracked, whatever they
        /// carry.
        public var streamCount: Int { tcp.streamCount }

        // MARK: Entry points

        /// Decodes a capture through transport with the standard routes.
        /// No packet application layers are built on this path.
        public mutating func process(
            _ captured: CapturedPacket, nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
        ) {
            Self.inputDecoder.decode(captured, into: &inputStack)
            defer { inputStack.reset() }
            guard let segment = TCPInput(inputStack) else { return }
            let now = resolve(nowNanoseconds, inputStack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &events) { nil }
        }

        /// Returns the events recovered from a capture with the standard routes.
        public mutating func process(
            _ captured: CapturedPacket, nowNanoseconds: Int64? = nil
        ) -> [StreamEvent] {
            var events: [StreamEvent] = []
            process(captured, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Decodes inside the borrow callback. Only bytes that must survive
        /// reassembly are retained, and all packet slices are cleared on exit.
        public mutating func process(
            _ view: borrowing BorrowedPacketView, nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
        ) {
            Self.inputDecoder.decode(view, into: &inputStack)
            defer { inputStack.reset() }
            guard let segment = TCPInput(inputStack) else { return }
            let now = resolve(nowNanoseconds, inputStack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: true, into: &events) { nil }
        }

        /// Returns the events recovered from a borrowed capture.
        public mutating func process(
            _ view: borrowing BorrowedPacketView, nowNanoseconds: Int64? = nil
        ) -> [StreamEvent] {
            var events: [StreamEvent] = []
            process(view, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes one packet, appending what it completed to `events`.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
        ) {
            guard let segment = TCPInput(packet) else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &events) {
                packet.layers.last as? TLS
            }
        }

        /// Processes one packet and returns what it completed.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [StreamEvent] {
            var events: [StreamEvent] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes a stack filled by `StackDecoder`, appending what it
        /// completed (see
        /// ``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
        /// for `ownership`).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
        ) {
            guard let segment = TCPInput(stack) else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: ownership == .borrowed, into: &events) {
                stack.overflow.last as? TLS
            }
        }

        /// Processes a stack filled by `StackDecoder` and returns what it
        /// completed.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [StreamEvent] {
            var events: [StreamEvent] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Flushes reassembly (skipping unrecoverable gaps) and drops idle
        /// streams, appending anything that completes.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
        ) {
            let now = resolve(nowNanoseconds, nil)
            tcp.flush(force: force, at: now, into: &scratch)
            consumeScratch(now: now, into: &events)
            http?.dropIdle(now: now, tcp: tcp)
        }

        /// Flushes reassembly and drops idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [StreamEvent] {
            var events: [StreamEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains everything at end of capture, appending what that completes.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]) {
            let now = resolve(nowNanoseconds, nil)
            let streams = tcp.closeAll(into: &scratch)
            dispatchScratch(now: now)
            http?.finish(streams, into: &httpEvents)
            tls?.finish()
            ssh?.finish()
            inlineMask = 0
            activeMaskOverflow.removeAll()
            collect(into: &events)
        }

        /// Drains everything at end of capture.
        public mutating func close(nowNanoseconds: Int64? = nil) -> [StreamEvent] {
            var events: [StreamEvent] = []
            close(nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        // MARK: Internals

        @inline(__always)
        private mutating func resolve(_ explicit: Int64?, _ packet: Int64?) -> Int64 {
            let (now, adjustment) = clock.advance(explicit: explicit, packet: packet)
            if adjustment != .none {
                tcp.restamp(adjustment, now: now)
                http?.restamp(adjustment, now: now)
            }
            return now
        }

        private mutating func ingest(
            _ segment: TCPInput, now: Int64, copyRetained: Bool, into events: inout [StreamEvent],
            packetTLS: () -> TLS?
        ) {
            if segment.syn && !segment.ack && !segment.rst,
                tcp.endConnection(reusedBy: segment, now: now, into: &scratch)
            {
                dispatchScratch(now: now)
                http?.forgetRequests(of: segment.stream)
            }
            tcp.ingest(segment, now: now, copyRetained: copyRetained, into: &scratch)
            // Pure ACKs and buffered segments typically produce no work.
            // A SYN above can still have completed an earlier connection.
            if scratch.isEmpty && !tcp.hasEvictions && !segment.syn { return }
            consumeScratch(now: now, into: &events, packetTLS: packetTLS)
        }

        private mutating func consumeScratch(
            now: Int64, into events: inout [StreamEvent], packetTLS: () -> TLS? = { nil }
        ) {
            dispatchScratch(now: now, packetTLS: packetTLS)
            collect(into: &events)
        }

        @inline(__always)
        private func mask(at slot: Int) -> UInt8 {
            if slot < 8 {
                return UInt8(truncatingIfNeeded: inlineMask &>> (slot &* 8))
            }
            let idx = slot - 8
            return idx < activeMaskOverflow.count ? activeMaskOverflow[idx] : 0
        }

        @inline(__always)
        private mutating func setMask(_ value: UInt8, at slot: Int) {
            if slot < 8 {
                let shift = slot &* 8
                inlineMask = (inlineMask & ~(UInt64(0xFF) &<< shift)) | (UInt64(value) &<< shift)
                return
            }
            let idx = slot - 8
            if idx >= activeMaskOverflow.count {
                activeMaskOverflow.append(contentsOf: repeatElement(0, count: idx - activeMaskOverflow.count + 1))
            }
            activeMaskOverflow[idx] = value
        }

        /// Hands the TCP deliveries in `scratch` to every protocol that is
        /// still active on each stream's slot, then clears them.
        private mutating func dispatchScratch(now: Int64, packetTLS: () -> TLS? = { nil }) {
            let evicted = tcp.takeEvicted()
            if scratch.isEmpty && evicted.isEmpty { return }
            for delivery in scratch {
                let slot = delivery.slot
                let previous = mask(at: slot)
                var currentMask = previous
                if !delivery.isEnd && !delivery.hasGap && currentMask == Self.bitInitialized {
                    continue
                }
                if currentMask == 0 {
                    currentMask = initialMask
                }
                if currentMask & Self.bitHTTP != 0 {
                    if !http!.handleForComposite(delivery, now: now, into: &httpEvents) {
                        currentMask &= ~Self.bitHTTP
                    }
                } else if delivery.isEnd || delivery.hasGap {
                    http?.forgetUnanswered(for: delivery.stream)
                }
                if currentMask & Self.bitTLS != 0 {
                    if !tls!.handleForComposite(delivery, into: &tlsEvents, packetTLS: packetTLS) {
                        currentMask &= ~Self.bitTLS
                    }
                }
                if currentMask & Self.bitSSH != 0 {
                    if !ssh!.handleForComposite(delivery, into: &sshEvents) {
                        currentMask &= ~Self.bitSSH
                    }
                }
                let updated = delivery.isEnd ? 0 : currentMask
                if updated != previous { setMask(updated, at: slot) }
            }
            if !evicted.isEmpty {
                for stream in evicted {
                    if stream.slot < 8 || stream.slot - 8 < activeMaskOverflow.count {
                        setMask(0, at: stream.slot)
                    }
                }
                http?.evict(evicted, into: &httpEvents)
                tls?.evict(evicted)
                ssh?.evict(evicted)
            }
            scratch.removeAll(keepingCapacity: true)
        }

        /// Moves each protocol's events to `events`.
        private mutating func collect(into events: inout [StreamEvent]) {
            if !httpEvents.isEmpty {
                for event in httpEvents { events.append(.http(event)) }
                httpEvents.removeAll(keepingCapacity: true)
            }
            if !tlsEvents.isEmpty {
                for event in tlsEvents { events.append(.tls(event)) }
                tlsEvents.removeAll(keepingCapacity: true)
            }
            if !sshEvents.isEmpty {
                for event in sshEvents { events.append(.ssh(event)) }
                sshEvents.removeAll(keepingCapacity: true)
            }
        }
    }
}
