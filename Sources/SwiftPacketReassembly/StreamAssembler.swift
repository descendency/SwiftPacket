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
///     for event in await streams.process(captured.decoded(using: .standard)) {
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
        /// The protocols being recovered, and their limits.
        public let configuration: Configuration
        private var tcp: TCPReassembler.Engine
        private var clock: ReassemblyClock
        private var http: HTTPStreamAssembler.Engine?
        private var tls: TLSStreamAssembler.Engine?
        private var ssh: SSHStreamAssembler.Engine?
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
        }

        /// The number of TCP half-streams currently tracked, whatever they
        /// carry.
        public var streamCount: Int { tcp.streamCount }

        // MARK: Entry points

        /// Processes one packet, appending what it completed to `events`.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [StreamEvent]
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
            http?.dropIdle(now: now)
            tls?.dropIdle(now: now)
            ssh?.dropIdle(now: now)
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
            tcp.closeAll(into: &scratch)
            dispatchScratch(now: now)
            http?.finish(into: &httpEvents)
            tls?.finish()
            ssh?.finish()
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
                tls?.restamp(adjustment, now: now)
                ssh?.restamp(adjustment, now: now)
            }
            return now
        }

        private mutating func consumeScratch(now: Int64, into events: inout [StreamEvent]) {
            dispatchScratch(now: now)
            collect(into: &events)
        }

        /// Hands the TCP deliveries in `scratch` to every protocol, then
        /// clears them.
        private mutating func dispatchScratch(now: Int64) {
            let evicted = tcp.takeEvicted()
            if scratch.isEmpty && evicted.isEmpty { return }
            http?.consume(scratch, evicted: evicted, now: now, into: &httpEvents)
            tls?.consume(scratch, evicted: evicted, now: now, into: &tlsEvents)
            ssh?.consume(scratch, evicted: evicted, now: now, into: &sshEvents)
            scratch.removeAll(keepingCapacity: true)
        }

        /// Moves each protocol's events to `events`.
        private mutating func collect(into events: inout [StreamEvent]) {
            if !httpEvents.isEmpty {
                events.append(contentsOf: httpEvents.lazy.map(StreamEvent.http))
                httpEvents.removeAll(keepingCapacity: true)
            }
            if !tlsEvents.isEmpty {
                events.append(contentsOf: tlsEvents.lazy.map(StreamEvent.tls))
                tlsEvents.removeAll(keepingCapacity: true)
            }
            if !sshEvents.isEmpty {
                events.append(contentsOf: sshEvents.lazy.map(StreamEvent.ssh))
                sshEvents.removeAll(keepingCapacity: true)
            }
        }
    }
}
