import Foundation
import SwiftPacketCore

/// The direction of bytes within a bidirectional TCP connection tracked by
/// ``TCPConnectionAssembler``.
public enum TCPDirection: Sendable, Hashable, CustomStringConvertible {
    /// Bytes flowing from the connection initiator (SYN sender, or first-seen
    /// endpoint on a mid-stream capture) to the responder.
    case clientToServer
    /// Bytes flowing from the responder back to the initiator.
    case serverToClient

    public var description: String {
        switch self {
        case .clientToServer: return "client→server"
        case .serverToClient: return "server→client"
        }
    }
}

/// An ordered byte-stream event belonging to one direction of a paired
/// bidirectional TCP connection.
public struct TCPConnectionEvent: Sendable {
    /// The canonical bidirectional 5-tuple identifying the connection.
    public let connection: ConnectionKey
    /// The directional half-stream key for this event.
    public let stream: TCPStreamKey
    /// Whether these bytes flow client→server or server→client.
    public let direction: TCPDirection
    /// Reassembled, in-order bytes (empty on bare close/gap notifications).
    public let data: Data
    /// Absolute TCP sequence number of the first byte of ``data``.
    public let sequenceNumber: UInt32
    /// Number of missing bytes skipped immediately before ``data``.
    public let gapLength: Int
    /// Whether this half-stream closed here (FIN, RST, or idle eviction).
    public let isEnd: Bool
    /// Whether the entire bidirectional connection is now closed (both halves
    /// closed, RST observed, or assembler closed).
    public let isConnectionClosed: Bool

    /// Whether a capture gap preceded these bytes.
    public var hasGap: Bool { gapLength > 0 }
}

/// Current state summary for an active bidirectional TCP connection.
public struct TCPConnectionSnapshot: Sendable, Equatable {
    public let connection: ConnectionKey
    public let clientStream: TCPStreamKey
    public let serverStream: TCPStreamKey
    public let clientClosed: Bool
    public let serverClosed: Bool
    public let clientBytes: Int
    public let serverBytes: Int
}

/// Reassembles TCP segments into paired bidirectional connections
/// (client↔server), the Swift counterpart to GoPacket's bidirectional
/// `tcpassembly`.
///
/// Each packet's two half-streams are correlated under their canonical
/// ``ConnectionKey``. Direction is inferred from the TCP handshake (`SYN`
/// identifies the client, `SYN+ACK` identifies the server) and falls back to
/// first-seen order for mid-stream captures.
///
/// An `actor` that owns one ``Engine`` (which composes a
/// ``TCPReassembler/Engine`` directly) and forwards every call to it: one
/// actor hop per call, so concurrent callers see strictly serialized state
/// transitions. Timeouts follow packet time; see ``TCPReassembler/Engine``.
public actor TCPConnectionAssembler {
    private var engine: Engine

    public init(configuration: TCPReassembler.Configuration = .init()) {
        self.engine = Engine(configuration: configuration)
    }

    /// The number of bidirectional TCP connections currently tracked.
    public var connectionCount: Int { engine.connectionCount }

    /// The number of underlying half-streams currently tracked.
    public var streamCount: Int { engine.streamCount }

    /// Returns a snapshot of an active connection, or `nil` if unknown/closed.
    public func snapshot(for connection: ConnectionKey) -> TCPConnectionSnapshot? {
        engine.snapshot(for: connection)
    }

    /// Processes one packet and returns any ordered bidirectional events it
    /// made deliverable. `now` defaults to the packet's capture timestamp
    /// (see ``TCPReassembler/Engine`` for the full rules).
    public func process(_ packet: Packet, now: Date? = nil) -> [TCPConnectionEvent] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [TCPConnectionEvent] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [TCPConnectionEvent] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Skips past unrecoverable gaps and evicts idle half-streams and
    /// connections. `now` defaults to the latest packet time seen.
    public func flush(force: Bool = false, now: Date? = nil) -> [TCPConnectionEvent] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [TCPConnectionEvent] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains and removes every tracked connection (end of capture).
    public func close(now: Date? = nil) -> [TCPConnectionEvent] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [TCPConnectionEvent] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension TCPConnectionAssembler {
    /// The synchronous engine behind ``TCPConnectionAssembler``: a
    /// ``TCPReassembler/Engine`` plus the connection table, as a value you own
    /// and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``TCPConnectionAssembler`` actor).
    /// Time, input and ownership rules are those of ``TCPReassembler/Engine``.
    /// The connection cap (``TCPReassembler/Configuration/maximumStreams``)
    /// evicts the least recently active connection in O(1).
    public struct Engine: Sendable {
        fileprivate struct ConnectionState: Sendable {
            var clientStream: TCPStreamKey
            var handshakeConfirmed: Bool
            var clientClosed = false
            var serverClosed = false
            var clientBytes = 0
            var serverBytes = 0
            var lastActivity: Int64

            /// Counts `delivery` and returns the direction it went.
            mutating func record(
                _ delivery: TCPSegmentDelivery, resetsConnection: Bool, now: Int64
            ) -> TCPDirection {
                lastActivity = now
                let direction: TCPDirection = delivery.stream == clientStream ? .clientToServer : .serverToClient
                switch direction {
                case .clientToServer:
                    clientBytes += delivery.data.count
                    if delivery.isEnd { clientClosed = true }
                case .serverToClient:
                    serverBytes += delivery.data.count
                    if delivery.isEnd { serverClosed = true }
                }
                if resetsConnection && delivery.isEnd {
                    clientClosed = true
                    serverClosed = true
                }
                return direction
            }
        }

        /// The configuration of the underlying TCP engine and the connection
        /// cap.
        public let configuration: TCPReassembler.Configuration
        private let timeoutNanoseconds: Int64
        private var tcp: TCPReassembler.Engine
        private var connections = LRUTable<ConnectionKey, ConnectionState>()
        private var clock: ReassemblyClock
        /// Reused per call so composing the TCP engine allocates no
        /// intermediate deliveries array.
        private var scratch: [TCPSegmentDelivery] = []

        public init(configuration: TCPReassembler.Configuration = .init()) {
            self.configuration = configuration
            self.timeoutNanoseconds = ReassemblyClock.nanoseconds(configuration.streamTimeout)
            self.clock = ReassemblyClock(timeout: timeoutNanoseconds)
            self.tcp = TCPReassembler.Engine(configuration: configuration)
        }

        /// The number of bidirectional TCP connections currently tracked.
        public var connectionCount: Int { connections.count }

        /// The number of underlying half-streams currently tracked.
        public var streamCount: Int { tcp.streamCount }

        /// Returns a snapshot of an active connection, or `nil` if unknown/closed.
        public func snapshot(for connection: ConnectionKey) -> TCPConnectionSnapshot? {
            guard let slot = connections.slot(for: connection) else { return nil }
            let state = connections[slot]
            return TCPConnectionSnapshot(
                connection: connection,
                clientStream: state.clientStream,
                serverStream: state.clientStream.reversed,
                clientClosed: state.clientClosed,
                serverClosed: state.serverClosed,
                clientBytes: state.clientBytes,
                serverBytes: state.serverBytes)
        }

        // MARK: Entry points

        /// Processes one packet, appending its events to `events`.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [TCPConnectionEvent]
        ) {
            guard let tcpLayer = packet.layer(TCP.self),
                let network = packet.networkFlow,
                let transport = packet.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(
                tcpLayer, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: false, into: &events)
        }

        /// Processes one packet and returns its events.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [TCPConnectionEvent] {
            var events: [TCPConnectionEvent] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes a stack filled by `StackDecoder`, appending its events
        /// (see ``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
        /// for `ownership`).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into events: inout [TCPConnectionEvent]
        ) {
            guard let tcpLayer = stack.tcp,
                let network = stack.networkFlow,
                let transport = stack.transportFlow
            else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(
                tcpLayer, key: TCPStreamKey(network: network, transport: transport), now: now,
                copyRetained: ownership == .borrowed, into: &events)
        }

        /// Processes a stack filled by `StackDecoder` and returns its events.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [TCPConnectionEvent] {
            var events: [TCPConnectionEvent] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Skips past unrecoverable gaps and evicts idle half-streams and
        /// connections, appending the events.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into events: inout [TCPConnectionEvent]
        ) {
            let now = resolve(nowNanoseconds, nil)
            scratch.removeAll(keepingCapacity: true)
            tcp.flush(force: force, at: now, into: &scratch)
            mapDeliveries(isRST: false, now: now, forceCloseConnection: false, into: &events)
            // Connections are ordered by last activity: the idle ones are a
            // prefix.
            while let slot = connections.oldest,
                ReassemblyClock.isIdle(
                    last: connections[slot].lastActivity, now: now, timeout: timeoutNanoseconds)
            {
                connections.remove(at: slot)
            }
        }

        /// Skips past unrecoverable gaps and evicts idle state.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [TCPConnectionEvent] {
            var events: [TCPConnectionEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains and removes every tracked connection (end of capture),
        /// appending the events; each is marked
        /// ``TCPConnectionEvent/isConnectionClosed``.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [TCPConnectionEvent]) {
            let now = resolve(nowNanoseconds, nil)
            scratch.removeAll(keepingCapacity: true)
            tcp.closeAll(into: &scratch)
            mapDeliveries(isRST: false, now: now, forceCloseConnection: true, into: &events)
            connections.removeAll()
        }

        /// Drains and removes every tracked connection (end of capture).
        public mutating func close(nowNanoseconds: Int64? = nil) -> [TCPConnectionEvent] {
            var events: [TCPConnectionEvent] = []
            close(nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        // MARK: Internals

        @inline(__always)
        private mutating func resolve(_ explicit: Int64?, _ packet: Int64?) -> Int64 {
            let (now, adjustment) = clock.advance(explicit: explicit, packet: packet)
            if adjustment != .none {
                tcp.restamp(adjustment, now: now)
                connections.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) }
            }
            return now
        }

        private mutating func ingest(
            _ tcpLayer: TCP, key streamKey: TCPStreamKey, now: Int64, copyRetained: Bool,
            into events: inout [TCPConnectionEvent]
        ) {
            let connKey = streamKey.connection
            var tracked = tcp.slot(for: streamKey)
            let isStraggler = tracked == nil && tcp.isStraggler(tcpLayer, key: streamKey, now: now)
            if isStraggler {
                // This direction has ended. The connection may live on through
                // the other one, so the packet counts as activity, but it must
                // not register a connection that is already gone.
                guard let slot = connections.slot(for: connKey) else { return }
                connections[slot].lastActivity = now
                connections.touch(slot)
                if !tcpLayer.rst { return }
            } else if tcpLayer.syn, reusesPorts(tcpLayer, key: streamKey, tracked: tracked) {
                // The ports are being reused: close the old connection, both
                // directions, before the new one takes over its key.
                scratch.removeAll(keepingCapacity: true)
                tcp.finish(streamKey, now: now, reportingEnd: true, into: &scratch)
                tcp.finish(streamKey.reversed, now: now, reportingEnd: true, into: &scratch)
                mapDeliveries(isRST: false, now: now, forceCloseConnection: true, into: &events)
                _ = connections.take(connKey)
                tracked = nil
            }

            scratch.removeAll(keepingCapacity: true)
            if tcpLayer.rst {
                // A reset ends both directions. Hand over what the other one
                // still had buffered; the reset's own event closes the
                // connection.
                tcp.finish(streamKey.reversed, now: now, reportingEnd: false, into: &scratch)
            }
            if isStraggler {
                scratch.append(
                    TCPSegmentDelivery(
                        stream: streamKey, data: Data(), sequenceNumber: tcpLayer.sequenceNumber,
                        gapLength: 0, isEnd: true))
            } else {
                updateConnectionRole(connKey: connKey, streamKey: streamKey, tcp: tcpLayer, now: now)
                tcp.ingest(
                    tcpLayer, key: streamKey, slot: tracked, now: now, copyRetained: copyRetained,
                    into: &scratch)
            }
            if !scratch.isEmpty {
                mapDeliveries(isRST: tcpLayer.rst, now: now, forceCloseConnection: false, into: &events)
            }
        }

        /// Whether `tcp`, a SYN, starts a new connection on the addresses and
        /// ports of one that is still tracked or has just ended.
        private func reusesPorts(_ tcpLayer: TCP, key: TCPStreamKey, tracked: Int?) -> Bool {
            if let tracked { return tcp.startsNewConnection(tcpLayer, on: tracked) }
            return !tcpLayer.ack && tcp.hasEnded(key)
        }

        private mutating func updateConnectionRole(
            connKey: ConnectionKey, streamKey: TCPStreamKey, tcp: TCP, now: Int64
        ) {
            // Only a SYN says for certain which side is the client.
            let client: TCPStreamKey? = tcp.syn ? (tcp.ack ? streamKey.reversed : streamKey) : nil
            if let slot = connections.slot(for: connKey) {
                connections[slot].lastActivity = now
                if let client, !connections[slot].handshakeConfirmed, connections[slot].clientBytes == 0,
                    connections[slot].serverBytes == 0
                {
                    connections[slot].clientStream = client
                    connections[slot].handshakeConfirmed = true
                }
                connections.touch(slot)
            } else {
                connections.insert(
                    connKey,
                    ConnectionState(
                        clientStream: client ?? streamKey, handshakeConfirmed: client != nil, lastActivity: now))
                while connections.count > configuration.maximumStreams {
                    connections.removeOldest()
                }
            }
        }

        /// Maps `scratch` (the TCP engine's deliveries) to connection events.
        ///
        /// A connection that closes part-way through a batch (possible in
        /// `flush` and `close`, which cover many streams) keeps its roles for
        /// the rest of the batch, so its other half-stream's events still get
        /// the right direction and are not re-registered as a new connection.
        private mutating func mapDeliveries(
            isRST: Bool, now: Int64, forceCloseConnection: Bool, into events: inout [TCPConnectionEvent]
        ) {
            events.reserveCapacity(events.count + scratch.count)
            var closedInBatch: [ConnectionKey: ConnectionState] = [:]

            for delivery in scratch {
                let connKey = delivery.stream.connection
                let direction: TCPDirection
                let connClosed: Bool
                if !closedInBatch.isEmpty, var state = closedInBatch[connKey] {
                    direction = state.record(delivery, resetsConnection: isRST, now: now)
                    closedInBatch[connKey] = state
                    connClosed = true
                } else {
                    let slot =
                        connections.slot(for: connKey)
                        ?? connections.insert(
                            connKey,
                            ConnectionState(
                                clientStream: delivery.stream, handshakeConfirmed: false, lastActivity: now))
                    direction = connections[slot].record(delivery, resetsConnection: isRST, now: now)
                    connClosed =
                        forceCloseConnection
                        || (connections[slot].clientClosed && connections[slot].serverClosed)
                    if connClosed {
                        closedInBatch[connKey] = connections.remove(at: slot)
                    } else {
                        connections.touch(slot)
                    }
                }

                events.append(
                    TCPConnectionEvent(
                        connection: connKey,
                        stream: delivery.stream,
                        direction: direction,
                        data: delivery.data,
                        sequenceNumber: delivery.sequenceNumber,
                        gapLength: delivery.gapLength,
                        isEnd: delivery.isEnd,
                        isConnectionClosed: connClosed))
            }
        }
    }
}
