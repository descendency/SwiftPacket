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
/// Built directly on the same synchronous core as ``TCPReassembler`` with zero
/// extra actor hops, so concurrent callers see strictly serialized state
/// transitions.
public actor TCPConnectionAssembler {
    private struct ConnectionState {
        var clientStream: TCPStreamKey
        var handshakeConfirmed: Bool
        var clientClosed = false
        var serverClosed = false
        var clientBytes = 0
        var serverBytes = 0
        var lastActivity: Date
    }

    private let configuration: TCPReassembler.Configuration
    private var core: TCPReassemblerCore
    private var connections: [ConnectionKey: ConnectionState] = [:]

    public init(configuration: TCPReassembler.Configuration = .init()) {
        self.configuration = configuration
        self.core = TCPReassemblerCore(configuration: configuration)
    }

    /// The number of bidirectional TCP connections currently tracked.
    public var connectionCount: Int { connections.count }

    /// The number of underlying half-streams currently tracked.
    public var streamCount: Int { core.streamCount }

    /// Returns a snapshot of an active connection, or `nil` if unknown/closed.
    public func snapshot(for connection: ConnectionKey) -> TCPConnectionSnapshot? {
        guard let state = connections[connection] else { return nil }
        return TCPConnectionSnapshot(
            connection: connection,
            clientStream: state.clientStream,
            serverStream: state.clientStream.reversed,
            clientClosed: state.clientClosed,
            serverClosed: state.serverClosed,
            clientBytes: state.clientBytes,
            serverBytes: state.serverBytes)
    }

    /// Processes one packet and returns any ordered bidirectional events it
    /// made deliverable.
    public func process(_ packet: Packet, now: Date = Date()) -> [TCPConnectionEvent] {
        guard let tcp = packet.layer(TCP.self),
            let network = packet.networkFlow,
            let transport = packet.transportFlow
        else { return [] }

        let streamKey = TCPStreamKey(network: network, transport: transport)
        let connKey = streamKey.connection
        updateConnectionRole(connKey: connKey, streamKey: streamKey, tcp: tcp, now: now)

        let deliveries = core.process(packet, now: now)
        return mapDeliveries(deliveries, isRST: tcp.rst, now: now)
    }

    /// Skips past unrecoverable gaps and evicts idle half-streams and
    /// connections.
    public func flush(force: Bool = false, now: Date = Date()) -> [TCPConnectionEvent] {
        let deliveries = core.flush(force: force, now: now)
        let events = mapDeliveries(deliveries, isRST: false, now: now)
        let deadline = now.addingTimeInterval(-configuration.streamTimeout)
        connections = connections.filter { $0.value.lastActivity >= deadline }
        return events
    }

    /// Drains and removes every tracked connection (end of capture).
    public func close(now: Date = Date()) -> [TCPConnectionEvent] {
        let deliveries = core.close(now: now)
        var events = mapDeliveries(deliveries, isRST: false, now: now, forceCloseConnection: true)
        // Mark the final event for any remaining open connections as closing.
        if !connections.isEmpty {
            var remaining = Set(connections.keys)
            for index in events.indices.reversed() {
                if remaining.remove(events[index].connection) != nil {
                    let e = events[index]
                    events[index] = TCPConnectionEvent(
                        connection: e.connection, stream: e.stream, direction: e.direction,
                        data: e.data, sequenceNumber: e.sequenceNumber, gapLength: e.gapLength,
                        isEnd: true, isConnectionClosed: true)
                }
            }
            connections.removeAll()
        }
        return events
    }

    // MARK: - Internal helpers

    private func updateConnectionRole(
        connKey: ConnectionKey, streamKey: TCPStreamKey, tcp: TCP, now: Date
    ) {
        if var state = connections[connKey] {
            state.lastActivity = now
            if !state.handshakeConfirmed && state.clientBytes == 0 && state.serverBytes == 0 {
                if tcp.syn && !tcp.ack {
                    state.clientStream = streamKey
                    state.handshakeConfirmed = true
                } else if tcp.syn && tcp.ack {
                    state.clientStream = streamKey.reversed
                    state.handshakeConfirmed = true
                }
            }
            connections[connKey] = state
        } else {
            let clientStream: TCPStreamKey
            let confirmed: Bool
            if tcp.syn && !tcp.ack {
                clientStream = streamKey
                confirmed = true
            } else if tcp.syn && tcp.ack {
                clientStream = streamKey.reversed
                confirmed = true
            } else {
                clientStream = streamKey
                confirmed = false
            }
            connections[connKey] = ConnectionState(
                clientStream: clientStream, handshakeConfirmed: confirmed, lastActivity: now)
            enforceConnectionCap()
        }
    }

    private func mapDeliveries(
        _ deliveries: [TCPSegmentDelivery],
        isRST: Bool,
        now: Date,
        forceCloseConnection: Bool = false
    ) -> [TCPConnectionEvent] {
        var events: [TCPConnectionEvent] = []
        events.reserveCapacity(deliveries.count)

        for delivery in deliveries {
            let connKey = delivery.stream.connection
            var state =
                connections[connKey]
                ?? ConnectionState(
                    clientStream: delivery.stream, handshakeConfirmed: false, lastActivity: now)
            state.lastActivity = now

            let direction: TCPDirection =
                (delivery.stream == state.clientStream) ? .clientToServer : .serverToClient

            switch direction {
            case .clientToServer:
                state.clientBytes += delivery.data.count
                if delivery.isEnd { state.clientClosed = true }
            case .serverToClient:
                state.serverBytes += delivery.data.count
                if delivery.isEnd { state.serverClosed = true }
            }

            if isRST && delivery.isEnd {
                state.clientClosed = true
                state.serverClosed = true
            }

            let connClosed =
                forceCloseConnection || (state.clientClosed && state.serverClosed)
            if connClosed {
                connections[connKey] = nil
            } else {
                connections[connKey] = state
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
        return events
    }

    private func enforceConnectionCap() {
        guard connections.count > configuration.maximumStreams else { return }
        if let oldest = connections.min(by: { $0.value.lastActivity < $1.value.lastActivity })?.key
        {
            connections[oldest] = nil
        }
    }
}
