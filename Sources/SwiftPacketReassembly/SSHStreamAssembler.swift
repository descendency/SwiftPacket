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
public actor SSHStreamAssembler {
    public struct Configuration: Sendable {
        /// Maximum handshake bytes buffered per half-stream before dropping it.
        public var maximumHandshakeBytes: Int

        public init(maximumHandshakeBytes: Int = 65_536) {
            self.maximumHandshakeBytes = maximumHandshakeBytes
        }
    }

    private enum Phase {
        case awaitingBanner
        case awaitingKEXInit
        case done
    }

    private struct StreamState {
        var buffer = Data()
        var phase: Phase = .awaitingBanner
        var lastActivity: Date
    }

    private let configuration: Configuration
    private let reassembler: TCPReassembler
    private let reassemblerTimeout: TimeInterval
    private var states: [TCPStreamKey: StreamState] = [:]

    /// The number of half-streams currently tracked.
    public var trackedStreamCount: Int { states.count }

    public init(
        configuration: Configuration = Configuration(),
        reassemblerConfiguration: TCPReassembler.Configuration = .init()
    ) {
        self.configuration = configuration
        self.reassemblerTimeout = reassemblerConfiguration.streamTimeout
        self.reassembler = TCPReassembler(configuration: reassemblerConfiguration)
    }

    public func process(_ packet: Packet, now: Date = Date()) async -> [SSHStreamEvent] {
        consume(await reassembler.process(packet, now: now), now: now)
    }

    public func flush(force: Bool = false, now: Date = Date()) async -> [SSHStreamEvent] {
        let events = consume(await reassembler.flush(force: force, now: now), now: now)
        let deadline = now.addingTimeInterval(-reassemblerTimeout)
        states = states.filter { $0.value.lastActivity >= deadline }
        return events
    }

    public func close(now: Date = Date()) async -> [SSHStreamEvent] {
        let events = consume(await reassembler.close(now: now), now: now)
        states.removeAll()
        return events
    }

    private func consume(_ deliveries: [TCPSegmentDelivery], now: Date) -> [SSHStreamEvent] {
        var events: [SSHStreamEvent] = []
        for delivery in deliveries {
            events.append(contentsOf: handle(delivery, now: now))
        }
        return events
    }

    private func handle(_ delivery: TCPSegmentDelivery, now: Date) -> [SSHStreamEvent] {
        if delivery.isEnd && delivery.data.isEmpty {
            states[delivery.stream] = nil
            return []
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
            return []
        }

        var state = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
        state.lastActivity = now

        if case .done = state.phase {
            states[delivery.stream] = delivery.isEnd ? nil : state
            return []
        }

        if !delivery.data.isEmpty {
            state.buffer.append(delivery.data)
        }
        if state.buffer.count > configuration.maximumHandshakeBytes {
            state.phase = .done
            state.buffer = Data()
            states[delivery.stream] = delivery.isEnd ? nil : state
            return []
        }

        var events: [SSHStreamEvent] = []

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
                return []
            }
        }

        if case .awaitingKEXInit = state.phase, state.buffer.count >= 5 {
            if let kex = SSHKEXInit.parse(state.buffer) {
                events.append(SSHStreamEvent(stream: delivery.stream, discovery: .kexInit(kex)))
                state.phase = .done
                state.buffer = Data()
            } else {
                // If the full declared binary packet is already present and it
                // wasn't KEXINIT (or its length is absurd), stop tracking.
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
        return events
    }

    private static func cannotBeSSH(_ data: Data) -> Bool {
        if data.count > 4096 { return true }
        // Reject leading binary bytes (NUL / control chars other than CR/LF/TAB).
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
