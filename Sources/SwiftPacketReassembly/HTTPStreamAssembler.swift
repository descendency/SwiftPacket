import Foundation
import SwiftPacketCore

/// A completed HTTP/1.x message recovered from a reassembled TCP stream.
public struct HTTPStreamEvent: Sendable {
    /// The half-stream (direction) this message arrived on.
    public let stream: TCPStreamKey
    /// The parsed HTTP request or response head.
    public let message: HTTPMessage
    /// The decoded body bytes (de-chunked for `Transfer-Encoding: chunked`),
    /// capped at ``HTTPStreamAssembler/Configuration/maximumBodyBytes``.
    public let body: Data
    /// Total body bytes observed on the wire (may exceed `body.count` when
    /// ``bodyTruncated`` is `true`).
    public let bodyBytesObserved: Int
    /// Whether the retained body was truncated to fit `maximumBodyBytes`.
    public let bodyTruncated: Bool

    /// The bidirectional connection this message belongs to.
    public var connection: ConnectionKey { stream.connection }
}

/// Recovers HTTP/1.x requests and responses — including `Content-Length`,
/// `Transfer-Encoding: chunked`, and close-delimited bodies — across TCP
/// segments and keep-alive pipelines.
///
/// Mirrors ``TLSStreamAssembler``: feed every packet through ``process(_:now:)``
/// and consume the emitted ``HTTPStreamEvent`` values. Non-HTTP streams are
/// dropped eagerly as soon as the leading bytes cannot be HTTP/1.x.
public actor HTTPStreamAssembler {
    public struct Configuration: Sendable {
        /// Maximum body bytes retained per message (default 1 MiB). Bytes
        /// beyond this limit are still counted and skipped so keep-alive
        /// framing stays synchronized.
        public var maximumBodyBytes: Int

        public init(maximumBodyBytes: Int = 1 << 20) {
            self.maximumBodyBytes = maximumBodyBytes
        }
    }

    private enum Phase {
        case header
        case fixedBody(message: HTTPMessage, remaining: Int, body: Data, observed: Int, truncated: Bool)
        case chunkedSize(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
        case chunkedData(message: HTTPMessage, remaining: Int, body: Data, observed: Int, truncated: Bool)
        case chunkedCRLF(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
        case chunkedTrailers(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
        case untilClose(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
        case ignored
    }

    private struct StreamState {
        var buffer = Data()
        var phase: Phase = .header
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

    public func process(_ packet: Packet, now: Date = Date()) async -> [HTTPStreamEvent] {
        consume(await reassembler.process(packet, now: now), now: now)
    }

    public func flush(force: Bool = false, now: Date = Date()) async -> [HTTPStreamEvent] {
        let events = consume(await reassembler.flush(force: force, now: now), now: now)
        let deadline = now.addingTimeInterval(-reassemblerTimeout)
        states = states.filter { $0.value.lastActivity >= deadline }
        return events
    }

    public func close(now: Date = Date()) async -> [HTTPStreamEvent] {
        var events = consume(await reassembler.close(now: now), now: now)
        // Emit any pending close-delimited responses.
        for (key, state) in states {
            if case let .untilClose(message, body, observed, truncated) = state.phase {
                events.append(
                    HTTPStreamEvent(
                        stream: key, message: message, body: body,
                        bodyBytesObserved: observed, bodyTruncated: truncated))
            }
        }
        states.removeAll()
        return events
    }

    private func consume(_ deliveries: [TCPSegmentDelivery], now: Date) -> [HTTPStreamEvent] {
        var events: [HTTPStreamEvent] = []
        for delivery in deliveries {
            events.append(contentsOf: handle(delivery, now: now))
        }
        return events
    }

    private func handle(_ delivery: TCPSegmentDelivery, now: Date) -> [HTTPStreamEvent] {
        if delivery.hasGap {
            if delivery.isEnd {
                states[delivery.stream] = nil
            } else {
                var state = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
                state.phase = .ignored
                state.buffer = Data()
                state.lastActivity = now
                states[delivery.stream] = state
            }
            return []
        }

        if delivery.isEnd && delivery.data.isEmpty {
            if let existing = states.removeValue(forKey: delivery.stream),
                case let .untilClose(message, body, observed, truncated) = existing.phase
            {
                return [
                    HTTPStreamEvent(
                        stream: delivery.stream, message: message, body: body,
                        bodyBytesObserved: observed, bodyTruncated: truncated)
                ]
            }
            return []
        }

        var state = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
        state.lastActivity = now

        if case .ignored = state.phase {
            states[delivery.stream] = delivery.isEnd ? nil : state
            return []
        }

        if !delivery.data.isEmpty {
            state.buffer.append(delivery.data)
        }

        var events: [HTTPStreamEvent] = []
        advance(&state, stream: delivery.stream, isEnd: delivery.isEnd, events: &events)
        states[delivery.stream] = delivery.isEnd ? nil : state
        return events
    }

    private func appendBody(
        _ chunk: Data, into body: inout Data, observed: inout Int, truncated: inout Bool
    ) {
        observed += chunk.count
        let budget = configuration.maximumBodyBytes - body.count
        if budget > 0 {
            let take = min(budget, chunk.count)
            body.append(chunk.prefix(take))
            if take < chunk.count { truncated = true }
        } else if !chunk.isEmpty {
            truncated = true
        }
    }

    private func advance(
        _ state: inout StreamState, stream: TCPStreamKey, isEnd: Bool,
        events: inout [HTTPStreamEvent]
    ) {
        while true {
            switch state.phase {
            case .ignored:
                state.buffer = Data()
                return

            case .header:
                switch HTTPFramer.parse(state.buffer) {
                case .incomplete:
                    return
                case .notHTTP:
                    state.phase = .ignored
                    state.buffer = Data()
                    return
                case let .message(message):
                    state.buffer.removeFirst(message.headerLength)
                    switch message.bodyFraming {
                    case .none, .length(0):
                        events.append(
                            HTTPStreamEvent(
                                stream: stream, message: message, body: Data(),
                                bodyBytesObserved: 0, bodyTruncated: false))
                        continue
                    case let .length(length):
                        state.phase = .fixedBody(
                            message: message, remaining: length, body: Data(),
                            observed: 0, truncated: false)
                    case .chunked:
                        state.phase = .chunkedSize(
                            message: message, body: Data(), observed: 0, truncated: false)
                    case .untilClose:
                        state.phase = .untilClose(
                            message: message, body: Data(), observed: 0, truncated: false)
                    }
                }

            case .fixedBody(let message, var remaining, var body, var observed, var truncated):
                // Drop the enum's reference to `body` before appending so the
                // append is in place rather than a full copy of the body so far.
                // Every path below reassigns `state.phase`.
                state.phase = .header
                if !state.buffer.isEmpty {
                    let take = min(remaining, state.buffer.count)
                    appendBody(
                        state.buffer.prefix(take), into: &body, observed: &observed,
                        truncated: &truncated)
                    state.buffer.removeFirst(take)
                    remaining -= take
                }
                if remaining == 0 {
                    events.append(
                        HTTPStreamEvent(
                            stream: stream, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: truncated))
                    state.phase = .header
                } else {
                    state.phase = .fixedBody(
                        message: message, remaining: remaining, body: body,
                        observed: observed, truncated: truncated)
                    return
                }

            case .chunkedSize(let message, let body, let observed, let truncated):
                guard let crlf = Self.findCRLF(in: state.buffer) else {
                    if state.buffer.count > 256 {
                        state.phase = .ignored
                        state.buffer = Data()
                    }
                    return
                }
                let line = String(
                    decoding: state.buffer[state.buffer.startIndex..<(state.buffer.startIndex + crlf)],
                    as: UTF8.self)
                state.buffer.removeFirst(crlf + 2)
                let sizeToken = line.split(separator: ";", maxSplits: 1).first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                guard !sizeToken.isEmpty,
                    sizeToken.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                    let chunkSize = Int(sizeToken, radix: 16)
                else {
                    state.phase = .ignored
                    state.buffer = Data()
                    return
                }
                if chunkSize == 0 {
                    state.phase = .chunkedTrailers(
                        message: message, body: body, observed: observed, truncated: truncated)
                } else {
                    state.phase = .chunkedData(
                        message: message, remaining: chunkSize, body: body,
                        observed: observed, truncated: truncated)
                }

            case .chunkedData(let message, var remaining, var body, var observed, var truncated):
                state.phase = .header  // release `body` for in-place append (see .fixedBody)
                if !state.buffer.isEmpty {
                    let take = min(remaining, state.buffer.count)
                    appendBody(
                        state.buffer.prefix(take), into: &body, observed: &observed,
                        truncated: &truncated)
                    state.buffer.removeFirst(take)
                    remaining -= take
                }
                if remaining == 0 {
                    state.phase = .chunkedCRLF(
                        message: message, body: body, observed: observed, truncated: truncated)
                } else {
                    state.phase = .chunkedData(
                        message: message, remaining: remaining, body: body,
                        observed: observed, truncated: truncated)
                    return
                }

            case .chunkedCRLF(let message, let body, let observed, let truncated):
                guard state.buffer.count >= 2 else { return }
                let b = state.buffer.startIndex
                guard state.buffer[b] == 0x0D && state.buffer[b + 1] == 0x0A else {
                    state.phase = .ignored
                    state.buffer = Data()
                    return
                }
                state.buffer.removeFirst(2)
                state.phase = .chunkedSize(
                    message: message, body: body, observed: observed, truncated: truncated)

            case .chunkedTrailers(let message, let body, let observed, let truncated):
                // Either an immediate CRLF (no trailers) or trailers terminated by CRLF CRLF.
                if state.buffer.count >= 2 {
                    let b = state.buffer.startIndex
                    if state.buffer[b] == 0x0D && state.buffer[b + 1] == 0x0A {
                        state.buffer.removeFirst(2)
                        events.append(
                            HTTPStreamEvent(
                                stream: stream, message: message, body: body,
                                bodyBytesObserved: observed, bodyTruncated: truncated))
                        state.phase = .header
                        continue
                    }
                }
                if let end = Self.findDoubleCRLF(in: state.buffer) {
                    state.buffer.removeFirst(end + 4)
                    events.append(
                        HTTPStreamEvent(
                            stream: stream, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: truncated))
                    state.phase = .header
                } else {
                    if state.buffer.count > HTTPFramer.maximumHeaderBytes {
                        state.phase = .ignored
                        state.buffer = Data()
                    }
                    return
                }

            case .untilClose(let message, var body, var observed, var truncated):
                state.phase = .header  // release `body` for in-place append (see .fixedBody)
                if !state.buffer.isEmpty {
                    appendBody(
                        state.buffer, into: &body, observed: &observed, truncated: &truncated)
                    state.buffer = Data()
                }
                if isEnd {
                    events.append(
                        HTTPStreamEvent(
                            stream: stream, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: truncated))
                    state.phase = .ignored
                } else {
                    state.phase = .untilClose(
                        message: message, body: body, observed: observed, truncated: truncated)
                }
                return
            }
        }
    }

    private static func findCRLF(in data: Data) -> Int? {
        guard data.count >= 2 else { return nil }
        let base = data.startIndex
        for offset in 0...(data.count - 2) {
            if data[base + offset] == 0x0D && data[base + offset + 1] == 0x0A { return offset }
        }
        return nil
    }

    private static func findDoubleCRLF(in data: Data) -> Int? {
        guard data.count >= 4 else { return nil }
        let base = data.startIndex
        for offset in 0...(data.count - 4) {
            if data[base + offset] == 0x0D && data[base + offset + 1] == 0x0A
                && data[base + offset + 2] == 0x0D && data[base + offset + 3] == 0x0A
            {
                return offset
            }
        }
        return nil
    }
}
