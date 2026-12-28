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
///
/// Responses are matched to the requests seen on the other direction of the
/// connection, because a response to `HEAD` has no body even when it declares
/// a `Content-Length`. If the request was not captured, the response is framed
/// by its headers alone.
///
/// An `actor` that owns one ``Engine`` and forwards every call to it (one
/// actor hop per call, no nested awaits). Timeouts follow packet time; see
/// ``TCPReassembler/Engine``.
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
    public func process(_ packet: Packet, now: Date? = nil) -> [HTTPStreamEvent] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [HTTPStreamEvent] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [HTTPStreamEvent] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Flushes reassembly and drops idle streams. `now` defaults to the
    /// latest packet time seen.
    public func flush(force: Bool = false, now: Date? = nil) -> [HTTPStreamEvent] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [HTTPStreamEvent] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains everything at end of capture, emitting pending close-delimited
    /// messages.
    public func close(now: Date? = nil) -> [HTTPStreamEvent] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [HTTPStreamEvent] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension HTTPStreamAssembler {
    /// The synchronous engine behind ``HTTPStreamAssembler``: a
    /// ``TCPReassembler/Engine`` stored inline plus the per-stream HTTP state
    /// machines, as a value you own and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``HTTPStreamAssembler`` actor).
    /// Time, input and ownership rules are those of ``TCPReassembler/Engine``.
    ///
    /// Each stream keeps only its unconsumed bytes. A delivery that arrives
    /// while nothing is buffered is parsed in place (body bytes go straight
    /// into the message body); only a leftover partial head, chunk line or
    /// similar is copied into the stream's buffer, and the buffer is consumed
    /// by re-slicing and compacted once its consumed prefix outgrows what is
    /// left.
    public struct Engine: Sendable {
        fileprivate enum Phase: Sendable {
            case header
            case fixedBody(message: HTTPMessage, remaining: Int, body: Data, observed: Int, truncated: Bool)
            case chunkedSize(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
            case chunkedData(message: HTTPMessage, remaining: Int, body: Data, observed: Int, truncated: Bool)
            case chunkedCRLF(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
            case chunkedTrailers(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
            case untilClose(message: HTTPMessage, body: Data, observed: Int, truncated: Bool)
            case ignored
        }

        /// How far into the unconsumed bytes the searches below have looked,
        /// so that bytes arriving in small pieces are not searched again for
        /// each piece. Reset whenever the searched bytes are consumed.
        fileprivate struct SearchProgress: Sendable {
            var head = HTTPFramer.HeadProgress()
            /// No trailer section ends before this offset.
            var trailers = 0
        }

        fileprivate struct StreamState: Sendable {
            /// Unconsumed bytes, always engine-owned storage (possibly a slice
            /// of it, with the consumed prefix not yet compacted away).
            var buffer = Data()
            var phase: Phase = .header
            var progress = SearchProgress()
            var lastActivity: Int64
        }

        /// The requests on a connection whose responses have not been seen, in
        /// order. A response to HEAD has no body whatever its headers say, so
        /// framing a response needs to know which request it answers.
        fileprivate struct UnansweredRequests: Sendable {
            /// Whether each request was a HEAD, oldest first.
            private var isHEAD: [Bool] = []
            /// Too many requests went unanswered (a capture of one direction
            /// only, say); responses can no longer be matched.
            private var lostTrack = false
            var lastActivity: Int64

            static let limit = 256

            init(lastActivity: Int64) {
                self.lastActivity = lastActivity
            }

            mutating func sent(isHEAD head: Bool) {
                if lostTrack { return }
                if isHEAD.count >= Self.limit {
                    lostTrack = true
                    isHEAD = []
                } else {
                    isHEAD.append(head)
                }
            }

            /// Takes the oldest request; `nil` when it was not seen.
            mutating func answered() -> Bool? { isHEAD.isEmpty ? nil : isHEAD.removeFirst() }
            var isEmpty: Bool { isHEAD.isEmpty && !lostTrack }
        }

        /// Body limits for parsed messages.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var tcp: TCPReassembler.Engine
        private var clock: ReassemblyClock
        private var states: [TCPStreamKey: StreamState] = [:]
        private let maximumStreams: Int
        /// Requests seen and not yet answered, keyed by the half-stream their
        /// responses arrive on.
        private var unanswered = LRUTable<TCPStreamKey, UnansweredRequests>()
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
            self.maximumStreams = reassemblerConfiguration.maximumStreams
        }

        /// The number of half-streams currently tracked.
        public var trackedStreamCount: Int { states.count }

        // MARK: Entry points

        /// Processes one packet, appending completed messages to `events`.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [HTTPStreamEvent]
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

        /// Processes one packet and returns the messages it completed.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [HTTPStreamEvent] {
            var events: [HTTPStreamEvent] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes a stack filled by `StackDecoder`, appending completed
        /// messages (see ``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
        /// for `ownership`; emitted events never alias the input).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into events: inout [HTTPStreamEvent]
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

        /// Processes a stack filled by `StackDecoder` and returns the messages
        /// it completed.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [HTTPStreamEvent] {
            var events: [HTTPStreamEvent] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Flushes reassembly (skipping unrecoverable gaps) and drops idle
        /// streams, appending any messages that completes.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into events: inout [HTTPStreamEvent]
        ) {
            let now = resolve(nowNanoseconds, nil)
            tcp.flush(force: force, at: now, into: &scratch)
            consumeScratch(now: now, into: &events)
            dropIdle(now: now)
        }

        /// Flushes reassembly and drops idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [HTTPStreamEvent] {
            var events: [HTTPStreamEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains everything at end of capture, appending pending
        /// close-delimited messages.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [HTTPStreamEvent]) {
            let now = resolve(nowNanoseconds, nil)
            tcp.closeAll(into: &scratch)
            consumeScratch(now: now, into: &events)
            finish(into: &events)
        }

        /// Drains everything at end of capture.
        public mutating func close(nowNanoseconds: Int64? = nil) -> [HTTPStreamEvent] {
            var events: [HTTPStreamEvent] = []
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
        private mutating func consumeScratch(now: Int64, into events: inout [HTTPStreamEvent]) {
            consume(scratch, evicted: tcp.takeEvicted(), now: now, into: &events)
            scratch.removeAll(keepingCapacity: true)
        }

        // MARK: Composition (used by `StreamAssembler.Engine`, which has its
        // own clock and TCP engine, and leaves the ones here unused)

        /// Handles what one call on a TCP engine produced: its deliveries, and
        /// the streams its cap evicted.
        mutating func consume(
            _ deliveries: [TCPSegmentDelivery], evicted: [TCPStreamKey], now: Int64,
            into events: inout [HTTPStreamEvent]
        ) {
            for delivery in deliveries {
                handle(delivery, now: now, events: &events)
            }
            // Keep only streams the TCP engine still tracks: it bounds them,
            // and a stream picked up again after eviction has bytes missing,
            // which must not be spliced into the message being read.
            for stream in evicted {
                if let state = states.removeValue(forKey: stream),
                    case let .untilClose(message, body, observed, _) = state.phase
                {
                    events.append(
                        HTTPStreamEvent(
                            stream: stream, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: true))
                }
                // Requests or responses will be missing from here on, so the
                // two can no longer be matched up.
                _ = unanswered.take(stream)
                _ = unanswered.take(stream.reversed)
            }
        }

        /// Adjusts every last-activity time after the owning clock jumped.
        mutating func restamp(_ adjustment: ReassemblyClock.Adjustment, now: Int64) {
            unanswered.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) }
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
            while let idle = unanswered.withOldest({ _, requests in
                ReassemblyClock.isIdle(last: requests.lastActivity, now: now, timeout: timeout)
            }), idle {
                unanswered.removeOldest()
            }
        }

        /// Drops all state at end of capture, appending pending close-delimited
        /// messages.
        mutating func finish(into events: inout [HTTPStreamEvent]) {
            for (key, state) in states {
                if case let .untilClose(message, body, observed, truncated) = state.phase {
                    events.append(
                        HTTPStreamEvent(
                            stream: key, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: truncated))
                }
            }
            states.removeAll()
            unanswered.removeAll()
        }

        /// Notes a message head and returns how its body is framed, given the
        /// request it answers.
        private mutating func framing(of message: HTTPMessage, on stream: TCPStreamKey, now: Int64) -> HTTPBodyFraming {
            switch message.kind {
            case let .request(method, _, _):
                let responses = stream.reversed
                var requests = unanswered.take(responses) ?? UnansweredRequests(lastActivity: now)
                requests.lastActivity = now
                requests.sent(isHEAD: method == "HEAD")
                unanswered.append(responses, requests)
                while unanswered.count > maximumStreams { unanswered.removeOldest() }
                return message.bodyFraming
            case let .response(_, status, _):
                // Interim (1xx) responses precede the real one.
                if (100..<200).contains(status) { return message.bodyFraming(forRequestMethod: nil) }
                guard var requests = unanswered.take(stream) else {
                    return message.bodyFraming(forRequestMethod: nil)
                }
                let toHEAD = requests.answered() ?? false
                if !requests.isEmpty {
                    requests.lastActivity = now
                    unanswered.append(stream, requests)
                }
                return message.bodyFraming(forRequestMethod: toHEAD ? "HEAD" : nil)
            }
        }

        private mutating func handle(_ delivery: TCPSegmentDelivery, now: Int64, events: inout [HTTPStreamEvent]) {
            // No more (readable) responses on this stream.
            if delivery.isEnd || delivery.hasGap { _ = unanswered.take(delivery.stream) }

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
                return
            }

            if delivery.isEnd && delivery.data.isEmpty {
                if let existing = states.removeValue(forKey: delivery.stream),
                    case let .untilClose(message, body, observed, truncated) = existing.phase
                {
                    events.append(
                        HTTPStreamEvent(
                            stream: delivery.stream, message: message, body: body,
                            bodyBytesObserved: observed, bodyTruncated: truncated))
                }
                return
            }

            var state = states.removeValue(forKey: delivery.stream) ?? StreamState(lastActivity: now)
            state.lastActivity = now

            if case .ignored = state.phase {
                states[delivery.stream] = delivery.isEnd ? nil : state
                return
            }

            // The unconsumed bytes: the delivery itself when nothing is
            // buffered (no copy), else the buffer with the delivery appended.
            var window: Data
            var owned: Bool
            if state.buffer.isEmpty {
                window = delivery.data
                owned = false
            } else {
                state.buffer.append(delivery.data)
                window = state.buffer
                state.buffer = Data()  // `window` now holds the only reference
                owned = true
            }

            advance(
                &state.phase, progress: &state.progress, window: &window, owned: &owned, stream: delivery.stream,
                isEnd: delivery.isEnd, now: now, events: &events)

            // Keep only what is left: copy it when it is still the delivery's
            // storage, or when the consumed prefix of our own storage has
            // outgrown it (amortized compaction; owned buffers start at 0).
            if window.isEmpty {
                state.buffer = Data()
            } else if !owned || window.startIndex > window.count {
                state.buffer = Data(window)
            } else {
                state.buffer = window
            }
            states[delivery.stream] = delivery.isEnd ? nil : state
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

        /// Runs the message state machine over `window` (the unconsumed bytes),
        /// consuming from its front by re-slicing (O(1)). `owned` says whether
        /// `window` is engine-owned storage or a slice of the delivery; header
        /// parsing always runs on owned bytes, because the parsed message keeps
        /// slices of its input.
        private mutating func advance(
            _ phase: inout Phase, progress: inout SearchProgress, window: inout Data, owned: inout Bool,
            stream: TCPStreamKey, isEnd: Bool, now: Int64, events: inout [HTTPStreamEvent]
        ) {
            while true {
                switch phase {
                case .ignored:
                    window = Data()
                    return

                case .header:
                    if !owned {
                        window = Data(window)
                        owned = true
                    }
                    switch HTTPFramer.parse(window, resuming: &progress.head) {
                    case .incomplete:
                        return
                    case .notHTTP:
                        phase = .ignored
                        window = Data()
                        return
                    case let .message(message):
                        progress.head = .init()
                        window.removeFirst(message.headerLength)
                        switch framing(of: message, on: stream, now: now) {
                        case .none, .length(0):
                            events.append(
                                HTTPStreamEvent(
                                    stream: stream, message: message, body: Data(),
                                    bodyBytesObserved: 0, bodyTruncated: false))
                            continue
                        case let .length(length):
                            // Reserve for the body up front (bounded, so a large
                            // declared length costs nothing until bytes arrive).
                            var body = Data()
                            body.reserveCapacity(min(length, configuration.maximumBodyBytes, 64 << 10))
                            phase = .fixedBody(
                                message: message, remaining: length, body: body,
                                observed: 0, truncated: false)
                        case .chunked:
                            phase = .chunkedSize(
                                message: message, body: Data(), observed: 0, truncated: false)
                        case .untilClose:
                            phase = .untilClose(
                                message: message, body: Data(), observed: 0, truncated: false)
                        }
                    }

                case .fixedBody(let message, var remaining, var body, var observed, var truncated):
                    // Drop the enum's reference to `body` before appending so the
                    // append is in place rather than a full copy of the body so far.
                    // Every path below reassigns `phase`.
                    phase = .header
                    if !window.isEmpty {
                        let take = min(remaining, window.count)
                        appendBody(
                            window.prefix(take), into: &body, observed: &observed,
                            truncated: &truncated)
                        window.removeFirst(take)
                        remaining -= take
                    }
                    if remaining == 0 {
                        events.append(
                            HTTPStreamEvent(
                                stream: stream, message: message, body: body,
                                bodyBytesObserved: observed, bodyTruncated: truncated))
                        phase = .header
                    } else {
                        phase = .fixedBody(
                            message: message, remaining: remaining, body: body,
                            observed: observed, truncated: truncated)
                        return
                    }

                case .chunkedSize(let message, let body, let observed, let truncated):
                    guard let crlf = Self.findCRLF(in: window) else {
                        if window.count > 256 {
                            phase = .ignored
                            window = Data()
                        }
                        return
                    }
                    let line = String(
                        decoding: window[window.startIndex..<(window.startIndex + crlf)],
                        as: UTF8.self)
                    window.removeFirst(crlf + 2)
                    let sizeToken = line.split(separator: ";", maxSplits: 1).first?
                        .trimmingCharacters(in: .whitespaces) ?? ""
                    guard !sizeToken.isEmpty,
                        sizeToken.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                        let chunkSize = Int(sizeToken, radix: 16)
                    else {
                        phase = .ignored
                        window = Data()
                        return
                    }
                    if chunkSize == 0 {
                        phase = .chunkedTrailers(
                            message: message, body: body, observed: observed, truncated: truncated)
                    } else {
                        phase = .chunkedData(
                            message: message, remaining: chunkSize, body: body,
                            observed: observed, truncated: truncated)
                    }

                case .chunkedData(let message, var remaining, var body, var observed, var truncated):
                    phase = .header  // release `body` for in-place append (see .fixedBody)
                    if !window.isEmpty {
                        let take = min(remaining, window.count)
                        appendBody(
                            window.prefix(take), into: &body, observed: &observed,
                            truncated: &truncated)
                        window.removeFirst(take)
                        remaining -= take
                    }
                    if remaining == 0 {
                        phase = .chunkedCRLF(
                            message: message, body: body, observed: observed, truncated: truncated)
                    } else {
                        phase = .chunkedData(
                            message: message, remaining: remaining, body: body,
                            observed: observed, truncated: truncated)
                        return
                    }

                case .chunkedCRLF(let message, let body, let observed, let truncated):
                    guard window.count >= 2 else { return }
                    let b = window.startIndex
                    guard window[b] == 0x0D && window[b + 1] == 0x0A else {
                        phase = .ignored
                        window = Data()
                        return
                    }
                    window.removeFirst(2)
                    phase = .chunkedSize(
                        message: message, body: body, observed: observed, truncated: truncated)

                case .chunkedTrailers(let message, let body, let observed, let truncated):
                    // Either an immediate CRLF (no trailers) or trailers terminated by CRLF CRLF.
                    if window.count >= 2 {
                        let b = window.startIndex
                        if window[b] == 0x0D && window[b + 1] == 0x0A {
                            window.removeFirst(2)
                            events.append(
                                HTTPStreamEvent(
                                    stream: stream, message: message, body: body,
                                    bodyBytesObserved: observed, bodyTruncated: truncated))
                            phase = .header
                            continue
                        }
                    }
                    if let end = Self.findDoubleCRLF(in: window, from: progress.trailers) {
                        progress.trailers = 0
                        window.removeFirst(end + 4)
                        events.append(
                            HTTPStreamEvent(
                                stream: stream, message: message, body: body,
                                bodyBytesObserved: observed, bodyTruncated: truncated))
                        phase = .header
                    } else {
                        progress.trailers = max(0, window.count - 3)
                        if window.count > HTTPFramer.maximumHeaderBytes {
                            phase = .ignored
                            window = Data()
                        }
                        return
                    }

                case .untilClose(let message, var body, var observed, var truncated):
                    phase = .header  // release `body` for in-place append (see .fixedBody)
                    if !window.isEmpty {
                        appendBody(
                            window, into: &body, observed: &observed, truncated: &truncated)
                        window = Data()
                    }
                    if isEnd {
                        events.append(
                            HTTPStreamEvent(
                                stream: stream, message: message, body: body,
                                bodyBytesObserved: observed, bodyTruncated: truncated))
                        phase = .ignored
                    } else {
                        phase = .untilClose(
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

        private static func findDoubleCRLF(in data: Data, from start: Int) -> Int? {
            data.withUnsafeBytes { bytes in
                var offset = start
                while offset + 4 <= bytes.count {
                    if bytes[offset] == 0x0D && bytes[offset + 1] == 0x0A
                        && bytes[offset + 2] == 0x0D && bytes[offset + 3] == 0x0A
                    {
                        return offset
                    }
                    offset += 1
                }
                return nil
            }
        }
    }
}
