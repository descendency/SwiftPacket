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
    /// Whether `body` is not the whole body: it was cut to fit
    /// `maximumBodyBytes`, or, for one that runs until the connection closes,
    /// the capture is missing its end.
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
/// a `Content-Length`, and neither has one that accepts a `CONNECT`. If the
/// request was not captured, the response is framed by its headers alone.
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

            var isIgnored: Bool { if case .ignored = phase { return true } else { return false } }

            /// Stops looking at the stream.
            mutating func ignore() {
                phase = .ignored
                buffer = Data()
            }
        }

        /// The requests of each connection whose responses have not been seen,
        /// in order, keyed by the half-stream those will arrive on. A response
        /// to HEAD has no body whatever its headers say, so framing a response
        /// needs to know which request it answers.
        fileprivate struct UnansweredRequests: Sendable {
            /// The methods that change how a response is framed.
            private enum Method: UInt8, Sendable {
                case head, connect, other
            }

            private struct Queue: Sendable {
                /// Most connections have one outstanding request. Only
                /// pipelining needs the tail, oldest first from `next`.
                var first: Method
                var methods: [Method] = []
                var next = 0
                /// Too many requests went unanswered (a capture of one
                /// direction only, say); responses can no longer be matched.
                var lostTrack = false
                var lastActivity: Int64
            }

            private static let limit = 256

            private let maximumStreams: Int
            private var queues = LRUTable<StreamAddress, Queue>()

            init(maximumStreams: Int) {
                self.maximumStreams = maximumStreams
            }

            /// Notes a message head and returns how its body is framed.
            mutating func framing(of message: HTTPMessage, on stream: TCPStreamKey, now: Int64) -> HTTPBodyFraming {
                switch message.kind {
                case let .request(method, _, _):
                    sent(method == "HEAD" ? .head : method == "CONNECT" ? .connect : .other, on: stream, now: now)
                    return message.bodyFraming
                case let .response(_, status, _):
                    // Interim (1xx) responses precede the real one.
                    let isInterim = (100..<200).contains(status)
                    switch isInterim ? nil : answered(on: stream, now: now) {
                    case .head: return message.bodyFraming(forRequestMethod: "HEAD")
                    case .connect: return message.bodyFraming(forRequestMethod: "CONNECT")
                    case .other, nil: return message.bodyFraming(forRequestMethod: nil)
                    }
                }
            }

            private mutating func sent(_ method: Method, on stream: TCPStreamKey, now: Int64) {
                guard let responses = stream.address?.reversed else { return }
                let slot: Int
                if let known = queues.slot(for: responses) {
                    slot = known
                    queues[slot].lastActivity = now
                    queues.touch(slot)
                } else {
                    queues.insert(responses, Queue(first: method, lastActivity: now))
                    while queues.count > max(maximumStreams, 1) { queues.removeOldest() }
                    return
                }
                if queues[slot].lostTrack { return }
                if 1 + queues[slot].methods.count - queues[slot].next >= Self.limit {
                    queues[slot].lostTrack = true
                    queues[slot].methods = []
                    queues[slot].next = 0
                } else {
                    queues[slot].methods.append(method)
                }
            }

            /// Takes the oldest request; `nil` when it was not seen.
            private mutating func answered(on stream: TCPStreamKey, now: Int64) -> Method? {
                guard !queues.isEmpty, let address = stream.address, let slot = queues.slot(for: address),
                    !queues[slot].lostTrack else { return nil }
                let method = queues[slot].first
                if queues[slot].next == queues[slot].methods.count {
                    queues.remove(at: slot)
                    return method
                }
                let next = queues[slot].next
                queues[slot].first = queues[slot].methods[next]
                queues[slot].next += 1
                if queues[slot].next >= Self.limit {
                    queues[slot].methods.removeFirst(queues[slot].next)
                    queues[slot].next = 0
                }
                queues[slot].lastActivity = now
                queues.touch(slot)
                return method
            }

            /// Forgets the requests whose responses would arrive on `stream`.
            mutating func forget(_ stream: TCPStreamKey) {
                if !queues.isEmpty, let address = stream.address { queues.remove(address) }
            }

            mutating func removeAll() { queues.removeAll() }

            mutating func restamp(_ adjustment: ReassemblyClock.Adjustment, now: Int64) {
                queues.updateAll { adjustment.apply(to: &$0.lastActivity, now: now) }
            }

            /// Drops what is idle at `now`, unless `isTracked` says that a
            /// stream is still there (kept open by empty segments).
            mutating func dropIdle(now: Int64, timeout: Int64, isTracked: (StreamAddress) -> Bool) {
                while let slot = queues.oldest,
                    ReassemblyClock.isIdle(last: queues[slot].lastActivity, now: now, timeout: timeout)
                {
                    let stream = queues.key(at: slot)
                    if isTracked(stream) || isTracked(stream.reversed) {
                        queues[slot].lastActivity = now
                        queues.touch(slot)
                    } else {
                        queues.remove(at: slot)
                    }
                }
            }
        }

        /// Body limits for parsed messages.
        public let configuration: Configuration
        private let timeoutNanoseconds: Int64
        private var tcp: TCPReassembler.Engine
        private var clock: ReassemblyClock
        private var states = SlotTable<StreamState>()
        private var unanswered: UnansweredRequests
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
            self.unanswered = UnansweredRequests(maximumStreams: reassemblerConfiguration.maximumStreams)
        }

        /// The number of half-streams currently tracked.
        public var trackedStreamCount: Int { states.count }

        // MARK: Entry points

        /// Processes one packet, appending completed messages to `events`.
        public mutating func process(
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [HTTPStreamEvent]
        ) {
            guard let segment = TCPInput(packet) else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &events)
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
            guard let segment = TCPInput(stack) else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: ownership == .borrowed, into: &events)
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
            dropIdle(now: now, tcp: tcp)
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
            let streams = tcp.closeAll(into: &scratch)
            consumeScratch(now: now, into: &events)
            finish(streams, into: &events)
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

        private mutating func ingest(
            _ segment: TCPInput, now: Int64, copyRetained: Bool, into events: inout [HTTPStreamEvent]
        ) {
            if segment.syn && !segment.ack && !segment.rst,
                tcp.endConnection(reusedBy: segment, now: now, into: &scratch)
            {
                consumeScratch(now: now, into: &events)
                forgetRequests(of: segment.stream)
            }
            tcp.ingest(segment, now: now, copyRetained: copyRetained, into: &scratch)
            consumeScratch(now: now, into: &events)
        }

        /// Handles and then clears the TCP deliveries in `scratch`.
        private mutating func consumeScratch(now: Int64, into events: inout [HTTPStreamEvent]) {
            consume(scratch, evicted: tcp.takeEvicted(), now: now, into: &events)
            scratch.removeAll(keepingCapacity: true)
        }

        // MARK: Composition (used by `StreamAssembler.Engine`, which has its
        // own clock and TCP engine, and leaves the ones here unused)

        /// Handles a single delivery for ``StreamAssembler/Engine``, removing
        /// ignored or ended slots immediately and returning whether HTTP still
        /// needs future non-end segments on `delivery.slot`.
        mutating func handleForComposite(
            _ delivery: TCPSegmentDelivery, now: Int64, into events: inout [HTTPStreamEvent]
        ) -> Bool {
            let slot = delivery.slot
            if delivery.isEnd || delivery.hasGap { unanswered.forget(delivery.stream) }
            if delivery.hasGap || (delivery.isEnd && delivery.data.isEmpty) {
                end(delivery.stream, slot: slot, isCut: delivery.hasGap, events: &events)
                return false
            }
            if !states.contains(slot) {
                // Match the header parser's first-byte test before growing
                // the slot table. CR may start a split leading empty line.
                if let byte = delivery.data.first, byte != 0x0D, !HTTPFramer.canBegin(with: byte) {
                    return false
                }
                states.insert(StreamState(), at: slot)
            }
            states.states[slot]!.receive(
                delivery, maximumBodyBytes: configuration.maximumBodyBytes, requests: &unanswered, now: now,
                events: &events)
            if delivery.isEnd || states.states[slot]!.isIgnored {
                states.remove(at: slot)
                return false
            }
            return true
        }

        /// Forgets unanswered requests waiting for responses on `stream`.
        @inline(__always)
        mutating func forgetUnanswered(for stream: TCPStreamKey) {
            unanswered.forget(stream)
        }

        /// Handles streams evicted by the shared TCP engine's cap.
        mutating func evict(
            _ evicted: [TCPReassembler.Engine.StreamPlace], into events: inout [HTTPStreamEvent]
        ) {
            for stream in evicted {
                end(stream.key, slot: stream.slot, isCut: true, events: &events)
                forgetRequests(of: stream.key)
            }
        }

        /// Handles what one call on a TCP engine produced: its deliveries, and
        /// the streams its cap evicted.
        mutating func consume(
            _ deliveries: [TCPSegmentDelivery], evicted: [TCPReassembler.Engine.StreamPlace], now: Int64,
            into events: inout [HTTPStreamEvent]
        ) {
            for delivery in deliveries {
                handle(delivery, now: now, events: &events)
            }
            // Keep only streams the TCP engine still tracks: it bounds them,
            // and a stream picked up again after eviction has bytes missing,
            // which must not be spliced into the message being read.
            for stream in evicted {
                end(stream.key, slot: stream.slot, isCut: true, events: &events)
                // Requests or responses will be missing from here on, so the
                // two can no longer be matched up.
                forgetRequests(of: stream.key)
            }
        }

        /// Forgets the requests waiting for a response on a connection, in
        /// either direction.
        mutating func forgetRequests(of stream: TCPStreamKey) {
            unanswered.forget(stream)
            unanswered.forget(stream.reversed)
        }

        /// Adjusts every last-activity time after the owning clock jumped.
        mutating func restamp(_ adjustment: ReassemblyClock.Adjustment, now: Int64) {
            unanswered.restamp(adjustment, now: now)
        }

        /// Drops the requests of connections idle at `now` that `tcp`, which
        /// has just dropped its idle streams, no longer tracks.
        mutating func dropIdle(now: Int64, tcp: TCPReassembler.Engine) {
            unanswered.dropIdle(now: now, timeout: timeoutNanoseconds) { tcp.slot(for: $0) != nil }
        }

        /// Drops all state at end of capture, appending pending close-delimited
        /// messages, in the order of `streams`.
        mutating func finish(
            _ streams: [TCPReassembler.Engine.StreamPlace], into events: inout [HTTPStreamEvent]
        ) {
            for stream in streams {
                end(stream.key, slot: stream.slot, isCut: false, events: &events)
            }
            states.removeAll()
            unanswered.removeAll()
        }

        /// Drops a stream's state. A message that runs until the connection
        /// closes is complete now, unless the stream was cut short.
        private mutating func end(
            _ stream: TCPStreamKey, slot: Int, isCut: Bool, events: inout [HTTPStreamEvent]
        ) {
            if case let .untilClose(message, body, observed, truncated)? = states.remove(at: slot)?.phase {
                events.append(
                    HTTPStreamEvent(
                        stream: stream, message: message, body: body,
                        bodyBytesObserved: observed, bodyTruncated: truncated || isCut))
            }
        }

        private mutating func handle(_ delivery: TCPSegmentDelivery, now: Int64, events: inout [HTTPStreamEvent]) {
            let slot = delivery.slot
            // No more (readable) responses on this stream.
            if delivery.isEnd || delivery.hasGap { unanswered.forget(delivery.stream) }

            if delivery.hasGap || (delivery.isEnd && delivery.data.isEmpty) {
                end(delivery.stream, slot: slot, isCut: delivery.hasGap, events: &events)
                if !delivery.isEnd {
                    var state = StreamState()
                    state.ignore()
                    states.insert(state, at: slot)
                }
                return
            }

            if !states.contains(slot) { states.insert(StreamState(), at: slot) }
            if !states.states[slot]!.isIgnored {
                states.states[slot]!.receive(
                    delivery, maximumBodyBytes: configuration.maximumBodyBytes, requests: &unanswered, now: now,
                    events: &events)
            }
            if delivery.isEnd { states.remove(at: slot) }
        }
    }
}

// MARK: - One stream

extension HTTPStreamAssembler.Engine.StreamState {
    /// Takes in the next bytes of the stream.
    fileprivate mutating func receive(
        _ delivery: TCPSegmentDelivery, maximumBodyBytes: Int,
        requests: inout HTTPStreamAssembler.Engine.UnansweredRequests, now: Int64,
        events: inout [HTTPStreamEvent]
    ) {
        // The unconsumed bytes: the delivery itself when nothing is buffered
        // (no copy), else the buffer with the delivery appended.
        var window = delivery.data
        var owned = false
        if !buffer.isEmpty {
            buffer.append(window)
            window = buffer
            buffer = Data()  // `window` now holds the only reference
            owned = true
        }

        advance(
            window: &window, owned: &owned, stream: delivery.stream, isEnd: delivery.isEnd,
            maximumBodyBytes: maximumBodyBytes, requests: &requests, now: now, events: &events)

        // Keep only what is left: copy it when it is still the delivery's
        // storage, or when the consumed prefix of our own storage has outgrown
        // it (amortized compaction; owned buffers start at 0).
        if !window.isEmpty {
            buffer = !owned || window.startIndex > window.count ? Data(window) : window
        }
    }

    private static func appendBody(
        _ chunk: Data, limit: Int, into body: inout Data, observed: inout Int, truncated: inout Bool
    ) {
        observed += chunk.count
        let budget = limit - body.count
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
        window: inout Data, owned: inout Bool, stream: TCPStreamKey, isEnd: Bool, maximumBodyBytes: Int,
        requests: inout HTTPStreamAssembler.Engine.UnansweredRequests, now: Int64,
        events: inout [HTTPStreamEvent]
    ) {
        while true {
            switch phase {
            case .ignored:
                window = Data()
                return

            case .header:
                // An empty line may precede a message (RFC 9112 §2.2).
                while window.first == 0x0D {
                    if window.count == 1 { return }
                    guard window[window.startIndex + 1] == 0x0A else { break }
                    window.removeFirst(2)
                }
                guard let first = window.first else { return }
                guard HTTPFramer.canBegin(with: first) else {
                    phase = .ignored
                    window = Data()
                    return
                }
                // `HTTPFramer.parse` reads via `UnsafeRawBufferPointer` and
                // produces owned strings and `rawHeaderBlock`, so borrowing
                // `window` here is safe without a full-segment copy.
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
                    switch requests.framing(of: message, on: stream, now: now) {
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
                        body.reserveCapacity(min(length, maximumBodyBytes, 64 << 10))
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
                    Self.appendBody(
                        window.prefix(take), limit: maximumBodyBytes, into: &body, observed: &observed,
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
                let limit = HTTPChunkFramer.maximumSizeLineBytes
                guard let crlf = Self.findCRLF(in: window.prefix(limit)) else {
                    if window.count >= limit {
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
                    Self.appendBody(
                        window.prefix(take), limit: maximumBodyBytes, into: &body, observed: &observed,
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
                    Self.appendBody(
                        window, limit: maximumBodyBytes, into: &body, observed: &observed, truncated: &truncated)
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
