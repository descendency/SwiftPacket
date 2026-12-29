import Foundation
import SwiftPacketCore

/// A TLS handshake fact recovered from a reassembled stream.
public struct TLSHandshakeEvent: Sendable {
    /// What this event newly revealed.
    public enum Discovery: Sendable {
        case clientHello
        case serverHello
        case certificates
    }

    /// The half-stream (direction) the handshake bytes came from.
    public let stream: TCPStreamKey
    /// What triggered this event.
    public let discovery: Discovery
    /// The TLS content parsed from the stream so far. Read
    /// ``TLS/clientHello`` / ``TLS/serverHello`` / ``TLS/certificates``
    /// according to ``discovery``.
    public let tls: TLS

    /// The bidirectional connection the handshake belongs to.
    public var connection: ConnectionKey { stream.connection }
}

/// Recovers TLS handshakes — SNI, ALPN, JA3/JA3S, and certificate chains —
/// from live packets, reassembling the TCP streams first so a handshake that
/// spans several segments (a certificate chain almost always does) is parsed
/// as one piece.
///
/// This is the turnkey answer to the caveat on ``TLSDecoder``: feed every
/// packet through ``process(_:now:)`` and read the emitted
/// ``TLSHandshakeEvent``s, rather than reassembling streams and calling
/// ``TLSDecoder/parse(_:)`` yourself. Internally it drives a
/// ``TCPReassembler/Engine`` and parses each direction's accumulated bytes,
/// emitting an event the first time a ClientHello, ServerHello, or
/// certificate chain becomes complete.
///
/// Streams that don't begin with a TLS record are dropped after the first few
/// bytes, so non-TLS traffic costs almost nothing.
///
/// An `actor` that owns one ``Engine`` and forwards every call to it (one
/// actor hop per call, no nested awaits). Timeouts follow packet time; see
/// ``TCPReassembler/Engine``.
public actor TLSStreamAssembler {
    public struct Configuration: Sendable {
        /// Most handshake bytes to accumulate per stream before giving up
        /// (TLS handshakes fit comfortably; this only bounds abuse).
        public var maximumHandshakeBytes: Int

        public init(maximumHandshakeBytes: Int = 65_536) {
            self.maximumHandshakeBytes = maximumHandshakeBytes
        }
    }

    private var engine: Engine

    /// The number of half-streams currently tracked (for diagnostics/tests).
    public var trackedStreamCount: Int { engine.trackedStreamCount }

    public init(
        configuration: Configuration = Configuration(),
        reassemblerConfiguration: TCPReassembler.Configuration = .init()
    ) {
        self.engine = Engine(configuration: configuration, reassemblerConfiguration: reassemblerConfiguration)
    }

    /// Processes one packet, returning any TLS handshake facts it completed.
    /// `now` defaults to the packet's capture timestamp (see
    /// ``TCPReassembler/Engine`` for the full rules).
    public func process(_ packet: Packet, now: Date? = nil) -> [TLSHandshakeEvent] {
        engine.process(packet, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// Processes one packet at an explicit time in nanoseconds.
    public func process(_ packet: Packet, nowNanoseconds: Int64) -> [TLSHandshakeEvent] {
        engine.process(packet, nowNanoseconds: nowNanoseconds)
    }

    /// Processes a stack filled by `StackDecoder` that owns its bytes (decoded
    /// from a `CapturedPacket` or `Data`); feed borrowed-buffer stacks to an
    /// ``Engine`` inside the borrow callback instead.
    public func process(_ stack: DecodedStack, nowNanoseconds: Int64? = nil) -> [TLSHandshakeEvent] {
        engine.process(stack, ownership: .owned, nowNanoseconds: nowNanoseconds)
    }

    /// Flushes reassembly (skipping unrecoverable gaps) and returns any TLS
    /// facts that become parseable as a result. `now` defaults to the latest
    /// packet time seen.
    public func flush(force: Bool = false, now: Date? = nil) -> [TLSHandshakeEvent] {
        engine.flush(force: force, nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``flush(force:now:)`` at an explicit time in nanoseconds.
    public func flush(force: Bool = false, nowNanoseconds: Int64) -> [TLSHandshakeEvent] {
        engine.flush(force: force, nowNanoseconds: nowNanoseconds)
    }

    /// Drains all streams at end-of-capture.
    public func close(now: Date? = nil) -> [TLSHandshakeEvent] {
        engine.close(nowNanoseconds: ReassemblyClock.nanoseconds(now))
    }

    /// ``close(now:)`` at an explicit time in nanoseconds.
    public func close(nowNanoseconds: Int64) -> [TLSHandshakeEvent] {
        engine.close(nowNanoseconds: nowNanoseconds)
    }
}

extension TLSStreamAssembler {
    /// The synchronous engine behind ``TLSStreamAssembler``: a
    /// ``TCPReassembler/Engine`` stored inline plus per-stream handshake
    /// buffers, as a value you own and call without `await`.
    ///
    /// Not thread-safe: mutate one instance from one thread at a time (wrap
    /// it in your own isolation, or use the ``TLSStreamAssembler`` actor).
    /// Time, input and ownership rules are those of ``TCPReassembler/Engine``;
    /// handshake bytes are always copied into the engine's own buffers, so
    /// events never alias the input.
    ///
    /// A lightweight incremental scan follows the record and handshake-message
    /// boundaries as bytes arrive, and the accumulated buffer is re-parsed
    /// with ``TLSDecoder/parse(_:)`` only when a handshake message has just
    /// become complete or an application-data record header has appeared —
    /// the only moments a parse can reveal something new.
    public struct Engine: Sendable {
        /// Tracks TLS record and handshake-message boundaries over a growing
        /// buffer, mirroring how ``TLSDecoder`` walks it.
        fileprivate struct BoundaryScanner: Sendable {
            /// Buffer bytes already examined.
            var scanned = 0
            /// Fragment bytes left in the current record (0: expecting a
            /// record header).
            var recordRemaining = 0
            var inHandshakeRecord = false
            /// Handshake-message header bytes seen for the current message
            /// (type + 24-bit length), 0...4.
            var messageHeaderCount = 0
            var messageLength = 0
            var messageRemaining = 0
            /// The decoder stops at a malformed record header; nothing after
            /// it can change a parse.
            var stopped = false

            /// Examines the bytes appended since the last call and returns
            /// whether a fresh parse could find something new.
            mutating func scan(_ buffer: Data) -> Bool {
                var changed = false
                let base = buffer.startIndex
                while !stopped {
                    if recordRemaining == 0 {
                        guard buffer.count - scanned >= 5 else { break }
                        let start = base + scanned
                        let contentType = buffer[start]
                        let major = buffer[start + 1]
                        let length = Int(buffer[start + 3]) << 8 | Int(buffer[start + 4])
                        scanned += 5
                        guard (20...23).contains(contentType), major == 3 else {
                            stopped = true
                            changed = true
                            break
                        }
                        if contentType == 23 { changed = true }
                        inHandshakeRecord = contentType == 22
                        recordRemaining = length
                        continue
                    }
                    let available = min(buffer.count - scanned, recordRemaining)
                    guard available > 0 else { break }
                    if inHandshakeRecord {
                        var index = base + scanned
                        let end = index + available
                        while index < end {
                            if messageHeaderCount < 4 {
                                if messageHeaderCount > 0 {
                                    messageLength = messageLength << 8 | Int(buffer[index])
                                }
                                messageHeaderCount += 1
                                index += 1
                                if messageHeaderCount == 4 {
                                    messageRemaining = messageLength
                                    if messageRemaining == 0 {
                                        changed = true
                                        messageHeaderCount = 0
                                        messageLength = 0
                                    }
                                }
                            } else {
                                let take = min(end - index, messageRemaining)
                                index += take
                                messageRemaining -= take
                                if messageRemaining == 0 {
                                    changed = true
                                    messageHeaderCount = 0
                                    messageLength = 0
                                }
                            }
                        }
                    }
                    scanned += available
                    recordRemaining -= available
                }
                return changed
            }
        }

        fileprivate struct StreamState: Sendable {
            var buffer = Data()
            /// `nil` until enough bytes exist to judge; `false` drops the stream.
            var isTLS: Bool?
            var clientHelloReported = false
            var serverHelloReported = false
            var retryReported = false
            var certificatesReported = false
            var scanner = BoundaryScanner()

            /// Stops looking at the stream.
            mutating func giveUp() {
                isTLS = false
                buffer = Data()
            }

            /// Takes in the next bytes of the stream.
            mutating func receive(
                _ delivery: TCPSegmentDelivery, maximumHandshakeBytes: Int, events: inout [TLSHandshakeEvent],
                packetTLS: () -> TLS?
            ) {
                // Decide whether this even looks like TLS once we have a
                // record header, before copying anything that is not.
                if isTLS == nil {
                    if buffer.isEmpty, delivery.data.count >= 5 {
                        isTLS = TLSDecoder.looksLikeTLSRecord(delivery.data)
                    } else {
                        buffer.append(delivery.data)
                        guard buffer.count >= 5 else { return }
                        isTLS = TLSDecoder.looksLikeTLSRecord(buffer)
                    }
                    guard isTLS == true else { return giveUp() }
                    if buffer.isEmpty { buffer.append(delivery.data) }
                } else {
                    buffer.append(delivery.data)
                }

                // Bound accumulation.
                if buffer.count > maximumHandshakeBytes { return giveUp() }

                // Re-parse only when the new bytes completed a handshake
                // message or revealed an application-data record; otherwise a
                // parse would report exactly what the previous one did.
                guard scanner.scan(buffer) else { return }
                // Look up a packet layer lazily, only at the first delivery.
                // Never bypass the scanner, gap handling or the byte limit.
                let reused = buffer.count == delivery.data.count
                    ? packetTLS()?.reusingHandshake(in: buffer) : nil
                guard let tls = reused ?? (try? TLSDecoder.parseOwnedStream(buffer)) else { return }
                func report(_ discovery: TLSHandshakeEvent.Discovery) {
                    events.append(TLSHandshakeEvent(stream: delivery.stream, discovery: discovery, tls: tls))
                }
                if !clientHelloReported, tls.clientHello != nil {
                    clientHelloReported = true
                    report(.clientHello)
                }
                if !serverHelloReported, let hello = tls.serverHello {
                    // A HelloRetryRequest looks like a ServerHello; the real
                    // one follows the client's second attempt.
                    if !hello.isHelloRetryRequest {
                        serverHelloReported = true
                        report(.serverHello)
                    } else if !retryReported {
                        retryReported = true
                        report(.serverHello)
                    }
                }
                if !certificatesReported, !tls.certificates.isEmpty {
                    certificatesReported = true
                    report(.certificates)
                }

                // Stop buffering once we have everything passively observable
                // from this direction:
                // - ClientHello on the client half-stream
                // - Certificates on a TLS <= 1.2 server half-stream
                // - ServerHello negotiating TLS 1.3 (certificates are encrypted)
                // - Any ApplicationData record (handshake is over / encrypted)
                let isTLS13Server = serverHelloReported && (tls.serverHello?.negotiatedVersion ?? 0) >= 0x0304
                if clientHelloReported || certificatesReported || isTLS13Server
                    || tls.records.contains(where: \.isApplicationData)
                {
                    giveUp()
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
            _ packet: Packet, nowNanoseconds: Int64? = nil, into events: inout [TLSHandshakeEvent]
        ) {
            guard let segment = TCPInput(packet) else { return }
            let now = resolve(nowNanoseconds, packet.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: false, into: &events) {
                packet.layers.last as? TLS
            }
        }

        /// Processes one packet and returns the handshake facts it completed.
        public mutating func process(_ packet: Packet, nowNanoseconds: Int64? = nil) -> [TLSHandshakeEvent] {
            var events: [TLSHandshakeEvent] = []
            process(packet, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Processes a stack filled by `StackDecoder`, appending the handshake
        /// facts it completed (see
        /// ``TCPReassembler/Engine/process(_:ownership:nowNanoseconds:into:)``
        /// for `ownership`).
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil, into events: inout [TLSHandshakeEvent]
        ) {
            guard let segment = TCPInput(stack) else { return }
            let now = resolve(nowNanoseconds, stack.timestampNanoseconds)
            ingest(segment, now: now, copyRetained: ownership == .borrowed, into: &events) {
                stack.overflow.last as? TLS
            }
        }

        /// Processes a stack filled by `StackDecoder` and returns the handshake
        /// facts it completed.
        public mutating func process(
            _ stack: DecodedStack, ownership: PacketBufferOwnership = .borrowed,
            nowNanoseconds: Int64? = nil
        ) -> [TLSHandshakeEvent] {
            var events: [TLSHandshakeEvent] = []
            process(stack, ownership: ownership, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Flushes reassembly and drops idle streams, appending any facts that
        /// become parseable.
        public mutating func flush(
            force: Bool = false, nowNanoseconds: Int64? = nil, into events: inout [TLSHandshakeEvent]
        ) {
            let now = resolve(nowNanoseconds, nil)
            tcp.flush(force: force, at: now, into: &scratch)
            consumeScratch(into: &events)
        }

        /// Flushes reassembly and drops idle streams.
        public mutating func flush(force: Bool = false, nowNanoseconds: Int64? = nil) -> [TLSHandshakeEvent] {
            var events: [TLSHandshakeEvent] = []
            flush(force: force, nowNanoseconds: nowNanoseconds, into: &events)
            return events
        }

        /// Drains all streams at end-of-capture, appending any final facts.
        public mutating func close(nowNanoseconds: Int64? = nil, into events: inout [TLSHandshakeEvent]) {
            _ = resolve(nowNanoseconds, nil)
            tcp.closeAll(into: &scratch)
            consumeScratch(into: &events)
            finish()
        }

        /// Drains all streams at end-of-capture.
        public mutating func close(nowNanoseconds: Int64? = nil) -> [TLSHandshakeEvent] {
            var events: [TLSHandshakeEvent] = []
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
            _ segment: TCPInput, now: Int64, copyRetained: Bool, into events: inout [TLSHandshakeEvent],
            packetTLS: () -> TLS?
        ) {
            tcp.ingest(segment, now: now, copyRetained: copyRetained, into: &scratch)
            consumeScratch(into: &events, packetTLS: packetTLS)
        }

        /// Handles and then clears the TCP deliveries in `scratch`.
        private mutating func consumeScratch(
            into events: inout [TLSHandshakeEvent], packetTLS: () -> TLS? = { nil }
        ) {
            consume(scratch, evicted: tcp.takeEvicted(), into: &events, packetTLS: packetTLS)
            scratch.removeAll(keepingCapacity: true)
        }

        // MARK: Composition (used by `StreamAssembler.Engine`, which has its
        // own clock and TCP engine, and leaves the ones here unused)

        /// Handles a single delivery for ``StreamAssembler/Engine``, removing
        /// finished or non-TLS slots immediately and returning whether TLS
        /// still needs future segments on `delivery.slot`.
        mutating func handleForComposite(
            _ delivery: TCPSegmentDelivery, into events: inout [TLSHandshakeEvent], packetTLS: () -> TLS?
        ) -> Bool {
            let slot = delivery.slot
            if delivery.hasGap || (delivery.isEnd && delivery.data.isEmpty) {
                states.remove(at: slot)
                return false
            }
            if !states.contains(slot) { states.insert(StreamState(), at: slot) }
            states.states[slot]!.receive(
                delivery, maximumHandshakeBytes: configuration.maximumHandshakeBytes, events: &events,
                packetTLS: packetTLS)
            if delivery.isEnd || states.states[slot]!.isTLS == false {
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
            into events: inout [TLSHandshakeEvent], packetTLS: () -> TLS? = { nil }
        ) {
            for delivery in deliveries {
                handle(delivery, events: &events, packetTLS: packetTLS)
            }
            // Keep only streams the TCP engine still tracks: it bounds them,
            // and a stream picked up again after eviction has bytes missing.
            for stream in evicted { states.remove(at: stream.slot) }
        }

        /// Drops all state at end of capture.
        mutating func finish() {
            states.removeAll()
        }

        private mutating func handle(
            _ delivery: TCPSegmentDelivery, events: inout [TLSHandshakeEvent], packetTLS: () -> TLS?
        ) {
            let slot = delivery.slot
            // Release state as soon as a stream ends, so closed streams
            // neither leak memory nor leave it for the slot's next stream.
            if delivery.isEnd && (delivery.data.isEmpty || delivery.hasGap) {
                states.remove(at: slot)
                return
            }
            if !states.contains(slot) { states.insert(StreamState(), at: slot) }
            if delivery.hasGap {
                // A gap corrupts the byte stream; a handshake straddling it
                // can't be trusted, so stop tracking this stream.
                states.states[slot]!.giveUp()
            } else if states.states[slot]!.isTLS != false {
                states.states[slot]!.receive(
                    delivery, maximumHandshakeBytes: configuration.maximumHandshakeBytes, events: &events,
                    packetTLS: packetTLS)
            }
            if delivery.isEnd { states.remove(at: slot) }
        }
    }
}
