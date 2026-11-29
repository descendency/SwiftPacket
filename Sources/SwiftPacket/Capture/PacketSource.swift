import Foundation

/// A source of captured packets — a live interface, a `.pcap` file, or any
/// other origin. Sources are single-pass: iterate the sequence from
/// ``packets()`` exactly once.
public protocol PacketSource: Sendable {
    /// The link-layer type shared by every packet from this source.
    var linkType: LinkType { get }

    /// A single-pass async sequence of captured packets.
    ///
    /// Iteration ends when the source is exhausted (end of file) or the
    /// surrounding task is cancelled. libpcap errors terminate iteration by
    /// throwing.
    func packets() -> PacketSequence
}

/// The engine seam between ``PacketSequence`` and a concrete capture
/// mechanism. `PcapEngine` (libpcap) implements it everywhere;
/// `AFPacketEngine` implements it on Linux.
protocol CaptureEngine: Sendable {
    /// The link-layer type shared by every packet this engine produces.
    var linkType: LinkType { get }

    /// Reads the next packet, suspending until one is available; `nil` on
    /// end-of-source or cancellation.
    func next() async throws -> CapturedPacket?

    /// Waits for the next packet like ``next()``, then also returns any
    /// further packets (up to `maxCount` in total) that the source already
    /// holds and can hand over **without waiting**. Never empty; `nil` on
    /// end-of-source or cancellation.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]?
}

extension CaptureEngine {
    /// Default: no read-ahead, one packet per call.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
        guard let packet = try await next() else { return nil }
        return [packet]
    }
}

/// A single-pass, back-pressured async sequence of ``CapturedPacket`` values.
///
/// The iterator waits for packets only on demand. When it does wait, it also
/// collects up to a small fixed number of packets that are *already*
/// available (sitting in libpcap's or the kernel's buffer, or next in a
/// file), so one executor hop and queue round-trip serves many packets
/// instead of one. It never waits for more packets than were asked for.
public struct PacketSequence: AsyncSequence, Sendable {
    public typealias Element = CapturedPacket

    private let engine: any CaptureEngine

    init(engine: any CaptureEngine) {
        self.engine = engine
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(engine: engine)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        /// Upper bound on packets copied out ahead of the consumer.
        static let readAhead = 64

        private let engine: any CaptureEngine
        private var buffered: [CapturedPacket] = []
        private var index = 0

        init(engine: any CaptureEngine) {
            self.engine = engine
        }

        #if compiler(>=6.2)
            /// Runs on the caller's executor (SE-0461), so a buffered packet
            /// costs no executor hop. Below macOS 15, `for try await` calls this
            /// rather than `next(isolation:)`; a plain nonisolated `next()`
            /// would switch to the global executor and back for every packet.
            nonisolated(nonsending)
            public mutating func next() async throws -> CapturedPacket? {
                if let packet = takeBuffered() { return packet }
                return accept(try await engine.nextBatch(maxCount: Self.readAhead))
            }
        #else
            public mutating func next() async throws -> CapturedPacket? {
                if let packet = takeBuffered() { return packet }
                return accept(try await engine.nextBatch(maxCount: Self.readAhead))
            }
        #endif

        /// Called by `for try await` with the caller's isolation (SE-0421).
        /// Packets already buffered are returned without leaving the caller's
        /// executor; only an empty buffer pays for a hop.
        @available(macOS 15.0, *)
        public mutating func next(
            isolation actor: isolated (any Actor)?
        ) async throws -> CapturedPacket? {
            if let packet = takeBuffered() { return packet }
            return accept(try await engine.nextBatch(maxCount: Self.readAhead))
        }

        /// The next read-ahead packet, if any. On cancellation the read-ahead
        /// is discarded so the engine decides, exactly as without buffering
        /// (live engines stop and end the sequence).
        private mutating func takeBuffered() -> CapturedPacket? {
            guard index < buffered.count else { return nil }
            if Task.isCancelled {
                buffered = []
                index = 0
                return nil
            }
            defer { index += 1 }
            return buffered[index]
        }

        /// Installs a freshly read batch and returns its first packet. The
        /// await happens on the (Sendable) engine before this runs, so no
        /// `inout self` crosses an isolation boundary.
        private mutating func accept(_ batch: [CapturedPacket]?) -> CapturedPacket? {
            guard let batch, let first = batch.first else {
                buffered = []
                index = 0
                return nil
            }
            buffered = batch
            index = 1
            return first
        }
    }
}

/// A single-pass, back-pressured async sequence yielding non-empty batches of
/// ``CapturedPacket`` values to amortize scheduling and continuation overhead
/// across multiple packets (backed by `pcap_dispatch`).
public struct PacketBatchSequence: AsyncSequence, Sendable {
    public typealias Element = [CapturedPacket]

    private let engine: PcapEngine
    private let maxCount: Int

    init(engine: PcapEngine, maxCount: Int) {
        self.engine = engine
        self.maxCount = Swift.max(1, maxCount)
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(engine: engine, maxCount: maxCount)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        private let engine: PcapEngine
        private let maxCount: Int

        init(engine: PcapEngine, maxCount: Int) {
            self.engine = engine
            self.maxCount = maxCount
        }

        public mutating func next() async throws -> [CapturedPacket]? {
            try await engine.nextBatch(maxCount: maxCount)
        }
    }
}
