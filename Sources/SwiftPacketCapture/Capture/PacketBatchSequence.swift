import SwiftPacketCore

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
