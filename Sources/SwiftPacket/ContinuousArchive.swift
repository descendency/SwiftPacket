import Dispatch
import Foundation
import SwiftPacketCore

/// Classic pcap segments in capture order, striped by segment across destinations.
/// One producer at a time. Call finish() after the last run, including on error.
/// Writes are ordered per destination. With write-ahead enabled, callbacks
/// and run completion may precede writes. Always check finish() for errors.
public final class ContinuousArchive: @unchecked Sendable {
    public enum Failure: Error { case invalidConfiguration, busy, finished }
    public struct Segment: Sendable {
        public let index: Int
        public let url: URL
        public let packets: Int
        public let bytes: UInt64
    }
    public struct Stats: Sendable {
        public fileprivate(set) var packets = 0, segments = 0, batches = 0
        public fileprivate(set) var bytes: UInt64 = 0, queueNs: UInt64 = 0, openNs: UInt64 = 0
        public fileprivate(set) var writes = 0, syncs = 0, reservations = 0
        public fileprivate(set) var openWaitNs: UInt64 = 0
        public fileprivate(set) var callbackNs: UInt64 = 0
        public fileprivate(set) var writeNs: UInt64 = 0, syncNs: UInt64 = 0, reserveNs: UInt64 = 0
        fileprivate mutating func add(_ s: Stats) {
            packets += s.packets
            segments += s.segments
            batches += s.batches
            bytes += s.bytes
            queueNs += s.queueNs
            openNs += s.openNs
            writes += s.writes
            syncs += s.syncs
            reservations += s.reservations
            openWaitNs += s.openWaitNs
            callbackNs += s.callbackNs
            writeNs += s.writeNs
            syncNs += s.syncNs
            reserveNs += s.reserveNs
        }
    }

    // A separate serial queue per lane owns one speculative file. No
    // packets are submitted until the lane takes ownership of the handle.
    private final class Prepared: @unchecked Sendable {
        private let queue = DispatchQueue(label: "SwiftPacket.prepare")
        private var result: Result<(CaptureFileWriter, UInt64), Error>?
        let url: URL

        init(url: URL, link: LinkType, precision: TimestampPrecision, uncached: Bool) {
            self.url = url
            queue.async { [self] in
                let start = DispatchTime.now().uptimeNanoseconds
                result = Result {
                    let writer = try CaptureFileWriter(url: url, linkType: link,
                                                       timestampPrecision: precision, exclusive: true, uncached: uncached)
                    return (writer, DispatchTime.now().uptimeNanoseconds - start)
                }
            }
        }

        func take() throws -> (CaptureFileWriter, UInt64) {
            try queue.sync { try result!.get() }
        }

        func discard() throws {
            // Never remove a path if exclusive creation failed.
            guard let (writer, _) = try? take() else { return }
            writer.close()
            try FileManager.default.removeItem(at: url)
        }
    }

    // All mutable lane state is isolated to its serial queue.
    private final class Lane: @unchecked Sendable {
        let queue = DispatchQueue(label: "SwiftPacket.segment")
        let directory: URL
        var prepared: Prepared?
        var writer: CaptureFileWriter?
        var failure: (any Error)?
        var stats = Stats()
        var chunks: [Data] = []
        var chunkBytes = 0
        var receipts: [AsyncThrowingStream<Void, Error>.Continuation] = []
        var packets = 0
        var index = 0
        var url: URL?
        init(_ directory: URL) { self.directory = directory }

        func drain() {
            if failure == nil, let writer, !chunks.isEmpty {
                do { try writer.writeClassicGroup(chunks) } catch { failure = error }
            }
            chunks.removeAll(keepingCapacity: true)
            chunkBytes = 0
            for receipt in receipts { receipt.finish(throwing: failure) }
            receipts.removeAll(keepingCapacity: true)
        }

        func seal(_ callback: @Sendable (Segment) throws -> Void) {
            drain()
            guard let writer, let url else { return }
            self.writer = nil
            do {
                try writer.flush()
                writer.close()
                if failure != nil { return }
                let io = writer.storageStats
                stats.segments += 1
                stats.bytes += io.bytes
                stats.packets += packets
                stats.writes += io.writes
                stats.writeNs += io.writeNs
                stats.syncs += io.syncs
                stats.syncNs += io.syncNs
                stats.reserveNs += io.reserveNs
                if io.reservedBytes > 0 { stats.reservations += 1 }
                let start = DispatchTime.now().uptimeNanoseconds
                try callback(Segment(index: index, url: url, packets: packets, bytes: io.bytes))
                stats.callbackNs += DispatchTime.now().uptimeNanoseconds - start
                packets = 0
            } catch {
                writer.close()
                failure = failure ?? error
            }
        }
    }

    public let linkType: LinkType
    public let precision: TimestampPrecision
    private let lanes: [Lane]
    private let target: Int
    private let reserve: Bool
    private let uncached: Bool
    private let group: Int
    private let sliding: Bool
    private let ahead: Int
    private let prepare: Bool
    private let queueKey = DispatchSpecificKey<Bool>()
    private let prefix = UUID().uuidString
    private let callback: @Sendable (Segment) throws -> Void
    private let lock = NSLock()
    private var active = false, closed = false
    // Only the producer holding the active lease updates these.
    private var index = 0, payload = 0, outstanding = 0
    private var window: [AsyncThrowingStream<Void, Error>] = []

    /// Rotation occurs after the batch crossing targetBytes. Directories must
    /// exist. The callback runs after sync and close, possibly concurrently
    /// across directories. Order segments by index, not callback time.
    /// writeAheadBatches permits that many unchecked submissions before a
    /// completion barrier. The pipeline in-flight bound applies in addition.
    /// Sliding mode waits for the oldest receipt at capacity instead of
    /// draining the queue. Groups of up to 16 compatible batches may be
    /// vectored together, bounded by write-ahead credits and segment ends.
    /// Uncached output requests Darwin F_NOCACHE and retains final sync.
    public init(directories: [URL], linkType: LinkType, targetBytes: Int = 512 << 20,
                precision: TimestampPrecision = .microsecond, preallocate: Bool = false,
                writeAheadBatches: Int = 0, prepareNext: Bool = false,
                coalesceBatches: Int = 1, slidingWindow: Bool = false, uncached: Bool = false,
                didClose: @escaping @Sendable (Segment) throws -> Void = { _ in }) throws {
        guard (1...16).contains(coalesceBatches), writeAheadBatches >= coalesceBatches - 1,
              (0...256).contains(writeAheadBatches), (1...16).contains(directories.count), directories.allSatisfy({ $0.isFileURL }),
              targetBytes > 0, targetBytes <= Int.max / 2 else { throw Failure.invalidConfiguration }
        lanes = directories.map(Lane.init)
        self.linkType = linkType
        self.precision = precision
        target = targetBytes
        reserve = preallocate
        self.uncached = uncached
        group = coalesceBatches
        sliding = slidingWindow
        ahead = writeAheadBatches
        prepare = prepareNext
        callback = didClose
        for lane in lanes { lane.queue.setSpecific(key: queueKey, value: true) }
    }

    func begin() throws {
        guard DispatchQueue.getSpecific(key: queueKey) == nil else { throw Failure.busy }
        try lock.withLock {
            guard !closed else { throw Failure.finished }
            guard !active else { throw Failure.busy }
            active = true
        }
    }

    func end() { lock.withLock { active = false } }

    func submit(profiler: QueueProfiler?, packets: Int, bytes: Int, records: Data?, write: @escaping @Sendable (CaptureFileWriter) throws -> Void)
        -> AsyncThrowingStream<Void, Error>? {
        let segment = index
        let lane = lanes[segment % lanes.count]
        payload += bytes + 16 * packets
        let rotate = payload >= target
        if rotate {
            payload = 0
            index += 1
        }
        // A barrier waits for the current write. A sliding window waits
        // for the oldest outstanding write and keeps newer I/O in flight.
        let barrier = rotate || (!sliding && outstanding >= ahead)
        outstanding = barrier || sliding ? 0 : outstanding + 1
        let completion = barrier || sliding ? AsyncThrowingStream<Void, Error>.makeStream() : nil
        let result: AsyncThrowingStream<Void, Error>?
        if sliding && !rotate, let completion {
            window.append(completion.stream)
            result = window.count > ahead ? window.removeFirst() : nil
        } else {
            if rotate { window.removeAll(keepingCapacity: true) }
            result = completion?.stream
        }
        let queued = DispatchTime.now().uptimeNanoseconds
        profiler?.record(.archiveSubmit, at: queued)
        lane.queue.async { [self] in
            profiler?.record(.archiveStart)
            defer { profiler?.record(.archiveEnd) }
            let now = DispatchTime.now().uptimeNanoseconds
            lane.stats.queueNs += now - queued
            lane.stats.batches += 1
            do {
                if let error = lane.failure { throw error }
                if lane.writer == nil {
                    func path(_ number: Int) -> URL {
                        lane.directory.appendingPathComponent(
                            "\(prefix)-" + String(format: "%012lld.pcap", Int64(number)))
                    }
                    let url = path(segment)
                    let writer: CaptureFileWriter
                    if let ready = lane.prepared {
                        lane.prepared = nil
                        let (file, duration) = try ready.take()
                        writer = file
                        lane.stats.openNs += duration
                    } else {
                        writer = try CaptureFileWriter(url: url, linkType: linkType,
                                                       timestampPrecision: precision, exclusive: true, uncached: uncached)
                        lane.stats.openNs += DispatchTime.now().uptimeNanoseconds - now
                    }
                    lane.stats.openWaitNs += DispatchTime.now().uptimeNanoseconds - now
                    if prepare {
                        lane.prepared = Prepared(url: path(segment + lanes.count), link: linkType, precision: precision, uncached: uncached)
                    }
                    lane.writer = writer
                    lane.url = url
                    lane.index = segment
                    if reserve { try writer.reserveStorage(bytes: Int64(target)) }
                }
                if let records, group > 1 {
                    lane.chunks.append(records)
                    lane.chunkBytes += records.count
                } else if let writer = lane.writer {
                    lane.drain()
                    if let failure = lane.failure { throw failure }
                    try write(writer)
                }
                lane.packets += packets
            } catch { lane.failure = error }
            if let completion { lane.receipts.append(completion.continuation) }
            if barrier || lane.failure != nil || lane.chunks.isEmpty ||
                lane.chunks.count >= group || lane.chunkBytes >= 8 << 20 {
                lane.drain()
            }
            // The next lane may start writing while this sync runs.
            if rotate { lane.seal(callback) }
        }
        return result
    }

    /// Joins every queue even if one destination failed. A failed archive
    /// can contain partial segments. Only successful seals invoke didClose.
    public func finish() throws -> Stats {
        guard DispatchQueue.getSpecific(key: queueKey) == nil else { throw Failure.busy }
        try lock.withLock {
            guard !active else { throw Failure.busy }
            guard !closed else { throw Failure.finished }
            closed = true
        }
        var stats = Stats()
        var error: (any Error)?
        for lane in lanes {
            lane.queue.sync {
                lane.seal(callback)
                do { try lane.prepared?.discard() } catch { lane.failure = lane.failure ?? error }
                lane.prepared = nil
                stats.add(lane.stats)
                error = error ?? lane.failure
            }
        }
        if let error { throw error }
        return stats
    }
}
