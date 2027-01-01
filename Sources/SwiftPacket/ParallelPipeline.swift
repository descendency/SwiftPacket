import Dispatch
import Foundation
import SwiftPacketCore
import SwiftPacketCapture
import SwiftPacketReassembly

/// Ordered monitoring of a single source. One run owns its engines and
/// queues. Batches retain file storage or copy borrowed input before it expires.
public struct ParallelPipeline: Sendable {
    public struct Configuration: Sendable {
        public var workers = 4
        public var batchSize = 2048
        /// How many batches may wait or run at the same time. The default is twice the number of
        /// workers, and at least 4, so that a burst for one worker leaves work for the others.
        public var inFlight: Int {
            get { chosenInFlight ?? min(max(4, 2 * workers), 64) }
            set { chosenInFlight = newValue }
        }
        private var chosenInFlight: Int?
        public var maximumBatchBytes = 16 << 20
        public var maximumFlows = 65_536
        public var maximumStreams = 65_536
        public var maximumDatagrams = 4096
        public var nativeDispatch = true
        public var fused = true
        public var adaptive = true
        public var drainStreams = true
        public init() {}
    }

    public enum Failure: Error, Equatable {
        case invalidConfiguration, batchTooLarge, mixedLinkTypes
    }

    public struct WorkerStats: Sendable {
        public fileprivate(set) var packets = 0
        public fileprivate(set) var bytes = 0
        public fileprivate(set) var validNetwork = 0
        public fileprivate(set) var validTransport = 0
        public fileprivate(set) var datagrams = 0
        public fileprivate(set) var innerLayers = 0
        public fileprivate(set) var events = 0
        public fileprivate(set) var flowEvictions = 0
        public fileprivate(set) var analysisNanoseconds: UInt64 = 0
    }

    public struct Report: Sendable {
        public fileprivate(set) var workers: [WorkerStats] = []
        public fileprivate(set) var flows: [ConnectionKey: FlowTotals] = [:]
        public fileprivate(set) var batches = 0
        public fileprivate(set) var peakInFlight = 0
        public fileprivate(set) var peakQueuedBytes = 0
        /// Time spent admitting batches, including source I/O, routing and submission.
        public fileprivate(set) var admissionNs: UInt64 = 0
        /// Time the producer waited on ordered batch delivery, including EOF.
        public fileprivate(set) var retireNs: UInt64 = 0
        /// Portion of retireNs waiting on a write after that batch's workers finished.
        public fileprivate(set) var archiveStallNs: UInt64 = 0
        /// Report construction, remaining sync and optional EOF events after the last batch.
        public fileprivate(set) var finalizeNs: UInt64 = 0
        public fileprivate(set) var archiveQueueNs: UInt64 = 0
        public fileprivate(set) var blockedNanoseconds: UInt64 = 0
        public fileprivate(set) var capture: CaptureStatistics?
        public var packets: Int { workers.reduce(0) { $0 + $1.packets } }
        public var bytes: Int { workers.reduce(0) { $0 + $1.bytes } }
    }

    public struct Output<Value: Sendable>: Sendable {
        /// Zero-based frame number. End-of-input drain events use the packet count.
        public let index: Int
        public let value: Value
    }

    public let configuration: Configuration

    public init(configuration c: Configuration = .init()) throws {
        guard (1...64).contains(c.workers), (1...65536).contains(c.batchSize),
              (1...64).contains(c.inFlight), (1...(1 << 30)).contains(c.maximumBatchBytes),
              min(c.maximumFlows, c.maximumStreams, c.maximumDatagrams) >= c.workers else {
            throw Failure.invalidConfiguration
        }
        configuration = c
    }
}

private struct Record: Sendable {
    let index: Int
    let bytes: Range<Int>
    let info: CaptureInfo
    let link: LinkType
}

private struct Block: Sendable {
    var data = Data()
    var records: [Record] = []
    var size = 0

    // Gather one lane in its own task. A private buffer keeps Data slice
    // reference-count traffic local and avoids pinning a file in user events.
    func gather(_ source: Data) -> Data {
        var result = Data(count: size)
        source.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            result.withUnsafeMutableBytes { (out: UnsafeMutableRawBufferPointer) in
                var position = 0
                for record in records {
                    let end = position + record.bytes.count
                    out[position..<end].copyBytes(from: raw[record.bytes])
                    position = end
                }
            }
        }
        return result
    }

    init(capacity: Int, byteLimit: Int) {
        // A balanced batch still has lanes slightly above the mean.
        records.reserveCapacity(capacity + capacity / 4)
        if byteLimit > 0 { data.reserveCapacity(min(capacity * 1152, byteLimit)) }
    }
}

private struct Batch: Sendable {
    var blocks: [Block]
    var classicRecords: Data?
    var verbatim = false
    var order: [UInt8] = []
    var bytes = 0
    var count = 0
    var failure: ParallelPipeline.Failure?
    let started = DispatchTime.now().uptimeNanoseconds

    init(_ config: ParallelPipeline.Configuration, mapped: Bool) {
        blocks = (0..<config.workers).map { _ in Block(capacity: config.batchSize / config.workers, byteLimit: mapped ? 0 : config.maximumBatchBytes / config.workers) }
        order.reserveCapacity(config.batchSize)
    }

    func write(to writer: CaptureFileWriter) throws {
        if verbatim, let classicRecords { return try writer.writeClassicRecords(classicRecords) }
        var next = [Int](repeating: 0, count: blocks.count)
        for lane in order {
            let id = Int(lane)
            let record = blocks[id].records[next[id]]
            try writer.writeSlice(classicRecords ?? blocks[id].data, range: record.bytes, info: record.info)
            next[id] += 1
        }
    }
}

private struct Input: Sendable {
    let config: ParallelPipeline.Configuration
    let archiveLink: LinkType?
    var base = 0
    var scratch = DecodedStack()
    // Assign a virtual bucket once, never migrate active streams.
    var owners = [UInt8](repeating: 255, count: 65536)
    var load: [Int]
    var batch: Batch

    init(_ config: ParallelPipeline.Configuration, link: LinkType?, mapped: Bool) {
        self.config = config
        archiveLink = link
        load = Array(repeating: 0, count: config.workers)
        batch = Batch(config, mapped: mapped)
    }

    private mutating func route(_ view: borrowing BorrowedPacketView) -> Int {
        let hash = MonitorRoute.hash(view, scratch: &scratch)
        var lane = Int(hash.multipliedFullWidth(by: UInt64(config.workers)).high)
        if config.adaptive {
            let bucket = Int(hash & 65535)
            if owners[bucket] == 255 {
                let other = Int((hash >> 16) % UInt64(config.workers))
                if load[other] < load[lane] { lane = other }
                owners[bucket] = UInt8(lane)
            } else {
                lane = Int(owners[bucket])
            }
            load[lane] += 512 + view.count
            // Decay history to track recent traffic without moving a bucket.
            if (base + batch.count) & 65535 == 65535 {
                for index in load.indices { load[index] >>= 1 }
            }
        }
        return lane
    }

    mutating func accept(_ view: borrowing BorrowedPacketView, offset: Int? = nil) {
        guard batch.failure == nil else { return }
        guard view.count <= config.maximumBatchBytes - batch.bytes else {
            batch.failure = .batchTooLarge
            return
        }
        if let link = archiveLink, link != view.linkType {
            batch.failure = .mixedLinkTypes
            return
        }
        let lane: Int
        if config.workers == 1 {
            lane = 0
        } else {
            lane = route(view)
        }
        let start = offset ?? batch.blocks[lane].size
        if offset == nil {
            view.withUnsafeBytes { raw in
                if let base = raw.baseAddress, !raw.isEmpty {
                    batch.blocks[lane].data.append(base.assumingMemoryBound(to: UInt8.self), count: raw.count)
                }
            }
        }
        batch.blocks[lane].size += view.count
        batch.blocks[lane].records.append(Record(index: base + batch.count, bytes: start..<(start + view.count),
                                               info: view.info, link: view.linkType))
        if archiveLink != nil { batch.order.append(UInt8(lane)) }
        batch.bytes += view.count
        batch.count += 1
    }
}

private actor Analyzer<Value: Sendable> {
    let profiler: QueueProfiler?
    let id: Int
    let decoder = StackDecoder()
    let fused: Bool
    let transform: @Sendable (StreamEvent) -> Value
    var streams: StreamAssembler.Engine
    var defrag: IPDefragmenter.Engine
    var ledger: FlowLedger
    var stats = ParallelPipeline.WorkerStats()
    var stack = DecodedStack(), inner = DecodedStack()
    var events: [StreamEvent] = []

    init(_ c: ParallelPipeline.Configuration, id: Int, profiler: QueueProfiler?, transform: @escaping @Sendable (StreamEvent) -> Value) {
        func share(_ total: Int) -> Int { total / c.workers + (id < total % c.workers ? 1 : 0) }
        self.profiler = profiler
        self.id = id
        self.transform = transform
        fused = c.fused
        ledger = FlowLedger(capacity: share(c.maximumFlows))
        streams = .init(reassemblerConfiguration: .init(maximumStreams: share(c.maximumStreams)))
        defrag = .init(configuration: .init(maximumDatagrams: share(c.maximumDatagrams)))
    }

    typealias Output = ParallelPipeline.Output<Value>
    func process(_ block: Block, source: Data?) -> [Output] {
        let start = DispatchTime.now().uptimeNanoseconds
        profiler?.record(.start(id), at: start)
        if stats.packets == 0 && !block.records.isEmpty {
            // Avoid repeated table migrations on the first busy batch.
            // Leave idle lanes empty and cap the hint for large batches.
            let hint = min(384, block.records.count)
            ledger.reserveCapacity(hint)
            streams.reserveTCP(hint)
        }
        var result: [Output] = []
        let data = source.map(block.gather) ?? block.data
        var offset = 0
        for record in block.records {
            let end = offset + record.bytes.count
            let packet = CapturedPacket(data: data[offset..<end], info: record.info, linkType: record.link)
            offset = end
            let facts: (ConnectionKey?, Bool?, Bool?)
            if fused {
                facts = decoder.monitor(packet, into: &stack)
            } else {
                decoder.decode(packet, into: &stack)
                facts = (stack.connectionKey, stack.isNetworkChecksumValid, stack.isTransportChecksumValid)
            }
            if facts.1 == true { stats.validNetwork += 1 }
            if facts.2 == true { stats.validTransport += 1 }
            if let key = facts.0 { ledger.record(key, bytes: packet.data.count) }
            if case .reassembled(let datagram) = defrag.process(stack) {
                decoder.decode(datagram, into: &inner)
                stats.datagrams += 1
                stats.innerLayers += inner.layerTypes.count
            }
            events.removeAll(keepingCapacity: true)
            streams.process(stack, into: &events)
            for event in events { result.append(Output(index: record.index, value: transform(event))) }
        }
        stack.reset()
        inner.reset()
        events.removeAll(keepingCapacity: true)
        stats.events += result.count
        stats.packets += block.records.count
        stats.bytes += block.size
        let end = DispatchTime.now().uptimeNanoseconds
        stats.analysisNanoseconds += end - start
        profiler?.record(.end(id), at: end)
        return result
    }

    func snapshot() -> (ParallelPipeline.WorkerStats, [(ConnectionKey, FlowTotals)]) {
        stats.flowEvictions = ledger.evictions
        return (stats, ledger.snapshot)
    }

    func finish(_ index: Int, drain: Bool) -> (ParallelPipeline.WorkerStats, [Output]) {
        let rest = drain ? streams.close().map { Output(index: index, value: transform($0)) } : []
        stats.events += rest.count
        stats.flowEvictions = ledger.evictions
        return (stats, rest)
    }
}

/// Keep blocking file calls off Swift's cooperative executor.
private final class Archive: @unchecked Sendable {
    private let writer: CaptureFileWriter?
    private let continuous: ContinuousArchive?
    private(set) var queueNs: UInt64 = 0
    private let queue = DispatchQueue(label: "SwiftPacket.archive")
    // Only the serial queue accesses the first error. Subsequent batches
    // report it without writing past a failed record. Flush still runs.
    private var failure: (any Error)?

    let profiler: QueueProfiler?
    init(writer: CaptureFileWriter?, continuous: ContinuousArchive?, profiler: QueueProfiler?) {
        self.profiler = profiler
        self.writer = writer
        self.continuous = continuous
    }

    // Called in capture order by the single producer. Submit directly so
    // the writer never has to wait for a task hop between ready batches.
    func submit(_ batch: Batch?) -> AsyncThrowingStream<Void, Error>? {
        if let continuous, let batch {
            if batch.verbatim, let data = batch.classicRecords {
                // Do not pin per-worker metadata until the archive catches up.
                return continuous.submit(profiler: profiler, packets: batch.count, bytes: batch.bytes, records: data) {
                    try $0.writeClassicRecords(data)
                }
            }
            return continuous.submit(profiler: profiler, packets: batch.count, bytes: batch.bytes, records: nil) { try batch.write(to: $0) }
        }
        guard let writer else { return nil }
        let queued = DispatchTime.now().uptimeNanoseconds
        if batch != nil { profiler?.record(.archiveSubmit) }
        return AsyncThrowingStream { continuation in
            queue.async { [self] in
                if batch != nil { profiler?.record(.archiveStart) }
                queueNs += DispatchTime.now().uptimeNanoseconds - queued
                do {
                    if let batch {
                        if failure == nil { try batch.write(to: writer) }
                    } else {
                        try writer.flush()
                    }
                } catch { failure = failure ?? error }
                if batch != nil { profiler?.record(.archiveEnd) }
                continuation.finish(throwing: failure)
            }
        }
    }
}

private struct Pending<Value: Sendable> {
    typealias Output = ParallelPipeline.Output<Value>
    let jobs: [Task<[Output], Never>]
    let completion: Task<Range<UInt64>, Error>
    let bytes: Int

    init(_ batch: Batch, after previous: Self?, workers: [Analyzer<Value>], profiler: QueueProfiler?, sink: Archive?,
         source: any PacketSource, consume: @escaping @Sendable ([Output], UInt64) throws -> Void) {
        let started = batch.started
        bytes = batch.bytes
        jobs = workers.enumerated().map { id, worker in
            let prior = previous?.jobs[id]
            let block = batch.blocks[id], source = batch.classicRecords
            profiler?.record(.submit(id))
            return Task {
                _ = await prior?.value
                return await worker.process(block, source: source)
            }
        }
        let archive = sink?.submit(batch)
        let prior = previous?.completion
        let count = batch.count
        completion = Task { [jobs, archive] in
            var output: [Output] = []
            for job in jobs { output.append(contentsOf: await job.value) }
            // Join all accepted jobs, even if a prior consumer failed.
            let wait = DispatchTime.now().uptimeNanoseconds
            var writeError: (any Error)?
            if let archive {
                do { for try await _ in archive {} } catch { writeError = error }
            }
            let end = archive == nil ? wait : DispatchTime.now().uptimeNanoseconds
            _ = try await prior?.value
            do {
                if let writeError { throw writeError }
                output.sort { $0.index < $1.index }
                try consume(output, DispatchTime.now().uptimeNanoseconds - started)
                profiler?.record(.delivered(count))
                return wait..<end
            } catch {
                // Wake a concurrent idle live read on downstream failure.
                (source as? any ClosablePacketSource)?.close()
                throw error
            }
        }
    }
}

extension ParallelPipeline {
    /// Transform events concurrently on their owning workers. Deliver completed
    /// batches serially in capture order. Latency runs from batch construction
    /// to delivery and excludes the final archive sync. The caller owns writer
    /// and source. A downstream failure closes a closable source to wake
    /// idle reads. Use an exclusive writer matching the source link type.
    /// Pass either a writer (sync on every run) or a continuous archive
    /// (call finish after the last run to synchronize and collect stats).
    public func run<Value: Sendable>(
        source: any PacketSource, writer: CaptureFileWriter? = nil, continuous: ContinuousArchive? = nil,
        profiler: QueueProfiler? = nil,
        transform: @escaping @Sendable (StreamEvent) -> Value,
        consume: @escaping @Sendable ([Output<Value>], UInt64) throws -> Void
    ) async throws -> Report {
        guard writer == nil || continuous == nil else { throw Failure.invalidConfiguration }
        try continuous?.begin()
        defer { continuous?.end() }
        let c = configuration
        var workers = (0..<c.workers).map { Analyzer(c, id: $0, profiler: profiler, transform: transform) }
        let sink = writer == nil && continuous == nil ? nil : Archive(writer: writer, continuous: continuous, profiler: profiler)
        let precision: TimestampPrecision? = continuous?.precision ?? (writer == nil ? .microsecond : writer?.classicPrecision)
        let native = c.nativeDispatch ? source as? any NativeBatchSource : nil
        let file = source as? CaptureFileReader
        let mapped = file?.format == .pcap && precision != nil
        var input = Input(c, link: continuous?.linkType ?? writer?.linkType, mapped: mapped)
        var pending: [Pending<Value>] = []
        var report = Report()
        var queuedBytes = 0
        var failure: (any Error)?
        var ended = false
        var flush: AsyncThrowingStream<Void, Error>?
        while !ended || !pending.isEmpty {
            if !ended && pending.count < c.inFlight {
                let admitted = DispatchTime.now().uptimeNanoseconds
                profiler?.record(.admission, at: admitted)
                defer { profiler?.record(.idle) }
                defer { report.admissionNs += DispatchTime.now().uptimeNanoseconds - admitted }
                if input.base != 0 { input.batch = Batch(c, mapped: mapped) }
                do {
                    try Task.checkCancellation()
                    if let file {
                        let records = precision.flatMap { precision in
                            file.takeClassic(maxCount: c.batchSize, precision: precision) { view, offset in
                                input.accept(view, offset: offset)
                                return input.batch.failure == nil
                            }
                        }
                        if let (bytes, verbatim) = records {
                            input.batch.classicRecords = bytes
                            input.batch.verbatim = verbatim
                        } else {
                            try file.lendForCopy(maxCount: c.batchSize) { view in
                                input.accept(view)
                                if let error = input.batch.failure { throw error }
                            }
                        }
                    } else if let native {
                        _ = try await native.dispatchBatch(limit: c.batchSize, state: &input) { view, input in
                            input.accept(view)
                        }
                    } else {
                        _ = try await source.forEachBorrowedPacket(maxCount: c.batchSize, state: &input) { view, input in
                            input.accept(view)
                            if let error = input.batch.failure { throw error }
                        }
                    }
                    if let error = input.batch.failure { throw error }
                    try Task.checkCancellation()
                } catch {
                    failure = error
                    ended = true
                }
                // A truncated file can throw after lending a valid prefix.
                if input.batch.count == 0 { ended = true; continue }
                let job = Pending(input.batch, after: pending.last, workers: workers, profiler: profiler, sink: sink, source: source, consume: consume)
                pending.append(job)
                queuedBytes += job.bytes
                input.base += input.batch.count
                report.peakInFlight = max(report.peakInFlight, pending.count)
                report.peakQueuedBytes = max(report.peakQueuedBytes, queuedBytes)
                report.batches += 1
                continue
            }
            // Submission is FIFO. Start the final sync as soon as input ends.
            if ended, flush == nil { flush = sink?.submit(nil) }
            let oldest = pending.removeFirst()
            let wait = DispatchTime.now().uptimeNanoseconds
            profiler?.record(ended ? .drain : .cap, at: wait)
            defer { profiler?.record(.idle) }
            do {
                let archiveWait = try await oldest.completion.value
                let now = DispatchTime.now().uptimeNanoseconds
                report.retireNs += now - wait
                let overlap = archiveWait.clamped(to: wait..<now)
                if !overlap.isEmpty {
                    profiler?.record(.receipt, at: overlap.lowerBound)
                    profiler?.record(.received, at: overlap.upperBound)
                }
                report.archiveStallNs += overlap.upperBound - overlap.lowerBound
                if !ended { report.blockedNanoseconds += now - wait }
            } catch {
                failure = failure ?? error
                ended = true
            }
            queuedBytes -= oldest.bytes
        }
        let finishing = DispatchTime.now().uptimeNanoseconds
        // An empty source or an error can leave no pending batches at EOF.
        if flush == nil { flush = sink?.submit(nil) }
        if failure == nil {
            let snapshots = workers.map { worker in Task { await worker.snapshot() } }
            // Without EOF events, release each engine on its snapshot task.
            if !c.drainStreams { workers.removeAll() }
            var parts: [[(ConnectionKey, FlowTotals)]] = []
            for snapshot in snapshots {
                let (stats, part) = await snapshot.value
                if !c.drainStreams { report.workers.append(stats) }
                parts.append(part)
            }
            report.flows.reserveCapacity(parts.reduce(0) { $0 + $1.count })
            for part in parts {
                report.flows.merge(part) { lhs, rhs in
                    var result = lhs
                    result.packets += rhs.packets
                    result.bytes += rhs.bytes
                    return result
                }
            }
        }
        // Wait even if the caller was cancelled. The writer must be idle
        // before the caller is allowed to close it.
        if let flush {
            let sync = Task { for try await _ in flush {} }
            do { try await sync.value } catch { failure = failure ?? error }
        }
        if let failure { throw failure }
        try Task.checkCancellation()
        for worker in workers {
            let (stats, remaining) = await worker.finish(input.base, drain: c.drainStreams)
            report.workers.append(stats)
            if !remaining.isEmpty { try consume(remaining, 0) }
        }
        report.finalizeNs = DispatchTime.now().uptimeNanoseconds - finishing
        report.archiveQueueNs = sink?.queueNs ?? 0
        report.capture = try (source as? any StatisticsReportingPacketSource)?.statistics()
        return report
    }
}
