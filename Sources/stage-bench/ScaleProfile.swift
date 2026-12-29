import Foundation
import SwiftPacket

// Benchmark only. The router accepts the generator's little-endian classic
// pcap with untagged Ethernet frames. It never reads user capture files.
private struct Shard: Sendable {
    var data: Data
    var indices: [Int] = []
}

private func partition(_ file: Data, workers: Int, skew: Bool, check: Bool) -> [Shard] {
    if workers == 1 { return [Shard(data: file)] }
    var shards = (0..<workers).map { _ in
        var data = Data(capacity: file.count / workers * 5 / 4)
        data.append(file.prefix(24))
        return Shard(data: data)
    }
    file.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
        let bytes = raw.bindMemory(to: UInt8.self)
        var start = 24, index = 0
        while start < raw.count {
            let length = Int(UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: start + 8, as: UInt32.self)))
            let frame = start + 16, end = frame + length
            precondition(end <= raw.count && length >= 14)
            // XOR is symmetric. Ports are deliberately excluded so later
            // fragments and reverse traffic follow the same address pair.
            let hash: UInt32
            switch (raw[frame + 12], raw[frame + 13]) {
            case (8, 0), (0x86, 0xdd):
                let v4 = raw[frame + 12] == 8
                precondition(length >= (v4 ? 34 : 54))
                let a = raw.loadUnaligned(fromByteOffset: frame + (v4 ? 26 : 34), as: UInt32.self)
                let b = raw.loadUnaligned(fromByteOffset: frame + (v4 ? 30 : 50), as: UInt32.self)
                hash = (UInt32(littleEndian: a ^ b) &* 0x9e3779b1)
            default: hash = 0
            }
            // Use the high product bits. Low address bits are often fixed
            // by the generated prefixes, collapsing power-of-two splits.
            let lane = skew && hash & 0x10000 == 0 ? 0 : Int((UInt64(hash) * UInt64(workers)) >> 32)
            shards[lane].data.append(bytes.baseAddress! + start, count: end - start)
            if check { shards[lane].indices.append(index) }
            start = end
            index += 1
        }
    }
    return shards
}

private struct FlowCount: Equatable, Sendable {
    var packets = 0
    var bytes = 0
}

private struct Summary: Sendable {
    var total = 0
    var count = 0
    var flows: [ConnectionKey: FlowCount] = [:]
    var events: [Int: [String]] = [:]
    var checks: [Int: [Bool?]] = [:]
    var datagrams: [Int: Data] = [:]
}

private func analyze(_ shard: Shard, check: Bool, output: URL? = nil) throws -> Summary {
    let reader = try CaptureFileReader(data: shard.data)
    let writer = try output.map { try CaptureFileWriter(url: $0, linkType: .ethernet, format: .pcap) }
    let decoder = StackDecoder()
    var stack = DecodedStack(), inner = DecodedStack()
    var defrag = IPDefragmenter.Engine(), streams = StreamAssembler.Engine()
    var events: [StreamEvent] = []
    var result = Summary()
    try reader.forEachBorrowedPacket { view in
        let index = check && !shard.indices.isEmpty ? shard.indices[result.count] : result.count
        result.count += 1
        result.total &+= view.count
        decoder.decode(view, into: &stack)
        let network = stack.isNetworkChecksumValid, transport = stack.isTransportChecksumValid
        if network == true { result.total &+= 1 }
        if transport == true { result.total &+= 1 }
        if check { result.checks[index] = [network, transport] }
        if let key = stack.connectionKey {
            result.flows[key, default: FlowCount()].packets += 1
            result.flows[key, default: FlowCount()].bytes += view.count
        }
        if case .reassembled(let whole) = defrag.process(stack) {
            decoder.decode(whole, into: &inner)
            result.total &+= inner.layerTypes.count
            if check { result.datagrams[index] = whole.data }
        }
        events.removeAll(keepingCapacity: true)
        streams.process(stack, into: &events)
        result.total &+= events.count
        for event in events { result.total &+= fingerprint(event) }
        if check && !events.isEmpty { result.events[index] = events.map(streamSignature) }
        try writer?.write(view)
    }
    try writer?.flush()
    writer?.close()
    result.total &+= result.flows.count
    if !check { result.flows = [:] }
    return result
}

private func archive(_ file: Data, to url: URL) throws {
    let reader = try CaptureFileReader(data: file)
    let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcap)
    try reader.forEachBorrowedPacket { try writer.write($0) }
    try writer.flush()
    writer.close()
}

private func parallel(_ file: Data, workers: Int, skew: Bool, output: URL, check: Bool) async throws -> Summary {
    async let writing: Void = archive(file, to: output)
    let shards = partition(file, workers: workers, skew: skew, check: check)
    let result = try await withThrowingTaskGroup(of: Summary.self) { group in
        for shard in shards { group.addTask { try analyze(shard, check: check) } }
        var merged = Summary()
        for try await part in group {
            merged.count += part.count
            merged.total &+= part.total
            if check {
                merged.flows.merge(part.flows) { _, _ in preconditionFailure("Split connection") }
                merged.events.merge(part.events) { _, _ in preconditionFailure("Duplicate events") }
                merged.checks.merge(part.checks) { _, _ in preconditionFailure("Duplicate frame") }
                merged.datagrams.merge(part.datagrams) { _, _ in preconditionFailure("Duplicate datagram") }
            }
        }
        return merged
    }
    try await writing
    return result
}

func scaleProfile(_ harness: inout Harness, count: Int) async throws {
    let file = CaptureFileWriter.encode(packets: Traffic.frames(count: count), linkType: .ethernet, format: .pcap)
    let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: output) }
    let reference = try analyze(Shard(data: file), check: true, output: output)
    let original = try Data(contentsOf: output)
    precondition(original == file && reference.count == count)
    print("Frames \(count), bytes \(file.count), flows \(reference.flows.count), events \(reference.events.values.reduce(0) { $0 + $1.count }), datagrams \(reference.datagrams.count)")
    try await harness.measureAsync("Components", "Ordered writer", operations: count) {
        try archive(file, to: output)
        return file.count
    }
    await harness.measureAsync("Components", "Partition 4", operations: count) {
        partition(file, workers: 4, skew: false, check: false).reduce(0) { $0 + $1.data.count }
    }
    for workers in [0, 1, 2, 3, 4, 6, 8, -4] {
        let skew = workers < 0
        let label = workers == 0 ? "Serial" : "\(abs(workers)) + writer" + (skew ? " skew" : "")
        if abs(workers) > 1 {
            let loads = partition(file, workers: abs(workers), skew: skew, check: true).map { $0.indices.count }
            print("  Shard packets \(loads)")
        }
        if workers != 0 {
            let result = try await parallel(file, workers: abs(workers), skew: skew, output: output, check: true)
            let written = try Data(contentsOf: output)
            precondition(result.flows == reference.flows && result.checks == reference.checks)
            precondition(result.events == reference.events && result.datagrams == reference.datagrams)
            precondition(written == original)
        }
        try await harness.measureAsync("Scale", label, operations: count) {
            let result: Summary
            if workers == 0 {
                result = try analyze(Shard(data: file), check: false, output: output)
            } else {
                result = try await parallel(file, workers: abs(workers), skew: skew, output: output, check: false)
            }
            precondition(result.total == reference.total && result.count == count)
            return result.total
        }
    }
}

// Same input, decoded work, fingerprint function and synchronized output as
// the serial path. Live monitoring normally drains streams on close. Disable
// it in both benchmark paths to match the historic pipeline measurement.
private final class MonitorSink: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var sum = 0
    private(set) var events: [Int: [String]] = [:]
    private(set) var latency: [UInt64] = []

    func check(_ values: [ParallelPipeline.Output<String>], _ time: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        for item in values { events[item.index, default: []].append(item.value) }
    }

    func count(_ values: [ParallelPipeline.Output<Int>], _ time: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        latency.append(time)
        for item in values { sum += item.value }
    }
}

func parallelProfile(_ harness: inout Harness, arguments: [String]) async throws {
    if arguments.contains("--soak") {
        try await soakReplay(arguments)
        return
    }
    if arguments.contains("--sustain") {
        try await sustainedReplay()
        return
    }
    let count = arguments.contains("--large") ? 100_000 : 20_000
    let file = CaptureFileWriter.encode(packets: Traffic.frames(count: count), linkType: .ethernet, format: .pcap)
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let output = directory.appendingPathComponent("output.pcap")
    let input = directory.appendingPathComponent("input.pcap")
    try file.write(to: input)
    let reference = try analyze(Shard(data: file), check: true, output: output)
    let expected = try Data(contentsOf: output)
    precondition(expected == file && reference.count == count)
    let validIP = reference.checks.values.filter { $0[0] == true }.count
    let validL4 = reference.checks.values.filter { $0[1] == true }.count
    print("Frames \(count), bytes \(file.count), flows \(reference.flows.count), events \(reference.events.values.reduce(0) { $0 + $1.count }), datagrams \(reference.datagrams.count)")
    try await harness.measureAsync("Bounded", "Serial", operations: count) {
        try analyze(Shard(data: file), check: false, output: output).total
    }
    let native = arguments.contains("--native")
    let variants: [(String, Int)] = native ? [("pcap_next_ex", 4), ("pcap_dispatch", 4)]
        : [("1", 1), ("2", 2), ("3", 3), ("4", 4), ("6", 6), ("8", 8),
           ("4 general", 4), ("4 static", 4), ("4 depth 1", 4)]
    for (name, n) in variants {
        var config = ParallelPipeline.Configuration()
        config.workers = n
        config.drainStreams = false
        config.fused = name != "4 general"
        config.adaptive = name != "4 static"
        config.nativeDispatch = name != "pcap_next_ex"
        if name == "4 depth 1" { config.inFlight = 1 }
        let pipeline = try ParallelPipeline(configuration: config)
        func reader() throws -> any ClosablePacketSource {
            if native { return try PcapFileReader(url: input) }
            return try CaptureFileReader(data: file)
        }
        func check() async throws {
            let source = try reader()
            let writer = try CaptureFileWriter(url: output, linkType: .ethernet, format: .pcap)
            defer { source.close(); writer.close() }
            let sink = MonitorSink()
            let result = try await pipeline.run(source: source, writer: writer, transform: streamSignature,
                                                consume: sink.check)
            let written = try Data(contentsOf: output)
            precondition(written == expected && reference.events == sink.events, "Events or archive changed in \(name)")
            precondition(result.packets == count && result.flows.count == reference.flows.count)
            precondition(result.workers.reduce(0) { $0 + $1.validNetwork } == validIP)
            precondition(result.workers.reduce(0) { $0 + $1.validTransport } == validL4)
            precondition(result.workers.reduce(0) { $0 + $1.datagrams } == reference.datagrams.count)
            for (key, flow) in reference.flows {
                precondition(result.flows[key]?.packets == flow.packets && result.flows[key]?.bytes == flow.bytes)
            }
            print("Workers \(result.workers.map(\.packets)), peak payload \(result.peakQueuedBytes) B")
        }
        try await check()
        var latencies: [UInt64] = []
        try await harness.measureAsync("Bounded", name, operations: count) {
            let source = try reader()
            let writer = try CaptureFileWriter(url: output, linkType: .ethernet, format: .pcap)
            defer { source.close(); writer.close() }
            let sink = MonitorSink()
            let result = try await pipeline.run(source: source, writer: writer, transform: fingerprint,
                                                consume: sink.count)
            latencies += sink.latency
            var total = sink.sum + result.bytes + result.flows.count
            for w in result.workers { total += w.validNetwork + w.validTransport + w.innerLayers + w.events }
            precondition(total == reference.total && result.packets == count)
            return total
        }
        latencies.sort()
        print("Batch p99 \(latencies[(latencies.count - 1) * 99 / 100]) ns")
    }
}

/// One uninterrupted million-frame trace. Keep the same worker state and
/// writer throughout each pass. Alternate order and compare complete files.
private func sustainedReplay() async throws {
    let count = 1_000_000
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let input = dir.appendingPathComponent("million.pcap")
    let output = dir.appendingPathComponent("replay.pcap")
    let generator = try CaptureFileWriter(url: input, linkType: .ethernet)
    try Traffic.emit(count: count) { try generator.write($0) }
    try generator.flush()
    generator.close()
    let data = try Data(contentsOf: input, options: .alwaysMapped)
    print("Frames \(count), bytes \(data.count)")
    var reference: Int?
    for n in [0, 4, 4, 0] {
        let start = DispatchTime.now().uptimeNanoseconds
        let total: Int
        var detail = ""
        if n == 0 {
            let result = try analyze(Shard(data: data), check: false, output: output)
            precondition(result.count == count)
            total = result.total
        } else {
            var c = ParallelPipeline.Configuration()
            c.workers = n
            c.drainStreams = false
            let source = try CaptureFileReader(data: data)
            let writer = try CaptureFileWriter(url: output, linkType: .ethernet)
            let sink = MonitorSink()
            let report = try await ParallelPipeline(configuration: c).run(
                source: source, writer: writer, transform: fingerprint, consume: sink.count)
            writer.close()
            source.close()
            precondition(report.packets == count && report.workers.allSatisfy { $0.flowEvictions == 0 })
            total = report.workers.reduce(sink.sum + report.bytes + report.flows.count) {
                $0 + $1.validNetwork + $1.validTransport + $1.innerLayers + $1.events
            }
            let times = sink.latency.sorted()
            detail = "p50 \(times[times.count / 2]) p99 \(times[(times.count - 1) * 99 / 100]) ns"
            detail += " peakBytes \(report.peakQueuedBytes) waitNs \(report.blockedNanoseconds)"
            detail += " flows \(report.flows.count) packets \(report.workers.map(\.packets))"
        }
        let elapsed = DispatchTime.now().uptimeNanoseconds - start
        let written = try Data(contentsOf: output, options: .alwaysMapped)
        precondition(data == written)
        if let reference { precondition(reference == total) } else { reference = total }
        print("Workers \(n) elapsedNs \(elapsed) \(detail)")
    }
}

/// Only the benchmark recycles output. Retain the newest complete file
/// per lane for an untimed, byte-for-byte check after final synchronization.
private final class ReplayFiles: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: [URL: ContinuousArchive.Segment] = [:]
    private let frames: Int
    private let bytes: Int

    init(frames: Int, bytes: Int) {
        self.frames = frames
        self.bytes = bytes
    }

    func completed(_ segment: ContinuousArchive.Segment) throws {
        let size = try segment.url.resourceValues(forKeys: [.fileSizeKey]).fileSize
        precondition(segment.packets % frames == 0 && size == 24 + segment.packets / frames * bytes)
        precondition(UInt64(size!) == segment.bytes)
        let old = lock.withLock { latest.updateValue(segment, forKey: segment.url.deletingLastPathComponent()) }
        if let old { try FileManager.default.removeItem(at: old.url) }
    }

    func verify(_ input: Data) throws {
        for segment in latest.values {
            let handle = try FileHandle(forReadingFrom: segment.url)
            defer { try? handle.close() }
            let header = try handle.read(upToCount: 24)
            precondition(header == input.prefix(24))
            for _ in 0..<(segment.packets / frames) {
                let pass = try handle.read(upToCount: bytes)
                precondition(pass == input.dropFirst(24))
            }
        }
    }
}

/// Repeat the original replay for a fixed time. Close and synchronize on
/// each pass to bound disk usage. The million-frame test keeps state longer.
private func soakReplay(_ arguments: [String]) async throws {
    func number(_ flag: String, _ fallback: Int) -> Int {
        guard let i = arguments.firstIndex(of: flag) else { return fallback }
        guard i + 1 < arguments.count, let n = Int(arguments[i + 1]), n > 0 else {
            preconditionFailure("Expected a positive integer after \(flag)")
        }
        return n
    }
    let seconds = number("--seconds", arguments.contains("--brief") ? 2 : 10)
    precondition(seconds <= 86_400)
    let frames = number("--frames", 20_000)
    precondition(frames <= 1_000_000)
    let data = CaptureFileWriter.encode(packets: Traffic.frames(count: frames), linkType: .ethernet, format: .pcap)
    let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: output) }
    let continuous = arguments.contains("--continuous")
    let reserve = arguments.contains("--preallocate")
    let passes = number("--segment-passes", 32)
    precondition(passes <= Int.max / (data.count - 24))
    let ahead = number("--write-ahead", 0)
    precondition(!continuous || (!arguments.contains("--analysis-only") && !arguments.contains("--serial-only")))
    var directories: [URL] = []
    defer { for directory in directories { try? FileManager.default.removeItem(at: directory) } }
    if continuous {
        var parents: [URL] = []
        for i in arguments.indices where arguments[i] == "--destination" {
            precondition(i + 1 < arguments.count)
            parents.append(URL(fileURLWithPath: arguments[i + 1], isDirectory: true))
        }
        if parents.isEmpty { parents = [FileManager.default.temporaryDirectory] }
        for parent in parents {
            let child = parent.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: child, withIntermediateDirectories: false)
            directories.append(child)
        }
    }
    let archive: URL? = arguments.contains("--analysis-only") ? nil : output
    print("Synchronized archive \(archive != nil)")
    let expected = try analyze(Shard(data: data), check: false, output: archive)
    var c = ParallelPipeline.Configuration()
    c.workers = number("--workers", c.workers)
    c.batchSize = number("--batch", c.batchSize)
    c.inFlight = number("--depth", c.inFlight)
    c.adaptive = !arguments.contains("--static")
    print("Frames \(frames) workers \(c.workers) batch \(c.batchSize) depth \(c.inFlight) adaptive \(c.adaptive)")
    c.drainStreams = false
    let pipeline = try ParallelPipeline(configuration: c)
    let modes = continuous ? [true] : arguments.contains("--serial-only") ? [false] : arguments.contains("--workers-only") ? [true] : [false, true]
    for parallel in modes {
        let profilePath = arguments.firstIndex(of: "--queue-profile").map { index in
            precondition(continuous && index + 1 < arguments.count)
            return URL(fileURLWithPath: arguments[index + 1])
        }
        let profiler = profilePath.map { _ in QueueProfiler() }
        let files = ReplayFiles(frames: frames, bytes: data.count - 24)
        let session = continuous ? try ContinuousArchive(directories: directories, linkType: .ethernet,
            targetBytes: (data.count - 24) * passes, preallocate: reserve, writeAheadBatches: ahead,
            prepareNext: arguments.contains("--prepare-next"), coalesceBatches: number("--coalesce", 1),
            slidingWindow: arguments.contains("--sliding"), uncached: arguments.contains("--nocache"),
            didClose: files.completed) : nil
        var finished = false
        defer { if !finished { _ = try? session?.finish() } }
        var queueNs: UInt64 = 0, writeNs: UInt64 = 0, syncNs: UInt64 = 0, openNs: UInt64 = 0
        var writes = 0, syncs = 0
        var admit: UInt64 = 0, retire: UInt64 = 0, stall: UInt64 = 0, finalize: UInt64 = 0
        var laneNs = Array(repeating: UInt64(0), count: c.workers)
        var packets = Array(repeating: 0, count: c.workers)
        var longest: UInt64 = 0
        var drainNs: UInt64 = 0
        let start = DispatchTime.now().uptimeNanoseconds
        var elapsed: UInt64 = 0
        var read = 0, runs = 0, latencies: [UInt64] = []
        var last: UInt64 = 0, previous = 0
        var windows: [Int] = []
        while elapsed < UInt64(seconds) * 1_000_000_000 {
            if parallel {
                let source = try CaptureFileReader(data: data)
                let opening = DispatchTime.now().uptimeNanoseconds
                let writer = continuous ? nil : try archive.map { try CaptureFileWriter(url: $0, linkType: .ethernet) }
                if writer != nil { openNs += DispatchTime.now().uptimeNanoseconds - opening }
                let sink = MonitorSink()
                let result = try await pipeline.run(source: source, writer: writer, continuous: session, profiler: profiler,
                                                    transform: fingerprint, consume: sink.count)
                writer?.close()
                if let stats = writer?.storageStats {
                    writeNs += stats.writeNs
                    syncNs += stats.syncNs
                    writes += stats.writes
                    syncs += stats.syncs
                    queueNs += result.archiveQueueNs
                }
                source.close()
                admit += result.admissionNs
                retire += result.retireNs
                stall += result.archiveStallNs
                finalize += result.finalizeNs
                var peak: UInt64 = 0
                for (index, worker) in result.workers.enumerated() {
                    laneNs[index] += worker.analysisNanoseconds
                    packets[index] += worker.packets
                    peak = max(peak, worker.analysisNanoseconds)
                }
                longest += peak
                latencies += sink.latency
                let total = result.workers.reduce(sink.sum + result.bytes + result.flows.count) {
                    $0 + $1.validNetwork + $1.validTransport + $1.innerLayers + $1.events
                }
                precondition(total == expected.total)
                read += result.packets
            } else {
                let result = try analyze(Shard(data: data), check: false, output: archive)
                precondition(result.total == expected.total)
                read += result.count
            }
            runs += 1
            elapsed = DispatchTime.now().uptimeNanoseconds - start
            if elapsed - last >= 1_000_000_000 {
                windows.append(Int(Double(read - previous) * 1e9 / Double(elapsed - last)))
                last = elapsed
                previous = read
            }
        }
        if let session {
            let drain = DispatchTime.now().uptimeNanoseconds
            let stats = try session.finish()
            drainNs = DispatchTime.now().uptimeNanoseconds - drain
            elapsed = DispatchTime.now().uptimeNanoseconds - start
            finished = true
            precondition(stats.packets == read && stats.bytes == UInt64(runs * (data.count - 24) + 24 * stats.segments))
            queueNs = stats.queueNs
            writeNs = stats.writeNs
            syncNs = stats.syncNs
            openNs = stats.openNs
            writes = stats.writes
            syncs = stats.syncs
            print("Segments \(stats.segments) bytes \(stats.bytes) batches \(stats.batches) reservations \(stats.reservations) reserveNs \(stats.reserveNs) callbackNs \(stats.callbackNs) openWaitNs \(stats.openWaitNs)")
            try files.verify(data)
            if let profiler, let profilePath {
                let trace = try profiler.snapshot(start: start, elapsed: elapsed, workers: c.workers)
                precondition(trace.workerBusy == laneNs)
                precondition(trace.windows.reduce(0) { $0 + $1.receipt } == stall)
                precondition(trace.windows.reduce(0) { $0 + $1.packets } == read)
                try JSONEncoder().encode(trace).write(to: profilePath, options: .atomic)
            }
        }
        if parallel && archive != nil {
            print("Storage queueNs \(queueNs) writeNs \(writeNs) syncNs \(syncNs) openNs \(openNs) writes \(writes) syncs \(syncs)")
        }
        if parallel {
            print("Timing admissionNs \(admit) retireNs \(retire) archiveStallNs \(stall) finalizeNs \(finalize) drainNs \(drainNs) longestNs \(longest)")
            print("Worker ns \(laneNs) packets \(packets)")
        }
        print("Complete windows PPS \(windows)")
        if !continuous, let archive {
            let actual = try Data(contentsOf: archive)
            precondition(actual == data)
        }
        precondition(read == runs * frames)
        latencies.sort()
        let p99 = latencies.isEmpty ? 0 : latencies[(latencies.count - 1) * 99 / 100]
        print("Parallel \(parallel) elapsedNs \(elapsed) packets \(read) missing \(runs * frames - read) batchP99Ns \(p99)")
    }
}
