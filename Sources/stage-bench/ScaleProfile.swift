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
