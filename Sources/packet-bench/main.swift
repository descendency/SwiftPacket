import Foundation
import SwiftPacket

// A dependency-free throughput benchmark comparing the general decoder
// (`Packet.decode`, which allocates a boxed `[any Layer]` per packet) against
// the reusable fast path (`StackDecoder` + `DecodedStack`).
//
//   swift run -c release packet-bench [iterations]
//
// Always run in release configuration; a debug build is not representative.

let iterations = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1]) ?? 2_000_000 : 2_000_000

// A representative Ethernet / IPv4 / TCP packet with a small HTTP payload.
func sampleFrame() -> Data {
    let payload = Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
    let total = 20 + 20 + payload.count
    var ip: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x06, 0, 0]
    ip += [10, 0, 0, 1, 10, 0, 0, 2]
    var tcp: [UInt8] = [
        0x04, 0xD2, 0x00, 0x50, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00,
        0x50, 0x18, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    ]
    tcp += payload
    let ethernet: [UInt8] = [
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00,
    ]
    return Data(ethernet + ip + tcp)
}

let frame = sampleFrame()
let registry = DecoderRegistry.standard

// A sink that reads a field from each decode, so the optimizer can't elide the
// work.
var sink: UInt64 = 0

func time(_ label: String, iterations: Int = iterations, _ body: () -> Void) -> Double {
    let start = DispatchTime.now().uptimeNanoseconds
    body()
    let elapsed = Double(DispatchTime.now().uptimeNanoseconds - start)
    let perPacket = elapsed / Double(iterations)
    let perSecond = 1_000_000_000.0 / perPacket
    let padded = label.padding(toLength: 30, withPad: " ", startingAt: 0)
    print(
        "\(padded) \(String(format: "%8.1f", perPacket)) ns/packet   \(String(format: "%10.0f", perSecond)) packets/sec"
    )
    return perPacket
}

// Warm up both paths (JIT of first-use metadata, caches).
do {
    var warmStack = DecodedStack()
    let warmDecoder = StackDecoder(registry: registry)
    for _ in 0..<100_000 {
        let packet = Packet.decode(frame, startingAt: .ethernet, using: registry)
        sink &+= UInt64(packet.layer(TCP.self)?.destinationPort ?? 0)
        warmDecoder.decode(frame, startingAt: .ethernet, into: &warmStack)
        sink &+= UInt64(warmStack.tcp?.destinationPort ?? 0)
    }
}

print("SwiftPacket decode benchmark — \(iterations) iterations, Ethernet/IPv4/TCP\n")

let general = time("Packet.decode") {
    for _ in 0..<iterations {
        let packet = Packet.decode(frame, startingAt: .ethernet, using: registry)
        sink &+= UInt64(packet.layer(TCP.self)?.destinationPort ?? 0)
    }
}

let stackDecoder = StackDecoder(registry: registry)
var stack = DecodedStack()
let fast = time("StackDecoder") {
    for _ in 0..<iterations {
        stackDecoder.decode(frame, startingAt: .ethernet, into: &stack)
        sink &+= UInt64(stack.tcp?.destinationPort ?? 0)
    }
}

print(String(format: "\nStackDecoder speedup: %.2fx", general / fast))

// The same frame as a `CapturedPacket` (what a capture source yields), so the
// decode also carries the capture metadata onto the result.
let capturedFrame = CapturedPacket(
    data: frame,
    info: CaptureInfo(timestamp: Date(), captureLength: frame.count, originalLength: frame.count),
    linkType: .ethernet)
print("")
_ = time("CapturedPacket.decoded") {
    for _ in 0..<iterations {
        let packet = capturedFrame.decoded(using: registry)
        sink &+= UInt64(packet.layer(TCP.self)?.destinationPort ?? 0)
    }
}
_ = time("StackDecoder CapturedPacket") {
    for _ in 0..<iterations {
        stackDecoder.decode(capturedFrame, into: &stack)
        sink &+= UInt64(stack.tcp?.destinationPort ?? 0)
    }
}

// MARK: - UDP routing

// An Ethernet / IPv4 / UDP datagram to an unassigned port (40000 → 9999) with
// a small opaque payload: exercises the UDP port table's miss path and the
// payload sniffers.
func udpFrame() -> Data {
    let payload = Array("hello, custom protocol".utf8)
    let total = 20 + 8 + payload.count
    var bytes: [UInt8] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00]
    bytes += [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x11, 0, 0]
    bytes += [10, 0, 0, 1, 10, 0, 0, 2]
    bytes += [0x9C, 0x40, 0x27, 0x0F, 0x00, UInt8(8 + payload.count), 0x00, 0x00]
    return Data(bytes + payload)
}
let udp = udpFrame()

print("")
_ = time("Packet.decode UDP") {
    for _ in 0..<iterations {
        let packet = Packet.decode(udp, startingAt: .ethernet, using: registry)
        sink &+= UInt64(packet.layers.count)
    }
}
_ = time("StackDecoder UDP") {
    for _ in 0..<iterations {
        stackDecoder.decode(udp, startingAt: .ethernet, into: &stack)
        sink &+= UInt64(stack.layerTypes.count)
    }
}

// The same frames through `.standard` plus one custom UDP route: what a
// customized registry costs. A UDP route leaves TCP routing on the static
// fast path; UDP resolution walks the (24-entry) port table instead. "miss"
// routes a port this frame doesn't use, so the frame still ends in Payload
// and only the table walk differs; "hit" routes the frame's port 9999 to a
// trivial third-party layer, which StackDecoder decodes through the boxed
// registry path.
struct BenchProto: Layer {
    static let layerType = LayerType(identifier: "dev.swiftpacket.bench", name: "BenchProto", category: .application)
    let bytes: Data
    var layerContents: Data { bytes }
    var layerPayload: Data { Data() }
}
struct BenchProtoDecoder: LayerDecoder {
    func decode(_ data: Data) throws -> DecodeResult { DecodeResult(layer: BenchProto(bytes: data), next: .done) }
}
func registry(routingUDPPort port: UInt16) -> DecoderRegistry {
    var registry = DecoderRegistry.standard
    registry.register(BenchProto.layerType, decoder: BenchProtoDecoder())
    registry.route(udpPort: port, to: BenchProto.layerType)
    return registry
}
let missRegistry = registry(routingUDPPort: 7777)
let hitRegistry = registry(routingUDPPort: 9999)
let missStackDecoder = StackDecoder(registry: missRegistry)
let hitStackDecoder = StackDecoder(registry: hitRegistry)

print("")
_ = time("Packet.decode +UDP route") {
    for _ in 0..<iterations {
        let packet = Packet.decode(frame, startingAt: .ethernet, using: missRegistry)
        sink &+= UInt64(packet.layer(TCP.self)?.destinationPort ?? 0)
    }
}
_ = time("StackDecoder +UDP route") {
    for _ in 0..<iterations {
        missStackDecoder.decode(frame, startingAt: .ethernet, into: &stack)
        sink &+= UInt64(stack.tcp?.destinationPort ?? 0)
    }
}
_ = time("Packet.decode UDP route miss") {
    for _ in 0..<iterations {
        let packet = Packet.decode(udp, startingAt: .ethernet, using: missRegistry)
        sink &+= UInt64(packet.layers.count)
    }
}
_ = time("StackDecoder UDP route miss") {
    for _ in 0..<iterations {
        missStackDecoder.decode(udp, startingAt: .ethernet, into: &stack)
        sink &+= UInt64(stack.layerTypes.count)
    }
}
_ = time("Packet.decode UDP route hit") {
    for _ in 0..<iterations {
        let packet = Packet.decode(udp, startingAt: .ethernet, using: hitRegistry)
        sink &+= UInt64(packet.layers.count)
    }
}
_ = time("StackDecoder UDP route hit") {
    for _ in 0..<iterations {
        hitStackDecoder.decode(udp, startingAt: .ethernet, into: &stack)
        sink &+= UInt64(stack.layerTypes.count)
    }
}

// MARK: - Threads

// How decoding speeds up with threads. Each thread decodes its own copy of the
// frame: threads that share one `Data` contend for its reference count, which
// is a property of the input, not of the decoder. The rate should grow with
// the thread count, less steeply once the fast cores are all in use.
final class RateTotal: @unchecked Sendable {
    private let lock = NSLock()
    private var total = 0.0
    func add(_ rate: Double) { lock.withLock { total += rate } }
    var value: Double { lock.withLock { total } }
}
func threadRate(_ threads: Int, _ work: @escaping @Sendable (Int) -> Int) -> Double {
    let total = RateTotal()
    DispatchQueue.concurrentPerform(iterations: threads) { _ in
        // A fixed time, not a fixed count, so slow cores don't hold up the rest.
        let start = DispatchTime.now().uptimeNanoseconds
        var now = start
        var count = 0
        while now - start < 200_000_000 {
            if work(5_000) == .min { print("unreachable") }
            count += 5_000
            now = DispatchTime.now().uptimeNanoseconds
        }
        total.add(Double(count) / Double(now - start) * 1000)
    }
    return total.value
}
func printScaling(_ label: String, _ work: @escaping @Sendable (Int) -> Int) {
    let cores = ProcessInfo.processInfo.activeProcessorCount
    let counts = [1, 2, 4, 8, 16, 32, 64].filter { $0 < cores } + [cores]
    let rates = counts.map { threads in
        "\(threads): " + String(format: "%.1f", threadRate(threads, work))
    }
    print(label.padding(toLength: 30, withPad: " ", startingAt: 0) + " " + rates.joined(separator: "  "))
}
do {
    let bytes = [UInt8](frame)
    print("\nMillion packets/sec by number of threads")
    printScaling("Packet.decode") { count in
        let input = Data(bytes)
        var ports = 0
        for _ in 0..<count {
            let packet = Packet.decode(input, startingAt: .ethernet, using: .standard)
            ports &+= Int(packet.layer(TCP.self)?.destinationPort ?? 0)
        }
        return ports
    }
    printScaling("StackDecoder") { count in
        let input = Data(bytes)
        let decoder = StackDecoder()
        var stack = DecodedStack()
        var ports = 0
        for _ in 0..<count {
            decoder.decode(input, startingAt: .ethernet, into: &stack)
            ports &+= Int(stack.tcp?.destinationPort ?? 0)
        }
        return ports
    }
}

// Top-level code runs on the main actor, and switching threads for each call to
// another actor would cost far more than the work itself.
func inBackground<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) async throws -> T {
    try await Task.detached(operation: work).value
}

// MARK: - Stream reassembly

// Builds an Ethernet/IPv4/TCP frame carrying `payload` at sequence `seq`
// (10.0.0.2:80 → 10.0.0.1:1234, ACK|PSH; checksums are not validated here).
func tcpFrame(seq: UInt32, payload: [UInt8]) -> Data {
    let total = 20 + 20 + payload.count
    var bytes: [UInt8] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00]
    bytes += [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x06, 0, 0]
    bytes += [10, 0, 0, 2, 10, 0, 0, 1]
    bytes += [0x00, 0x50, 0x04, 0xD2]
    bytes += [UInt8(seq >> 24), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF)]
    bytes += [0, 0, 0, 1, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
    return Data(bytes + payload)
}

// One HTTP response with a ~1 MiB Content-Length body, delivered in-order as
// 1400-byte segments. Exercises per-stream buffer growth in TCPReassembler and
// HTTPStreamAssembler; this regresses to O(n²) if per-stream state is copied
// out of its dictionary (or enum) before being appended to.
let bodySize = (1 << 20) - 4096
let response = Array("HTTP/1.1 200 OK\r\nContent-Length: \(bodySize)\r\n\r\n".utf8) + [UInt8](repeating: 0x61, count: bodySize)
let segmentSize = 1400
var streamPackets: [Packet] = []
var seq: UInt32 = 1000
for start in stride(from: 0, to: response.count, by: segmentSize) {
    let chunk = Array(response[start..<min(start + segmentSize, response.count)])
    streamPackets.append(Packet.decode(tcpFrame(seq: seq, payload: chunk), startingAt: .ethernet, using: registry))
    seq &+= UInt32(chunk.count)
}

let (bodyBytes, streamMs) = try await inBackground { [streamPackets] in
    let start = DispatchTime.now().uptimeNanoseconds
    let http = HTTPStreamAssembler()
    var bytes = 0
    for packet in streamPackets {
        for event in await http.process(packet) { bytes += event.body.count }
    }
    return (bytes, Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
}
print(
    "\nHTTPStreamAssembler: \(streamPackets.count) segments, \(bodyBytes) body bytes in "
        + String(format: "%.1f ms (%.0f MB/s)", streamMs, Double(response.count) / streamMs / 1000))
sink &+= UInt64(bodyBytes)

// MARK: - Many flows (table caps)

// Far more flows than the table cap, one segment (or first fragment) each, so
// almost every packet evicts the least recently active entry. Before the
// bounded-eviction work each eviction scanned the whole table (O(n) per packet).
func flowFrame(index: Int, payload: [UInt8]) -> Data {
    let total = 20 + 20 + payload.count
    var bytes: [UInt8] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00]
    bytes += [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x06, 0, 0]
    bytes += [10, UInt8((index >> 16) & 0xFF), UInt8((index >> 8) & 0xFF), UInt8(index & 0xFF), 10, 255, 0, 1]
    let port = UInt16(1024 + index % 60_000)
    bytes += [UInt8(port >> 8), UInt8(port & 0xFF), 0x00, 0x50]
    bytes += [0, 0, 0x10, 0x00, 0, 0, 0, 1, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
    return Data(bytes + payload)
}
func fragmentFrame(index: Int) -> Data {
    let payload = [UInt8](repeating: 0x5A, count: 64)
    let total = 20 + payload.count
    var bytes: [UInt8] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x08, 0x00]
    bytes += [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), UInt8((index >> 8) & 0xFF), UInt8(index & 0xFF), 0x20, 0x00, 0x40, 0x11, 0, 0]
    bytes += [10, UInt8((index >> 16) & 0xFF), UInt8((index >> 8) & 0xFF), UInt8(index & 0xFF), 10, 255, 0, 1]
    return Data(bytes + payload)
}
func printPerPacket(_ label: String, _ elapsed: UInt64, _ count: Int) {
    let padded = label.padding(toLength: 30, withPad: " ", startingAt: 0)
    print("\(padded) \(String(format: "%8.1f", Double(elapsed) / Double(count))) ns/packet   (\(count) packets)")
}
let manyFlows = 200_000
let flowPayload = Array("hello".utf8)
let flowPackets = (0..<manyFlows).map {
    Packet.decode(flowFrame(index: $0, payload: flowPayload), startingAt: .ethernet, using: registry)
}
let fragmentPackets = (0..<manyFlows / 4).map {
    Packet.decode(fragmentFrame(index: $0), startingAt: .ethernet, using: registry)
}
let flowEpoch = Date(timeIntervalSince1970: 1_600_000_000)
print("")
do {
    let (delivered, elapsed) = try await inBackground {
        let reassembler = TCPReassembler(configuration: .init(maximumStreams: 4096))
        var delivered = 0
        let start = DispatchTime.now().uptimeNanoseconds
        for (index, packet) in flowPackets.enumerated() {
            delivered &+= await reassembler.process(packet, now: flowEpoch.addingTimeInterval(Double(index) / 1000)).count
        }
        return (delivered, DispatchTime.now().uptimeNanoseconds - start)
    }
    printPerPacket("TCPReassembler many flows", elapsed, manyFlows)
    sink &+= UInt64(delivered)
}
do {
    let (delivered, elapsed) = try await inBackground {
        let assembler = TCPConnectionAssembler(configuration: .init(maximumStreams: 4096))
        var delivered = 0
        let start = DispatchTime.now().uptimeNanoseconds
        for (index, packet) in flowPackets.enumerated() {
            delivered &+= await assembler.process(packet, now: flowEpoch.addingTimeInterval(Double(index) / 1000)).count
        }
        return (delivered, DispatchTime.now().uptimeNanoseconds - start)
    }
    printPerPacket("TCPConnectionAssembler flows", elapsed, manyFlows)
    sink &+= UInt64(delivered)
}
do {
    let (pending, elapsed) = try await inBackground {
        let defragmenter = IPDefragmenter()
        var pending = 0
        let start = DispatchTime.now().uptimeNanoseconds
        for (index, packet) in fragmentPackets.enumerated() {
            if case .incomplete = await defragmenter.process(packet, now: flowEpoch.addingTimeInterval(Double(index) / 1000)) {
                pending &+= 1
            }
        }
        return (pending, DispatchTime.now().uptimeNanoseconds - start)
    }
    printPerPacket("IPDefragmenter many datagrams", elapsed, fragmentPackets.count)
    sink &+= UInt64(pending)
}
// The same many-flows workload through the synchronous engine (no actor hop),
// from `DecodedStack` input on a reused stack.
do {
    var engine = TCPReassembler.Engine(configuration: .init(maximumStreams: 4096))
    var deliveries: [TCPSegmentDelivery] = []
    var delivered = 0
    let start = DispatchTime.now().uptimeNanoseconds
    for (index, packet) in flowPackets.enumerated() {
        deliveries.removeAll(keepingCapacity: true)
        engine.process(packet, nowNanoseconds: 1_600_000_000_000_000_000 + Int64(index) * 1_000_000, into: &deliveries)
        delivered &+= deliveries.count
    }
    printPerPacket("TCPReassembler.Engine flows", DispatchTime.now().uptimeNanoseconds - start, manyFlows)
    sink &+= UInt64(delivered)
}
do {
    let frames = (0..<manyFlows).map { flowFrame(index: $0, payload: flowPayload) }
    let decoder = StackDecoder(registry: registry)
    var stack = DecodedStack()
    var engine = TCPReassembler.Engine(configuration: .init(maximumStreams: 4096))
    var deliveries: [TCPSegmentDelivery] = []
    var delivered = 0
    let start = DispatchTime.now().uptimeNanoseconds
    for (index, frame) in frames.enumerated() {
        decoder.decode(frame, startingAt: .ethernet, into: &stack)
        deliveries.removeAll(keepingCapacity: true)
        engine.process(
            stack, ownership: .owned, nowNanoseconds: 1_600_000_000_000_000_000 + Int64(index) * 1_000_000,
            into: &deliveries)
        delivered &+= deliveries.count
    }
    printPerPacket("StackDecoder+Engine flows", DispatchTime.now().uptimeNanoseconds - start, manyFlows)
    sink &+= UInt64(delivered)
}
do {
    var engine = HTTPStreamAssembler.Engine()
    var events: [HTTPStreamEvent] = []
    var bodyBytes = 0
    let start = DispatchTime.now().uptimeNanoseconds
    for packet in streamPackets {
        events.removeAll(keepingCapacity: true)
        engine.process(packet, into: &events)
        for event in events { bodyBytes += event.body.count }
    }
    let ms = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
    print("HTTPStreamAssembler.Engine: \(bodyBytes) body bytes in " + String(format: "%.1f ms", ms))
    sink &+= UInt64(bodyBytes)
}
// HTTP and TLS over many concurrent flows: two assemblers that each track every
// TCP stream, against one `StreamAssembler` that tracks them once.
do {
    let configuration = TCPReassembler.Configuration(maximumStreams: 4096)
    var http = HTTPStreamAssembler.Engine(reassemblerConfiguration: configuration)
    var tls = TLSStreamAssembler.Engine(reassemblerConfiguration: configuration)
    var count = 0
    let start = DispatchTime.now().uptimeNanoseconds
    for (index, packet) in flowPackets.enumerated() {
        let now = 1_600_000_000_000_000_000 + Int64(index) * 1_000_000
        count += http.process(packet, nowNanoseconds: now).count
        count += tls.process(packet, nowNanoseconds: now).count
    }
    printPerPacket("HTTP + TLS engines flows", DispatchTime.now().uptimeNanoseconds - start, manyFlows)
    sink &+= UInt64(count)
}
do {
    var streams = StreamAssembler.Engine(
        configuration: .init(ssh: nil), reassemblerConfiguration: .init(maximumStreams: 4096))
    var count = 0
    let start = DispatchTime.now().uptimeNanoseconds
    for (index, packet) in flowPackets.enumerated() {
        let now = 1_600_000_000_000_000_000 + Int64(index) * 1_000_000
        count += streams.process(packet, nowNanoseconds: now).count
    }
    printPerPacket("StreamAssembler.Engine flows", DispatchTime.now().uptimeNanoseconds - start, manyFlows)
    sink &+= UInt64(count)
}

// MARK: - Serialization and checksums

// Crafting an Ethernet/IPv4/TCP packet with a 1400-byte payload and computed
// checksums (the injection path), and validating a decoded segment's TCP
// checksum (the monitoring path).
let bulkPayload = Data((0..<1400).map { UInt8(truncatingIfNeeded: $0) })
let craftedLayers: [any SerializableLayer] = [
    Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
    IPv4(proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
    TCP(sourcePort: 1234, destinationPort: 80, sequenceNumber: 1, ack: true),
    Payload(bulkPayload),
]
let serializeIterations = max(1, iterations / 10)
var serialized = Data()
print("")
_ = time("serializeLayers", iterations: serializeIterations) {
    for _ in 0..<serializeIterations {
        serialized = try! serializeLayers(craftedLayers)
        sink &+= UInt64(serialized.count)
    }
}
let decodedBulk = Packet.decode(serialized, startingAt: .ethernet, using: registry)
let bulkIP = decodedBulk.layer(IPv4.self)!
let bulkTCP = decodedBulk.layer(TCP.self)!
_ = time("TCP checksum", iterations: serializeIterations) {
    for _ in 0..<serializeIterations {
        if bulkTCP.isChecksumValid(source: bulkIP.sourceAddress, destination: bulkIP.destinationAddress) {
            sink &+= 1
        }
    }
}

// MARK: - Capture read path

// Per-packet overhead of the async capture sources (queue hop, continuation,
// locking, copy-out) when reading a savefile: the same machinery as live
// capture minus the kernel. 500k copies of `frame` in a temporary .pcap.
let captureCount = 500_000
let capturePath = FileManager.default.temporaryDirectory
    .appendingPathComponent("packet-bench-\(getpid()).pcap").path
do {
    let writer = try PcapFileWriter(path: capturePath, linkType: .ethernet)
    let info = CaptureInfo(timestamp: Date(), captureLength: frame.count, originalLength: frame.count)
    for _ in 0..<captureCount {
        writer.write(CapturedPacket(data: frame, info: info, linkType: .ethernet))
    }
    writer.close()
}
defer { try? FileManager.default.removeItem(atPath: capturePath) }

func timeCapture(_ label: String, _ body: @escaping @Sendable () async throws -> Int) async throws {
    let start = DispatchTime.now().uptimeNanoseconds
    let count = try await inBackground(body)
    let perPacket = Double(DispatchTime.now().uptimeNanoseconds - start) / Double(count)
    let padded = label.padding(toLength: 30, withPad: " ", startingAt: 0)
    print("\(padded) \(String(format: "%8.1f", perPacket)) ns/packet   (\(count) packets)")
}

print("")
// Accumulate locally: touching the top-level `sink` (a main-actor global)
// from inside the loop would add an actor hop per packet to the measurement.
try await timeCapture("PcapFileReader") {
    var count = 0
    var bytes = 0
    for try await packet in try PcapFileReader(path: capturePath).packets() {
        count += 1
        bytes &+= packet.data.count
    }
    return count &+ (bytes == .min ? 1 : 0)
}
try await timeCapture("CaptureFileReader") {
    var count = 0
    var bytes = 0
    for try await packet in try CaptureFileReader(contentsOf: URL(fileURLWithPath: capturePath)).packets() {
        count += 1
        bytes &+= packet.data.count
    }
    return count &+ (bytes == .min ? 1 : 0)
}
try await timeCapture("CaptureFileReader (no copy)") {
    var count = 0
    var bytes = 0
    let reader = try CaptureFileReader(
        contentsOf: URL(fileURLWithPath: capturePath), copiesPacketData: false)
    for try await packet in reader.packets() {
        count += 1
        bytes &+= packet.data.count
    }
    return count &+ (bytes == .min ? 1 : 0)
}

// Borrowed, zero-copy batches decoded straight into a reused DecodedStack,
// with the stack carried as caller-local `state` (no lock, no copy-out).
// The "+decode" owned lines are the same work through `packets()`, for
// comparison.
let benchDecoder = StackDecoder(registry: registry)
try await timeCapture("PcapFileReader +decode") {
    var count = 0
    var ports = 0
    var stack = DecodedStack()
    for try await packet in try PcapFileReader(path: capturePath).packets() {
        benchDecoder.decode(packet, into: &stack)
        count += 1
        ports &+= Int(stack.tcp?.destinationPort ?? 0)
    }
    return count &+ (ports == .min ? 1 : 0)
}
try await timeCapture("PcapFileReader borrowed") {
    let reader = try PcapFileReader(path: capturePath)
    var state = (stack: DecodedStack(), count: 0, ports: 0)
    while try await reader.forEachBorrowedPacket(maxCount: 64, state: &state, { view, state in
        benchDecoder.decode(view, into: &state.stack)
        state.count += 1
        state.ports &+= Int(state.stack.tcp?.destinationPort ?? 0)
    }) > 0 {}
    return state.count &+ (state.ports == .min ? 1 : 0)
}
try await timeCapture("CaptureFileReader +decode") {
    var count = 0
    var ports = 0
    var stack = DecodedStack()
    let reader = try CaptureFileReader(
        contentsOf: URL(fileURLWithPath: capturePath), copiesPacketData: false)
    for try await packet in reader.packets() {
        benchDecoder.decode(packet, into: &stack)
        count += 1
        ports &+= Int(stack.tcp?.destinationPort ?? 0)
    }
    return count &+ (ports == .min ? 1 : 0)
}
try await timeCapture("CaptureFileReader borrowed") {
    let reader = try CaptureFileReader(contentsOf: URL(fileURLWithPath: capturePath))
    var state = (stack: DecodedStack(), count: 0, ports: 0)
    while try await reader.forEachBorrowedPacket(maxCount: 64, state: &state, { view, state in
        benchDecoder.decode(view, into: &state.stack)
        state.count += 1
        state.ports &+= Int(state.stack.tcp?.destinationPort ?? 0)
    }) > 0 {}
    return state.count &+ (state.ports == .min ? 1 : 0)
}
try await timeCapture("CaptureFileReader sync borrow") {
    let reader = try CaptureFileReader(contentsOf: URL(fileURLWithPath: capturePath))
    var stack = DecodedStack()
    var count = 0
    var ports = 0
    reader.forEachBorrowedPacket { view in
        benchDecoder.decode(view, into: &stack)
        count += 1
        ports &+= Int(stack.tcp?.destinationPort ?? 0)
    }
    return count &+ (ports == .min ? 1 : 0)
}

// Keep `sink` observable so nothing is optimized away.
if sink == .max { print("unreachable \(sink)") }
