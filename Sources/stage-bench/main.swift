import Foundation
import SwiftPacket

// Times every stage of the packet pipeline on its own, then the whole pipeline
// built up one stage at a time over a realistic mix of traffic.
//
//   swift run -c release stage-bench [filter | --parallel | --scale | --selection | --io | --dispatch | --decode | --streams | --tls] [--quick] [--rounds n] [--json file]
//
// `filter` runs only the stages whose "group / name" contains it. `--quick`
// only checks that everything runs; its timings mean nothing. It uses public
// API only, so the same file can be built against older versions to compare.

try await run(arguments: Array(CommandLine.arguments.dropFirst()))

func run(arguments: [String]) async throws {
    var arguments = arguments
    var harness = Harness()
    if let index = arguments.firstIndex(of: "--quick") {
        arguments.remove(at: index)
        harness.rounds = 1
        harness.roundNanoseconds = 1
    }
    var jsonPath: String?
    if let index = arguments.firstIndex(of: "--rounds"), index + 1 < arguments.count {
        harness.rounds = max(1, Int(arguments[index + 1]) ?? harness.rounds)
        arguments.removeSubrange(index...index + 1)
    }
    if let index = arguments.firstIndex(of: "--json"), index + 1 < arguments.count {
        jsonPath = arguments[index + 1]
        arguments.removeSubrange(index...index + 1)
    }
    harness.filter = arguments.first

    if harness.filter == "--parallel" {
        harness.filter = nil
        try await parallelProfile(&harness, arguments: arguments)
    } else if harness.filter == "--scale" {
        harness.filter = nil
        try await scaleProfile(&harness, count: arguments.contains("--large") ? 100_000 : 20_000)
    } else if harness.filter == "--selection" {
        harness.filter = nil
        let traffic = Traffic.frames(count: 20_000)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let modes: [(String, DecoderRegistry.ApplicationDecoding)] = [
            ("Full", .all), ("Defer TLS", .excluding([.tls])), ("DNS and TLS", .only([.dns, .tls])),
            ("DNS only", .only([.dns])), ("No packet applications", .none),
        ]
        try selectionProfile(&harness, traffic: traffic, modes: modes)
        for (label, selection) in modes {
            try pipeline(&harness, traffic, directory, mode: label, registry: .standard.selectingApplications(selection))
        }
    } else if harness.filter == "--io" {
        harness.filter = nil
        try ioProfile(&harness)
    } else if harness.filter == "--decode" {
        harness.filter = nil
        decodeProfile(&harness)
    } else if harness.filter == "--tls" {
        harness.filter = nil
        try tlsProfile(&harness)
    } else if harness.filter == "--dispatch" {
        harness.filter = nil
        dispatchProfile(&harness)
    } else if harness.filter == "--streams" {
        harness.filter = nil
        streamProfile(&harness)
    } else {
        try await runStages(&harness)
    }

    if let jsonPath {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(harness.results).write(to: URL(fileURLWithPath: jsonPath))
    }
}

func runStages(_ harness: inout Harness) async throws {
    let traffic = Traffic.frames(count: 20_000)
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("stage-bench-\(ProcessInfo.processInfo.processIdentifier)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }

    try await readAndWrite(&harness, traffic, directory)
    try filterAndDecode(&harness, traffic)
    flowsAndChecksums(&harness)
    reassembly(&harness)
    try protocols(&harness)
    try pipeline(&harness, traffic, directory)
}

// MARK: - Capture files

func readAndWrite(_ harness: inout Harness, _ traffic: [CapturedPacket], _ directory: URL) async throws {
    let count = traffic.count
    let pcap = CaptureFileWriter.encode(packets: traffic, linkType: .ethernet, format: .pcap)
    let pcapng = CaptureFileWriter.encode(packets: traffic, linkType: .ethernet, format: .pcapng)
    let pcapURL = directory.appendingPathComponent("in.pcap")
    try pcap.write(to: pcapURL)

    for (name, file) in [("pcap", pcap), ("pcapng", pcapng)] {
        try harness.measure("Read", "\(name), borrowed", operations: count) {
            let reader = try CaptureFileReader(data: file)
            var bytes = 0
            reader.forEachBorrowedPacket { bytes &+= $0.count }
            return bytes
        }
    }
    try harness.measure("Read", "pcap, copied", operations: count) {
        let reader = try CaptureFileReader(data: pcap)
        var bytes = 0
        reader.forEachBorrowedPacket { bytes &+= $0.toCapturedPacket().data.count }
        return bytes
    }
    try await harness.measureAsync("Read", "pcap, async sequence", operations: count) {
        var bytes = 0
        for try await packet in try CaptureFileReader(data: pcap).packets() { bytes &+= packet.data.count }
        return bytes
    }
    try await harness.measureAsync("Read", "libpcap, async sequence", operations: count) {
        var bytes = 0
        for try await packet in try PcapFileReader(path: pcapURL.path).packets() { bytes &+= packet.data.count }
        return bytes
    }
    for (name, format) in [("pcap", CaptureFileFormat.pcap), ("pcapng", .pcapng)] {
        let url = directory.appendingPathComponent("out.\(name)")
        try harness.measure("Write", "\(name)", operations: count) {
            let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: format)
            for packet in traffic { try writer.write(packet) }
            try writer.flush()
            writer.close()
            return count
        }
    }
}

// MARK: - Filter and decode

/// One frame of each common kind.
func sampleFrames() -> [(name: String, bytes: Data)] {
    var random = Random(state: 7)
    let (query, response) = Wire.dns(&random, "www.example.com", answers: 4)
    let ack = Wire.tcp(40_000, 443, flags: 0x10)
    let innerFrame = Wire.ip(.client, .server, 6, ack)
    var vlan = innerFrame
    vlan.insert(contentsOf: [0x81, 0, 0, 5], at: 12)
    let hello = Wire.record(22, Wire.clientHello(&random, "www.example.com"))
    let vxlan = Wire.udp(50_000, 4789, [8, 0, 0, 0, 0, 0, 1, 0] + innerFrame)
    let quic = Wire.udp(40_000, 443, [UInt8](Wire.quicInitial))
    let frames: [(String, [UInt8])] = [
        ("ARP", Wire.join(Wire.ethernet(0x0806), [0, 1, 8, 0, 6, 4, 0, 1], random.bytes(20))),
        ("TCP ACK, IPv4", innerFrame),
        ("TCP ACK, IPv6", Wire.ip(.client6, .server6, 6, ack)),
        ("TCP ACK, VLAN", vlan),
        ("TCP data, 1428 B", Wire.ip(.server, .client, 6, Wire.tcp(443, 40_000, flags: 0x10, random.bytes(1428)))),
        ("TLS ClientHello", Wire.ip(.client, .server, 6, Wire.tcp(40_000, 443, flags: 0x18, hello))),
        ("DNS query", Wire.ip(.client, .server, 17, Wire.udp(40_000, 53, query))),
        ("DNS response", Wire.ip(.server, .client, 17, Wire.udp(53, 40_000, response))),
        ("QUIC data, 1221 B", Wire.ip(.server, .client, 17, Wire.udp(443, 40_000, [0x42] + random.bytes(1220)))),
        ("QUIC Initial", Wire.ip(.client, .server, 17, quic)),
        ("ICMP echo", Wire.ip(.client, .server, 1, [8, 0, 0, 0] + random.bytes(60))),
        ("VXLAN, inner TCP", Wire.ip(.client, .server, 17, vxlan)),
    ]
    return frames.map { ($0.0, Data($0.1)) }
}

func filterAndDecode(_ harness: inout Harness, _ traffic: [CapturedPacket]) throws {
    let filter = try BPFProgram("tcp port 443 or udp port 53", linkType: .ethernet)
    harness.measure("Filter", "BPF, traffic mix", operations: traffic.count) {
        var matches = 0
        for packet in traffic where filter.matches(packet) { matches += 1 }
        return matches
    }
    let decoder = StackDecoder()
    var stack = DecodedStack()
    for frame in sampleFrames() {
        harness.measure("StackDecoder", frame.name) {
            decoder.decode(frame.bytes, startingAt: .ethernet, into: &stack)
            return stack.layerTypes.count
        }
    }
    // Not how it is meant to be used, but it should not be a trap.
    let frame = sampleFrames().first { $0.name == "TCP ACK, IPv4" }!
    harness.measure("StackDecoder", "TCP ACK, IPv4, new stack each time") {
        var stack = DecodedStack()
        decoder.decode(frame.bytes, startingAt: .ethernet, into: &stack)
        return stack.layerTypes.count
    }
    harness.measure("StackDecoder", "TCP ACK, IPv4, stack copied to an array", operations: 64) {
        var stacks: [DecodedStack] = []
        stacks.reserveCapacity(64)
        for _ in 0..<64 {
            decoder.decode(frame.bytes, startingAt: .ethernet, into: &stack)
            stacks.append(stack)
        }
        return stacks.count
    }
    for frame in sampleFrames() {
        harness.measure("Packet.decode", frame.name) {
            Packet.decode(frame.bytes, startingAt: .ethernet, using: .standard).layers.count
        }
    }
    for frame in sampleFrames() where ["TCP ACK, IPv4", "VXLAN, inner TCP"].contains(frame.name) {
        let packet = Packet.decode(frame.bytes, startingAt: .ethernet, using: .standard)
        harness.measure("Packet", "find TCP layer, \(frame.name)") { Int(packet.layer(TCP.self)?.sourcePort ?? 0) }
        harness.measure("Packet", "connection key, \(frame.name)") { packet.connectionKey == nil ? 0 : 1 }
        harness.measure("Packet", "verify checksums, \(frame.name)") {
            (packet.isNetworkChecksumValid == true ? 1 : 0) + (packet.isTransportChecksumValid == true ? 1 : 0)
        }
        harness.measure("Packet", "serialize, \(frame.name)") { (try? packet.serializedData().count) ?? 0 }
    }
}

// MARK: - Flows, checksums, serialization

func flowsAndChecksums(_ harness: inout Harness) {
    let frames = Dictionary(uniqueKeysWithValues: sampleFrames().map { ($0.name, $0.bytes) })
    let decoder = StackDecoder()
    for name in ["TCP ACK, IPv4", "TCP ACK, IPv6"] {
        var stack = DecodedStack()
        decoder.decode(frames[name]!, startingAt: .ethernet, into: &stack)
        let version = name.suffix(4)
        harness.measure("Flow", "connection key, \(version)") { stack.connectionKey == nil ? 0 : 1 }
        let key = stack.connectionKey!
        var table: [ConnectionKey: Int] = [key: 1]
        harness.measure("Flow", "table update, \(version)") {
            table[key, default: 0] &+= 1
            return 1
        }
        harness.measure("Flow", "Community ID, \(version)") { stack.communityID()?.utf8.count ?? 0 }
    }
    var stack = DecodedStack()
    decoder.decode(frames["TCP data, 1428 B"]!, startingAt: .ethernet, into: &stack)
    harness.measure("Checksum", "verify IPv4 header") { stack.isNetworkChecksumValid == true ? 1 : 0 }
    harness.measure("Checksum", "verify TCP, 1428 B") { stack.isTransportChecksumValid == true ? 1 : 0 }

    let layers: [any SerializableLayer] = [
        Ethernet(destination: .broadcast, source: .zero, etherType: .ipv4),
        IPv4(proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
        TCP(sourcePort: 5555, destinationPort: 6666, flags: [.ack]),
        Payload(Data(count: 1428)),
    ]
    harness.measure("Serialize", "Ethernet/IPv4/TCP, 1428 B") { (try? serializeLayers(layers).count) ?? 0 }
}

// MARK: - Reassembly

func reassembly(_ harness: inout Harness) {
    var random = Random(state: 11)
    func decoded(_ frame: [UInt8]) -> DecodedStack {
        var stack = DecodedStack()
        StackDecoder().decode(Data(frame), startingAt: .ethernet, into: &stack)
        return stack
    }
    let time: Int64 = 1_766_800_000_000_000_000

    let fragments = Traffic.fragments(of: Wire.udp(1, 2, random.bytes(4000)), id: 7).map(decoded)
    harness.measure("IP defragmentation", "4 KB datagram, per fragment", operations: fragments.count) {
        var engine = IPDefragmenter.Engine()
        var done = 0
        for fragment in fragments {
            if case .reassembled = engine.process(fragment, ownership: .owned, nowNanoseconds: time) { done += 1 }
        }
        return done
    }
    let whole = decoded(Wire.ip(.client, .server, 6, Wire.tcp(1, 2, flags: 0x10)))
    var idleEngine = IPDefragmenter.Engine()
    harness.measure("IP defragmentation", "not a fragment") {
        if case .passThrough = idleEngine.process(whole, nowNanoseconds: time) { return 1 }
        return 0
    }

    /// `bytes` in segments, from the server or the client.
    func segments(_ bytes: [UInt8], fromServer: Bool = true, port: Int = 40_000, size: Int = 1428) -> [DecodedStack] {
        stride(from: 0, to: bytes.count, by: size).map { offset in
            let payload = Array(bytes[offset..<min(offset + size, bytes.count)])
            let seq = UInt32(1000 + offset)
            return decoded(
                fromServer
                    ? Wire.ip(.server, .client, 6, Wire.tcp(443, port, seq: seq, flags: 0x10, payload))
                    : Wire.ip(.client, .server, 6, Wire.tcp(port, 443, seq: seq, flags: 0x10, payload)))
        }
    }
    let inOrder = segments(random.bytes(1428 * 200))
    var swapped = inOrder
    for index in stride(from: 1, to: swapped.count - 1, by: 2) { swapped.swapAt(index, index + 1) }
    for (name, input) in [("in order", inOrder), ("every other segment late", swapped)] {
        harness.measure("TCP reassembly", "\(name), per segment", operations: input.count) {
            var engine = TCPReassembler.Engine()
            var deliveries: [TCPSegmentDelivery] = []
            for segment in input {
                engine.process(segment, ownership: .owned, nowNanoseconds: time, into: &deliveries)
            }
            return deliveries.count
        }
    }
    let flows = (0..<4096).map { index in
        segments([UInt8](repeating: 1, count: 100), port: 1024 + index)[0]
    }
    var busy = TCPReassembler.Engine()
    var deliveries: [TCPSegmentDelivery] = []
    harness.measure("TCP reassembly", "4096 flows, per segment", operations: flows.count) {
        deliveries.removeAll(keepingCapacity: true)
        for segment in flows { busy.process(segment, ownership: .owned, nowNanoseconds: time, into: &deliveries) }
        return deliveries.count
    }
    var connections = TCPConnectionAssembler.Engine()
    harness.measure("TCP reassembly", "connections, 4096 flows, per segment", operations: flows.count) {
        flows.reduce(0) { $0 + connections.process($1, ownership: .owned, nowNanoseconds: time).count }
    }

    /// One stream through a fresh engine, per segment.
    func stream(_ name: String, _ input: [DecodedStack], _ configuration: StreamAssembler.Configuration) {
        harness.measure("Stream assembly", "\(name), per segment", operations: input.count) {
            var engine = StreamAssembler.Engine(configuration: configuration)
            var events: [StreamEvent] = []
            for segment in input {
                engine.process(segment, ownership: .owned, nowNanoseconds: time, into: &events)
            }
            return events.count
        }
    }
    let exchange = (0..<8).flatMap { _ in Wire.httpResponse(body: 20_000) }
    stream("HTTP responses, 20 KB", segments(exchange), .init(tls: nil, ssh: nil))
    let requests = (0..<20).flatMap { Wire.httpRequest("/item/\($0)", "www.example.com") }
    stream("HTTP requests, pipelined", segments(requests, fromServer: false), .init(tls: nil, ssh: nil))
    let hello = Wire.record(22, Wire.clientHello(&random, "www.example.com"))
    stream("TLS ClientHello", segments(hello, fromServer: false), .init(http: nil, ssh: nil))
    stream("TLS certificates", segments(Wire.serverFlight(&random)), .init(http: nil, ssh: nil))
    let bulk = hello + (0..<20).flatMap { _ in Wire.record(23, random.bytes(16_384)) }
    stream("TLS bulk data", segments(bulk), .init(http: nil, ssh: nil))
    stream("SSH handshake", segments(Wire.sshBanner + Wire.sshKEXInit), .init(http: nil, tls: nil))
    stream("unknown protocol, all three", inOrder, .init())
}

// MARK: - Protocol parsers and fingerprints

func protocols(_ harness: inout Harness) throws {
    var random = Random(state: 13)
    let request = Data(Wire.httpRequest("/index.html", "www.example.com"))
    harness.measure("HTTP", "parse request head") {
        if case .message(let message) = HTTPFramer.parse(request) { return message.headerLength }
        return 0
    }
    if case .message(let message) = HTTPFramer.parse(request) {
        harness.measure("HTTP", "JA4H") { message.ja4h?.utf8.count ?? 0 }
    }
    harness.measure("HTTP", "HPACK request") {
        var table = HPACKDynamicTable()
        return (try? HPACKDecoder.decode(Wire.hpackRequest, dynamicTable: &table).count) ?? 0
    }
    harness.measure("HTTP", "HPACK response, Huffman") {
        var table = HPACKDynamicTable()
        return (try? HPACKDecoder.decode(Wire.hpackResponse, dynamicTable: &table).count) ?? 0
    }

    let client = TLSClientHello.parse(Data(Wire.clientHello(&random, "www.example.com").dropFirst(4)))!
    let server = TLSServerHello.parse(Data(Wire.serverHello(&random).dropFirst(4)))!
    harness.measure("TLS", "JA3") { client.ja3.utf8.count }
    harness.measure("TLS", "JA4") { client.ja4.utf8.count }
    harness.measure("TLS", "JA4S") { server.ja4s.utf8.count }
    let certificate = try X509Certificate(der: Wire.leafCertificate)
    harness.measure("TLS", "parse certificate") {
        (try? X509Certificate(der: Wire.leafCertificate))?.serialNumber.count ?? 0
    }
    harness.measure("TLS", "certificate SHA-256") { certificate.sha256Fingerprint.utf8.count }
    harness.measure("TLS", "JA4X") { certificate.ja4x.utf8.count }

    let kexInit = SSHKEXInit.parse(Data(Wire.sshKEXInit))!
    harness.measure("SSH", "parse KEXINIT") { SSHKEXInit.parse(Data(Wire.sshKEXInit))?.kexAlgorithms.count ?? 0 }
    harness.measure("SSH", "HASSH") { kexInit.hassh.utf8.count }
}

// MARK: - The whole pipeline

/// Reads a capture of mixed traffic and does everything a network monitor
/// would, adding one stage at a time. A stage's cost is the difference between
/// its line and the one before.
func pipeline(
    _ harness: inout Harness, _ traffic: [CapturedPacket], _ directory: URL,
    mode: String? = nil, registry: DecoderRegistry = .standard
) throws {
    let file = CaptureFileWriter.encode(packets: traffic, linkType: .ethernet, format: .pcap)
    let output = directory.appendingPathComponent("pipeline.pcap")
    let stages = [
        "read", "+ decode", "+ checksums", "+ flow table", "+ defragment", "+ TCP and streams", "+ fingerprints",
        "+ write",
    ]
    for (last, name) in stages.enumerated() {
        if mode != nil && last != 1 && last != 5 && last != 7 { continue }
        try harness.measure(mode ?? "Pipeline, traffic mix, per packet", name, operations: traffic.count) {
            let reader = try CaptureFileReader(data: file)
            let decoder = StackDecoder(registry: registry)
            let writer = last >= 7 ? try CaptureFileWriter(url: output, linkType: .ethernet, format: .pcap) : nil
            var stack = DecodedStack()
            var inner = DecodedStack()
            var flows: [ConnectionKey: (packets: Int, bytes: Int)] = [:]
            var defragmenter = IPDefragmenter.Engine()
            var streams = StreamAssembler.Engine()
            var events: [StreamEvent] = []
            var total = 0
            try reader.forEachBorrowedPacket { view in
                total &+= view.count
                guard last >= 1 else { return }
                decoder.decode(view, into: &stack)
                if last >= 2 {
                    if stack.isNetworkChecksumValid == true { total &+= 1 }
                    if stack.isTransportChecksumValid == true { total &+= 1 }
                }
                if last >= 3, let key = stack.connectionKey {
                    flows[key, default: (0, 0)].packets += 1
                    flows[key, default: (0, 0)].bytes += view.count
                }
                if last >= 4, case .reassembled(let whole) = defragmenter.process(stack) {
                    decoder.decode(whole, into: &inner)
                    total &+= inner.layerTypes.count
                }
                if last >= 5 {
                    events.removeAll(keepingCapacity: true)
                    streams.process(stack, into: &events)
                    total &+= events.count
                }
                if last >= 6 { for event in events { total &+= fingerprint(event) } }
                if let writer { try writer.write(borrowed: view) }
            }
            try writer?.flush()
            writer?.close()
            return total &+ flows.count
        }
    }
}

func fingerprint(_ event: StreamEvent) -> Int {
    switch event {
    case .http(let http): return http.message.ja4h?.utf8.count ?? 0
    case .tls(let tls):
        switch tls.discovery {
        case .clientHello:
            return (tls.tls.clientHello?.ja3.utf8.count ?? 0) + (tls.tls.clientHello?.ja4.utf8.count ?? 0)
        case .serverHello: return tls.tls.serverHello?.ja4s.utf8.count ?? 0
        case .certificates: return tls.tls.certificates.reduce(0) { $0 + $1.sha256Fingerprint.utf8.count }
        }
    case .ssh(let ssh):
        if case .kexInit(let kexInit) = ssh.discovery { return kexInit.hassh.utf8.count }
        return 0
    }
}
