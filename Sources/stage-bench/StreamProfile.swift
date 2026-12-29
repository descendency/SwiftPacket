import Foundation
import SwiftPacket

// swift run -c release stage-bench --streams --json streams.json
// Decode outside timing. Keep the default borrowed retention policy, even
// though these stacks own their bytes, to model the capture callback.
func streamProfile(_ harness: inout Harness) {
    let decoder = StackDecoder()
    let input = Traffic.frames(count: 20_000).map { packet in
        var stack = DecodedStack()
        decoder.decode(packet, into: &stack)
        return stack
    }
    let count = input.count
    var tcp = TCPReassembler.Engine()
    var streams = StreamAssembler.Engine()
    var headers = StreamAssembler.Engine(configuration: .init(http: .init(maximumBodyBytes: 0)))
    var deliveries: [TCPSegmentDelivery] = []
    var events: [StreamEvent] = []
    var limited: [StreamEvent] = []
    var http = 0, tls = 0, ssh = 0, bytes = 0, body = 0, chunks = 0
    for stack in input {
        deliveries.removeAll(keepingCapacity: true)
        events.removeAll(keepingCapacity: true)
        limited.removeAll(keepingCapacity: true)
        tcp.process(stack, into: &deliveries)
        streams.process(stack, into: &events)
        headers.process(stack, into: &limited)
        precondition(events.count == limited.count)
        for delivery in deliveries where !delivery.data.isEmpty {
            chunks += 1
            bytes += delivery.data.count
        }
        for (event, other) in zip(events, limited) {
            precondition(event.stream == other.stream)
            switch (event, other) {
            case let (.http(full), .http(head)):
                precondition(full.bodyBytesObserved == head.bodyBytesObserved && head.body.isEmpty)
                body += full.body.count
                http += 1
            case (.tls, .tls): tls += 1
            case (.ssh, .ssh): ssh += 1
            default: preconditionFailure("Event type changed")
            }
        }
    }
    print("Frames \(count), TCP \(input.filter { $0.tcp != nil }.count), chunks \(chunks), bytes \(bytes)")
    print("HTTP \(http), retained body bytes \(body), TLS \(tls), SSH \(ssh)")
    func transport(_ name: String, _ frames: [DecodedStack], owned: Bool = false) {
        harness.measure("Transport", name, operations: frames.count) {
            var engine = TCPReassembler.Engine()
            var out: [TCPSegmentDelivery] = []
            var total = 0
            for frame in frames {
                out.removeAll(keepingCapacity: true)
                engine.process(frame, ownership: owned ? .owned : .borrowed, into: &out)
                total &+= out.count
            }
            return total
        }
    }
    transport("Mixed", input)
    let names = ["None", "HTTP", "TLS", "HTTP TLS", "SSH", "HTTP SSH", "TLS SSH", "All"]
    for mask in 0...8 {
        let config = StreamAssembler.Configuration(
            http: mask == 8 ? .init(maximumBodyBytes: 0) : (mask & 1 == 0 ? nil : .init()),
            tls: mask == 8 || mask & 2 != 0 ? .init() : nil,
            ssh: mask == 8 || mask & 4 != 0 ? .init() : nil)
        harness.measure("Composite", mask == 8 ? "No body" : names[mask], operations: count) {
            var engine = StreamAssembler.Engine(configuration: config)
            var out: [StreamEvent] = []
            var total = 0
            for frame in input {
                out.removeAll(keepingCapacity: true)
                engine.process(frame, into: &out)
                total &+= out.count
            }
            return total
        }
    }
    harness.measure("Composite", "Returned arrays", operations: count) {
        var engine = StreamAssembler.Engine()
        return input.reduce(0) { $0 &+ engine.process($1).count }
    }
    func segments(_ size: Int) -> [DecodedStack] {
        let payload = [UInt8](repeating: 42, count: size)
        return (0..<200).map { i in
            let segment = Wire.tcp(443, 40_000, seq: UInt32(1000 + i * size), flags: 0x10, payload)
            var stack = DecodedStack()
            decoder.decode(Data(Wire.ip(.server, .client, 6, segment)), startingAt: .ethernet, into: &stack)
            return stack
        }
    }
    transport("ACK only", segments(0))
    var frames = segments(1428)
    transport("Ordered", frames)
    for i in stride(from: 1, to: frames.count - 1, by: 2) { frames.swapAt(i, i + 1) }
    transport("Reordered borrowed", frames)
    transport("Reordered owned", frames, owned: true)
    bannerProfile(&harness)
}

// Compare positive identification with the work spent ruling out other
// protocols. These fixtures are independent of the mixed replay.
private func bannerProfile(_ harness: inout Harness) {
    var random = Random(state: 13)
    let response = Wire.httpResponse(body: 5000)
    let fixtures: [(String, [UInt8])] = [
        ("SSH banner", Wire.sshBanner + Wire.sshKEXInit),
        ("TLS hello", Wire.record(22, Wire.clientHello(&random, "www.example.com"))),
        ("HTTP request", Wire.httpRequest("/index.html", "www.example.com")),
        ("HTTP 1428", Array(response.prefix(1428))),
        ("HTTP 2856", Array(response.prefix(2856))),
        ("HTTP 4284", Array(response.prefix(4284))),
    ]
    for (name, bytes) in fixtures {
        let data = Data(bytes)
        harness.measure("SSH identification", name) {
            SSHIdentification.parse(data)?.bytesConsumed ?? 0
        }
    }
}
