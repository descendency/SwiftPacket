import Foundation
import SwiftPacket

/// Keep correctness checks outside all timed loops. Compare packet-by-packet,
/// including event order, discovery, recovered bytes and fingerprints.
func selectionProfile(
    _ harness: inout Harness, traffic: [CapturedPacket],
    modes: [(String, DecoderRegistry.ApplicationDecoding)]
) throws {
    let file = CaptureFileWriter.encode(packets: traffic, linkType: .ethernet, format: .pcap)
    var reference: [String]?
    for (label, decoder) in modes.map({ ($0.0, Optional(StackDecoder(registry: .standard.selectingApplications($0.1)))) })
        + [("Direct capture", nil)]
    {
        var output: [String] = []
        var counts = [0, 0, 0]
        func replay(check: Bool) throws -> Int {
            let reader = try CaptureFileReader(data: file)
            var streams = StreamAssembler.Engine()
            var stack = DecodedStack()
            var events: [StreamEvent] = []
            var total = 0
            var index = 0
            reader.forEachBorrowedPacket { view in
                events.removeAll(keepingCapacity: true)
                if let decoder {
                    decoder.decode(view, into: &stack)
                    streams.process(stack, into: &events)
                } else {
                    streams.process(view, into: &events)
                }
                total += events.count
                if check {
                    for event in events {
                        switch event {
                        case .http: counts[0] += 1
                        case .tls: counts[1] += 1
                        case .ssh: counts[2] += 1
                        }
                        output.append("\(index) \(streamSignature(event))")
                    }
                }
                index += 1
            }
            return total
        }
        let count = try replay(check: true)
        if let reference { precondition(output == reference, "Stream events changed for \(label)") }
        else { reference = output }
        print("\(label) · HTTP \(counts[0]), TLS \(counts[1]), SSH \(counts[2])")
        try harness.measure("Decode and assemble", label, operations: traffic.count) {
            let actual = try replay(check: false)
            precondition(actual == count)
            return actual
        }
    }
}

func streamSignature(_ event: StreamEvent) -> String {
    let key = String(describing: event.stream)
    switch event {
    case .tls(let e):
        let hello = e.tls.clientHello
        let chain = e.tls.certificates.map(\.sha256Fingerprint)
        return "\(key) TLS \(e.discovery) \(hello?.ja3 ?? "") \(hello?.ja4 ?? "") "
            + "\(e.tls.serverHello?.ja4s ?? "") \(chain) \(e.tls.layerContents.base64EncodedString())"
    case .http(let e):
        return "\(key) HTTP \(e.message.ja4h ?? "") \(e.bodyBytesObserved) \(e.body.base64EncodedString())"
    case .ssh(let e):
        return "\(key) SSH \(e.discovery)"
    }
}
