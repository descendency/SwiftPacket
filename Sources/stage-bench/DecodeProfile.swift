import Foundation
import SwiftPacket

/// Classify outside the timed loop. Replay both the original interleaving
/// and each group with a warmed stack, without retaining any decoded layers.
func decodeProfile(_ harness: inout Harness) {
    let frames = Traffic.frames(count: 20_000)
    let decoder = StackDecoder()
    var stack = DecodedStack()
    var groups: [String: [CapturedPacket]] = [:]
    for frame in frames {
        decoder.decode(frame, into: &stack)
        var name = stack.layerTypes.last?.name ?? "Empty"
        if let tls = stack.layer(TLS.self) {
            if tls.clientHello != nil { name = "TLS client" }
            else if tls.serverHello != nil { name = "TLS server" }
            else { name = "TLS other" }
        } else if let dns = stack.layer(DNS.self) {
            name = dns.isResponse ? "DNS response" : "DNS query"
        } else if name == LayerType.payload.name {
            if stack.tcp != nil { name = "TCP payload" }
            if stack.udp != nil { name = "UDP payload" }
        }
        groups[name, default: []].append(frame)
    }
    func measure(_ name: String, _ packets: [CapturedPacket]) {
        harness.measure("Decode mix", "\(name) (\(packets.count))", operations: packets.count) {
            var count = 0
            for packet in packets {
                decoder.decode(packet, into: &stack)
                count &+= stack.layerTypes.count
            }
            return count
        }
    }
    measure("All", frames)
    for key in groups.keys.sorted() {
        if let packets = groups[key] { measure(key, packets) }
    }
}
