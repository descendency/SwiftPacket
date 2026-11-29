import Foundation
import SwiftPacketCore

// Shared by several test targets, so it lives here rather than in one suite.

/// IPv4/TCP packet builders (formerly statics on `TCPReassemblyTests` and
/// `TLSStreamTests`).
package enum TCPFixtures {

    /// Builds an IPv4/TCP packet (client → server: 10.0.0.1:1234 → 10.0.0.2:80,
    /// or reversed) with the given sequence number, flags, and payload.
    package static func packet(
        seq: UInt32, flags: UInt16, payload: [UInt8] = [], reverse: Bool = false
    ) -> Packet {
        let (srcIP, dstIP): ([UInt8], [UInt8]) =
            reverse ? ([10, 0, 0, 2], [10, 0, 0, 1]) : ([10, 0, 0, 1], [10, 0, 0, 2])
        let (srcPort, dstPort): (UInt16, UInt16) = reverse ? (80, 1234) : (1234, 80)

        let total = 20 + 20 + payload.count
        var ip: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF), 0, 0, 0x40, 0x00, 0x40, 0x06, 0, 0]
        ip += srcIP + dstIP

        let offsetFlags = UInt16(5) << 12 | flags
        var tcp: [UInt8] = [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF), UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8(seq >> 24), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
            0, 0, 0, 0,
            UInt8(offsetFlags >> 8), UInt8(offsetFlags & 0xFF), 0xFF, 0xFF, 0, 0, 0, 0,
        ]
        tcp += payload
        return Packet.decode(Data(ip + tcp), startingAt: .ipv4, using: .standard)
    }

    /// Splits `bytes` into TCP packets of `chunk` bytes each, on the forward
    /// direction, starting at sequence `start`.
    package static func segments(_ bytes: [UInt8], chunk: Int, start: UInt32) -> [Packet] {
        var packets: [Packet] = []
        var sequence = start
        var offset = 0
        while offset < bytes.count {
            let slice = Array(bytes[offset..<min(offset + chunk, bytes.count)])
            packets.append(packet(seq: sequence, flags: 0x10, payload: slice))
            sequence &+= UInt32(slice.count)
            offset += chunk
        }
        return packets
    }
}
