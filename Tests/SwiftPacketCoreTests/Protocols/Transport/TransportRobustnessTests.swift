import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IP-carried transport decoders — truncation robustness")
struct TransportRobustnessTests: RawIPv4Building {
    @Test("truncated transport headers throw cleanly, never trap")
    func robustness() {
        let protos: [UInt8] = [2, 50, 51, 132, 136, 112]
        for proto in protos {
            for length in 0...6 {
                let payload = [UInt8](repeating: 0xFF, count: length)
                let packet = Self.decode(proto: proto, payload)
                _ = packet.summary
            }
        }
        // Fuzz the standalone app decoders directly.
        var generator = SystemRandomNumberGenerator()
        let decoders: [any LayerDecoder] = [
            DHCPv4Decoder(), DHCPv6Decoder(), NTPDecoder(), IGMPDecoder(), SCTPDecoder(),
        ]
        for decoder in decoders {
            for _ in 0..<200 {
                let count = Int.random(in: 0...300, using: &generator)
                var bytes = [UInt8](repeating: 0, count: count)
                for index in bytes.indices {
                    bytes[index] = UInt8.random(in: .min ... .max, using: &generator)
                }
                _ = try? decoder.decode(Data(bytes))
            }
        }
    }
}
