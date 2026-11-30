import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Wireless decoders — random-byte robustness")
struct WirelessRobustnessTests {
    @Test("wireless decoders never trap on random bytes")
    func robustness() {
        var generator = SystemRandomNumberGenerator()
        for start in [LayerType.radiotap, .dot11] {
            for _ in 0..<300 {
                let count = Int.random(in: 0...60, using: &generator)
                var bytes = [UInt8](repeating: 0, count: count)
                for index in bytes.indices { bytes[index] = UInt8.random(in: .min ... .max, using: &generator) }
                _ = Packet.decode(Data(bytes), startingAt: start, using: .standard).summary
            }
        }
    }
}
