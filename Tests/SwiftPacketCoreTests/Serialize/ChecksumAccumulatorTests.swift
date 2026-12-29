import Foundation
import Testing

@testable import SwiftPacketCore

/// Check the streaming and vectorized paths
/// against a plain RFC 1071 reference (16-bit words, 64-bit sum, no wrap).
@Suite("Checksum accumulator")
struct ChecksumAccumulatorTests {
    static func reference(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt64 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt64(bytes[index]) << 8 | UInt64(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt64(bytes[index]) << 8 }
        while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// Deterministic pseudo-random bytes (SplitMix64).
    static func bytes(count: Int, seed: UInt64) -> [UInt8] {
        var state = seed
        return (0..<count).map { _ in
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return UInt8(truncatingIfNeeded: z ^ (z >> 31))
        }
    }

    @Test("matches the reference for every length 0…300")
    func matchesReference() {
        for length in 0...300 {
            let input = Self.bytes(count: length, seed: UInt64(length))
            #expect(internetChecksum(Data(input)) == Self.reference(input), "length \(length)")
        }
    }

    @Test("all-0xFF input (maximal carries) matches the reference")
    func maximalCarries() {
        for length in [31, 32, 33, 64, 1500, 9000] {
            let input = [UInt8](repeating: 0xFF, count: length)
            #expect(internetChecksum(Data(input)) == Self.reference(input), "length \(length)")
        }
    }

    @Test("streaming across odd split points equals one-shot")
    func streamingSplits() {
        let input = Self.bytes(count: 257, seed: 42)
        let expected = Self.reference(input)
        for first in [0, 1, 3, 7, 8, 31, 33, 100, 255, 257] {
            for second in [first, min(first + 1, 257), min(first + 17, 257), 257] where second >= first {
                var accumulator = InternetChecksumAccumulator()
                accumulator.update(Array(input[0..<first]))
                accumulator.update(uint16: 0)  // a zero word changes nothing, even mid-pair
                accumulator.update(Array(input[first..<second]))
                accumulator.update(Array(input[second...]))
                #expect(accumulator.finalize() == expected, "splits \(first), \(second)")
            }
        }
    }

    @Test("inputs past 128 KiB no longer wrap the sum")
    func largeInput() {
        // A 32-bit sum of 16-bit words overflows after ~65 537 all-0xFFFF
        // words; 256 KiB of 0xFF is well past that.
        let input = [UInt8](repeating: 0xFF, count: 256 * 1024)
        #expect(internetChecksum(Data(input)) == Self.reference(input))
        let mixed = Self.bytes(count: 300_001, seed: 7)
        #expect(internetChecksum(Data(mixed)) == Self.reference(mixed))
    }

    @Test("Vector blocks agree with a byte-wise sum for every alignment and tail")
    func vectorBoundaries() {
        let input = Self.bytes(count: 1600, seed: 719)
        input.withUnsafeBytes { raw in
            for offset in 0..<16 {
                for length in 63...191 {
                    let range = offset..<(offset + length)
                    var sum = InternetChecksumAccumulator()
                    sum.update(UnsafeRawBufferPointer(rebasing: raw[range]))
                    #expect(sum.finalize() == Self.reference(Array(input[range])))
                }
            }
        }
    }

    @Test("Horizontal reductions preserve carries across large, oddly split chunks")
    func chunkBoundaries() {
        for source in [Self.bytes(count: 131_139, seed: 43), [UInt8](repeating: 255, count: 131_139)] {
            for count in [65_535, 65_536, 65_537, 131_071, 131_072, 131_139] {
                let bytes = Data(source.prefix(count))
                let expected = Self.reference(Array(bytes))
                for split in [0, 1, 63, 64, 65, 65_533, 65_535] {
                    var sum = InternetChecksumAccumulator()
                    sum.update(bytes.prefix(split))
                    sum.update(bytes.dropFirst(split))
                    #expect(sum.finalize() == expected, "length \(count), split \(split)")
                }
            }
        }
    }

    @Test("IPv6 pseudo-header from address halves matches the byte form")
    func ipv6PseudoHeader() {
        let source = IPv6Address(high: 0x2001_0DB8_0000_0001, low: 0x0000_0000_0000_00FF)
        let destination = IPv6Address(high: 0xFE80_0000_0000_0000, low: 0x0211_22FF_FE33_4455)
        var fast = InternetChecksumAccumulator()
        fast.update([0xAB])  // leave a pending odd byte to exercise the slow path too
        fast.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 6, transportLength: 1234)
        var bytes: [UInt8] = [0xAB] + source.bytes + destination.bytes
        bytes += [0x00, 0x00, 0x04, 0xD2, 0x00, 0x00, 0x00, 0x06]
        #expect(fast.finalize() == Self.reference(bytes))
    }

    @Test("SerializeBuffer prepends and appends across headroom growth")
    func serializeBufferGrowth() {
        var buffer = SerializeBuffer()
        var expected: [UInt8] = []
        for round in 0..<40 {
            let chunk = Self.bytes(count: 1 + round * 7, seed: UInt64(round))
            if round % 5 == 4 {
                buffer.append(Data(chunk))
                expected += chunk
            } else {
                buffer.prepend(Data(chunk))
                expected = chunk + expected
            }
            #expect(buffer.count == expected.count)
        }
        #expect(buffer.bytes == Data(expected))
        #expect(buffer.bytes.startIndex == 0)
    }

    @Test("serialized TCP and UDP checksums verify on decode")
    func serializedChecksumsVerify() throws {
        let payload = Payload(Data(Self.bytes(count: 1401, seed: 9)))  // odd length
        for transport in ["tcp", "udp"] {
            let layers: [any SerializableLayer] = [
                Ethernet(destination: .broadcast, source: .zero, etherType: .ipv6),
                IPv6(
                    nextHeader: transport == "tcp" ? .tcp : .udp, hopLimit: 64,
                    sourceAddress: IPv6Address(high: 0x2001_0DB8 << 32, low: 1),
                    destinationAddress: IPv6Address(high: 0x2001_0DB8 << 32, low: 2)),
                transport == "tcp"
                    ? TCP(sourcePort: 1, destinationPort: 2, ack: true) as any SerializableLayer
                    : UDP(sourcePort: 1, destinationPort: 2),
                payload,
            ]
            let wire = try serializeLayers(layers)
            var stack = DecodedStack()
            StackDecoder().decode(wire, startingAt: .ethernet, into: &stack)
            #expect(stack.isTransportChecksumValid == true, "\(transport)")
        }
    }
}
