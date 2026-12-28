import Foundation
import SwiftPacketCore
import Testing

/// `DecodedStack` shares its storage between copies until one is written to.
/// None of that may show.
@Suite("Decoded stack storage")
struct DecodedStackStorageTests {
    private func packet(port: UInt16, vlan: UInt16? = nil) throws -> CapturedPacket {
        let address = IPv4Address(10, 0, 0, 1)
        var layers: [any SerializableLayer] = [
            Ethernet(destination: .zero, source: .zero, etherType: vlan == nil ? .ipv4 : .vlan)
        ]
        if let vlan { layers.append(Dot1Q(vlanID: vlan, etherType: .ipv4)) }
        layers += [
            IPv4(proto: .tcp, sourceAddress: address, destinationAddress: address),
            TCP(sourcePort: port, destinationPort: 9, flags: [.ack]),
            Payload(Data([1, 2, 3])),
        ]
        let data = try serializeLayers(layers)
        return CapturedPacket(
            data: data,
            info: CaptureInfo(timestampNanoseconds: Int64(port), captureLength: data.count, originalLength: data.count),
            linkType: .ethernet)
    }

    private let decoder = StackDecoder()

    @Test("a copy keeps its packet when the original is decoded into again")
    func copyThenDecode() throws {
        var stack = DecodedStack()
        var copies: [DecodedStack] = []
        for port in 1...5 {
            decoder.decode(try packet(port: UInt16(port), vlan: port == 3 ? 7 : nil), into: &stack)
            copies.append(stack)
        }
        #expect(copies.map { $0.tcp?.sourcePort } == [1, 2, 3, 4, 5])
        #expect(copies.map { $0.timestampNanoseconds } == [1, 2, 3, 4, 5])
        #expect(copies.map { $0.vlan?.vlanID ?? 0 } == [0, 0, 7, 0, 0])
        #expect(copies[2].layerTypes == [.ethernet, .vlan, .ipv4, .tcp, .payload])
        #expect(copies.allSatisfy { $0.isTransportChecksumValid == true })
        #expect(copies.allSatisfy { $0.isNetworkChecksumValid == true })
    }

    @Test("changing one copy leaves the other alone")
    func copyThenChange() throws {
        var stack = DecodedStack()
        decoder.decode(try packet(port: 1), into: &stack)
        var other = stack
        other.udp = UDP(sourcePort: 5, destinationPort: 6)
        other.overflow.append(Payload(Data([9])))
        #expect(stack.udp == nil && stack.overflow.isEmpty)
        #expect(other.udp?.sourcePort == 5 && other.overflow.count == 1)
        #expect(other.tcp?.sourcePort == 1 && other.layerTypes == stack.layerTypes)

        other = stack
        stack.reset()
        #expect(stack.tcp == nil && stack.layerTypes.isEmpty)
        #expect(stack.captureInfo == nil && stack.linkType == nil)
        #expect(other.tcp?.sourcePort == 1 && other.captureInfo != nil)
    }

    @Test("new stacks are empty, whatever was written to others")
    func newStacks() throws {
        var first = DecodedStack()
        first.tcp = TCP(sourcePort: 1, destinationPort: 2)
        let second = DecodedStack()
        #expect(first.tcp != nil && second.tcp == nil && second.summary.isEmpty)
        decoder.decode(try packet(port: 1), into: &first)
        #expect(DecodedStack().layerTypes.isEmpty)
    }

    @Test("slots are written through key paths and shown when printed")
    func keyPathsAndMirror() {
        var stack = DecodedStack()
        stack[keyPath: \.payload] = Payload(Data([1, 2]))
        #expect(stack.payload?.bytes.count == 2)
        #expect(Mirror(reflecting: stack).children.contains { $0.label == "payload" })
    }

    @Test("copies can be read while the original is decoded into on another thread")
    func concurrentCopies() async throws {
        let packets = try (1...200).map { try packet(port: UInt16($0)) }
        let sum = await withTaskGroup(of: Int.self) { group in
            var stack = DecodedStack()
            for packet in packets {
                decoder.decode(packet, into: &stack)
                let copy = stack
                group.addTask {
                    let port = Int(copy.tcp?.sourcePort ?? 0)
                    return copy.isTransportChecksumValid == true ? port : -1000
                }
            }
            return await group.reduce(0, +)
        }
        #expect(sum == 200 * 201 / 2)
    }
}
