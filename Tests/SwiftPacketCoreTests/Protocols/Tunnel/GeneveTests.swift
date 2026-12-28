import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Geneve")
struct GeneveTests: DocumentationAddresses {
    @Test("Geneve over UDP 6081 decodes options and inner Ethernet stack")
    func geneveRoundTrip() throws {
        let outerIP = IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let outerUDP = UDP(sourcePort: 54321, destinationPort: 6081)
        let geneve = Geneve(
            isOAM: false,
            hasCriticalOption: true,
            protocolType: .transparentEthernetBridging,
            vni: 0x012345,
            options: [GeneveOption(optionClass: 0x0107, type: 0x81, value: Data([1, 2, 3, 4]))])
        let innerEth = Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4)
        let innerIP = IPv4(
            proto: .udp,
            sourceAddress: IPv4Address(10, 0, 0, 1),
            destinationAddress: IPv4Address(10, 0, 0, 2))
        let innerUDP = UDP(sourcePort: 1000, destinationPort: 2000)

        let wire = try serializeLayers(
            [outerIP, outerUDP, geneve, innerEth, innerIP, innerUDP, Payload(Data("ok".utf8))],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let g = try #require(packet.layer(Geneve.self))
        #expect(g.version == 0)
        #expect(g.hasCriticalOption == true)
        #expect(g.vni == 0x012345)
        #expect(g.options.count == 1)
        #expect(g.options[0].optionClass == 0x0107)
        #expect(g.options[0].isCritical == true)
        #expect(g.options[0].value == Data([1, 2, 3, 4]))
        #expect(packet.layers(ofType: IPv4.self).count == 2)
        #expect(packet.lastLayer(UDP.self)?.destinationPort == 2000)
    }

    @Test("options too long for their length fields throw instead of being mislabeled")
    func oversizeOptions() throws {
        func wire(optionBytes: [Int]) throws -> Data {
            let options = optionBytes.map { GeneveOption(optionClass: 1, type: 1, value: Data(count: $0)) }
            return try serializeLayers([Geneve(vni: 1, options: options)])
        }
        #expect(throws: SerializationError.valueTooLarge(.geneve, field: "option length")) {
            try wire(optionBytes: [128])
        }
        #expect(throws: SerializationError.valueTooLarge(.geneve, field: "options length")) {
            try wire(optionBytes: [124, 124])
        }
        #expect(try wire(optionBytes: [124, 120]).count == 8 + 252)
    }
}
