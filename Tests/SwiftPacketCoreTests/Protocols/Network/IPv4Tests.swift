import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("IPv4")
struct IPv4Tests {
    @Test("IPv4 header fields and payload clamping")
    func ipv4() throws {
        let result = try IPv4Decoder().decode(Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader))
        let ip = try #require(result.layer as? IPv4)
        #expect(ip.version == 4)
        #expect(ip.headerLength == 20)
        #expect(ip.proto == .udp)
        #expect(ip.sourceAddress.description == "192.0.2.1")
        #expect(ip.destinationAddress.description == "192.0.2.2")
        #expect(ip.ttl == 64)
    }

    @Test("header fields too small for the data throw instead of wrapping")
    func oversizeFields() throws {
        func header(options: Data = Data()) -> IPv4 {
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1),
                 destinationAddress: IPv4Address(10, 0, 0, 2), options: options)
        }
        #expect(throws: SerializationError.valueTooLarge(.ipv4, field: "total length")) {
            try serializeLayers([header(), Payload(Data(count: 65_516))])
        }
        #expect(try serializeLayers([header(), Payload(Data(count: 65_515))]).count == 65_535)
        #expect(throws: SerializationError.valueTooLarge(.ipv4, field: "header length")) {
            try serializeLayers([header(options: Data(repeating: 1, count: 44))])
        }
        #expect(try serializeLayers([header(options: Data(repeating: 1, count: 40))]).count == 60)
    }
}
