import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("802.11")
struct Dot11Tests: DocumentationAddresses {
    @Test("802.11 management frames carry three addresses but no LLC payload")
    func managementFrame() throws {
        // Beacon (type 0, subtype 8).
        var dot11: [UInt8] = [0x80, 0x00, 0x00, 0x00]
        dot11 += [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]  // addr1 broadcast
        dot11 += [0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]  // addr2
        dot11 += [0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]  // addr3 (BSSID)
        dot11 += [0x00, 0x00]  // sequence control
        dot11 += [0xDE, 0xAD]  // beacon body (opaque)

        let result = try Dot11Decoder().decode(Data(dot11))
        let frame = try #require(result.layer as? Dot11)
        #expect(frame.isManagement)
        #expect(frame.address1?.description == "ff:ff:ff:ff:ff:ff")
        #expect(frame.bssid?.description == "bb:bb:bb:bb:bb:bb")
    }

    @Test("802.11 WDS 4-address QoS Data frame parses address4 and qosControl")
    func dot11WDSQoS() throws {
        let dot11 = Dot11(
            frameType: 2,
            subtype: 8,
            toDS: true,
            fromDS: true,
            durationID: 44,
            address1: Self.macA,
            address2: Self.macB,
            address3: Self.macA,
            sequenceControl: 0x0040,
            address4: Self.macB,
            qosControl: 0x0005)
        let wire = try serializeLayers([dot11, Payload(Data([0xDE, 0xAD]))])
        let decoded = try #require(
            Packet.decode(wire, startingAt: .dot11, using: .standard).layer(Dot11.self))
        #expect(decoded.frameType == 2)  // data
        #expect(decoded.subtypeName == "QoSData")
        #expect(decoded.toDS && decoded.fromDS)
        #expect(decoded.address4 == Self.macB)
        #expect(decoded.qosControl == 0x0005)
        #expect(decoded.bssid == nil)
    }
}
