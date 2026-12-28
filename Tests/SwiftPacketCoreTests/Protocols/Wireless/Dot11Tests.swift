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

    /// LLC/SNAP carrying an IPv4 header.
    private static let llcIPv4 = hexBytes("aaaa03 000000 0800") + Data(ProtocolFixtures.ipv4Header)

    /// A to-DS data frame; `middle` follows address 3.
    private static func dataFrame(_ frameControl: String, _ middle: String, _ payload: Data) -> Packet {
        let header = hexBytes(frameControl + "0000 111111111111 222222222222 333333333333" + middle)
        return Packet.decode(header + payload, startingAt: .dot11, using: .standard)
    }

    @Test("the HT Control field belongs to the header of QoS data and management frames")
    func htControl() throws {
        let data = Self.dataFrame("8881", "0000 0000 deadbeef", Self.llcIPv4)
        #expect(data.summary.hasPrefix("802.11 | LLC | IPv4"))
        #expect(data.layer(Dot11.self)?.layerContents.count == 30)
        // In a data frame without QoS the bit means strict ordering.
        #expect(Self.dataFrame("0881", "0000", Self.llcIPv4).summary.hasPrefix("802.11 | LLC | IPv4"))

        let probe = hexBytes("4080 0000 ffffffffffff 222222222222 ffffffffffff 0000 deadbeef 00026869")
        let management = try #require(try Dot11Decoder().decode(probe).layer as? Dot11)
        #expect(management.ssid == "hi")
    }

    @Test("aggregates and later fragments do not go to the LLC decoder")
    func payloadsWithoutLLC() {
        let subframe = hexBytes("333333333333 222222222222 001c") + Self.llcIPv4
        #expect(Self.dataFrame("8801", "0000 8000", subframe).summary == "802.11 | Payload")
        #expect(Self.dataFrame("0801", "1100", Data([1, 2, 3, 4])).summary == "802.11 | Payload")
        #expect(Self.dataFrame("0805", "1000", Self.llcIPv4).summary.hasPrefix("802.11 | LLC | IPv4"))
    }

    @Test("Trigger, beamforming poll and NDP announcement frames have a transmitter", arguments: ["24", "44", "54"])
    func controlFrameTransmitter(frameControl: String) throws {
        let frame = hexBytes(frameControl + "00 0000 111111111111 222222222222 00")
        let dot11 = try #require(try Dot11Decoder().decode(frame).layer as? Dot11)
        #expect(dot11.address2 == MACAddress(0x22, 0x22, 0x22, 0x22, 0x22, 0x22))
        #expect(dot11.payload.count == 1)
    }
}
