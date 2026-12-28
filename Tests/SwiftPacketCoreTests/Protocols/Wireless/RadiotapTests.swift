import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Radiotap")
struct RadiotapTests: DocumentationAddresses {
    @Test("a radiotap header routes to an 802.11 data frame carrying LLC/IP")
    func radiotapToData() {
        // Radiotap: version 0, pad, length 8, present = Channel(bit3) only.
        // Wait — keep it minimal: present bitmap with no fields, length 8.
        let radiotap: [UInt8] = [0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]

        // 802.11 QoS data frame (type 2, subtype 8), from-DS.
        var dot11: [UInt8] = [0x88, 0x02, 0x00, 0x00]  // frame control + duration
        dot11 += [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]  // addr1 (dest)
        dot11 += [0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]  // addr2 (BSSID)
        dot11 += [0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC]  // addr3 (source)
        dot11 += [0x00, 0x00]  // sequence control
        dot11 += [0x00, 0x00]  // QoS control
        // LLC/SNAP → IPv4 → the standard UDP/DNS stack.
        let snap: [UInt8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]
        let ipStack = ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery

        let packet = Packet.decode(
            Data(radiotap + dot11 + snap + ipStack), startingAt: .radiotap, using: .standard)
        #expect(packet.summary == "Radiotap | 802.11 | LLC | IPv4 | UDP | DNS")

        let wifi = packet.layer(Dot11.self)
        #expect(wifi?.isData == true)
        #expect(wifi?.typeName == "Data")
        #expect(wifi?.address1?.description == "aa:aa:aa:aa:aa:aa")
        // from-DS frame: address2 is the BSSID per IEEE 802.11.
        #expect(wifi?.bssid?.description == "bb:bb:bb:bb:bb:bb")
        #expect(packet.layer(DNS.self)?.questions.first?.name == "example.com")
    }

    @Test("radiotap decodes channel frequency and antenna signal when present")
    func radiotapFields() throws {
        // present = Flags(1) | Rate(2) | Channel(3) | Antenna signal(5) = 0x2E.
        // Header length: 8 (fixed) + 1 (Flags) + 1 (Rate) + 4 (Channel) + 1 (Signal) = 15 (0x0F).
        var bytes: [UInt8] = [0x00, 0x00, 0x0F, 0x00, 0x2E, 0x00, 0x00, 0x00]
        bytes += [0x10]  // Flags (1 byte)
        bytes += [0x02]  // Rate (1 byte)
        bytes += [0x6C, 0x09, 0x00, 0x00]  // Channel: freq 2412 MHz (0x096C), flags
        bytes += [0xD5]  // Antenna signal: -43 dBm
        bytes += [0x00, 0x00]  // a scrap of payload so it chains

        let result = try RadiotapDecoder().decode(Data(bytes))
        let radiotap = try #require(result.layer as? Radiotap)
        #expect(radiotap.headerLength == 15)
        #expect(radiotap.channelFrequency == 2412)
        #expect(radiotap.antennaSignal == -43)
    }

    @Test("Radiotap parses bitfields 0–19 with proper alignment and 802.11 decodes Beacon IEs")
    func radiotapAndDot11Beacon() throws {
        // Presence mask: bits 0 (TSFT), 1 (Flags), 2 (Rate), 3 (Channel), 4 (FHSS),
        // 5 (AntSignal), 6 (AntNoise), 7 (LockQual), 8 (TXAtten), 9 (dBTXAtten),
        // 10 (TXPower), 11 (Antenna), 12 (dBAntSignal), 13 (dBAntNoise), 14 (RXFlags), 19 (MCS)
        // Built from a bit list rather than one long `|` chain: Swift 6.0/6.1
        // give up type-checking the 16-operand literal expression.
        let presentBits: [UInt32] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 19]
        let present: UInt32 = presentBits.reduce(0) { $0 | (1 << $1) }

        var rt: [UInt8] = [
            0, 0,  // version, pad
            0, 0,  // header length placeholder
            UInt8(present & 0xFF), UInt8((present >> 8) & 0xFF),
            UInt8((present >> 16) & 0xFF), UInt8((present >> 24) & 0xFF),
        ]
        // offset 8: TSFT (8-byte aligned, u64 LE) = 0x0102030405060708
        rt += [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        // offset 16: Flags = 0x10 (FCS at end)
        rt += [0x10]
        // offset 17: Rate = 108 (54.0 Mbps)
        rt += [108]
        // offset 18: Channel (2-byte aligned): freq=5180 (0x143C), flags=0x0140
        rt += [0x3C, 0x14, 0x40, 0x01]
        // offset 22: FHSS (2 bytes): hopSet=1, hopPattern=2
        rt += [0x01, 0x02]
        // offset 24: AntSignal = -45 dBm
        rt += [UInt8(bitPattern: Int8(-45))]
        // offset 25: AntNoise = -92 dBm
        rt += [UInt8(bitPattern: Int8(-92))]
        // offset 26: LockQuality (2-byte aligned) = 77
        rt += [77, 0]
        // offset 28: TXAttenuation (2-byte aligned) = 3
        rt += [3, 0]
        // offset 30: dBTXAttenuation (2-byte aligned) = 6
        rt += [6, 0]
        // offset 32: TXPower (Int8) = 20
        rt += [20]
        // offset 33: Antenna = 1
        rt += [1]
        // offset 34: dBAntSignal = 47
        rt += [47]
        // offset 35: dBAntNoise = 4
        rt += [4]
        // offset 36: RXFlags (2-byte aligned) = 0x0002
        rt += [0x02, 0x00]
        // offset 38: MCS (3 bytes: known=0x07, flags=0x05, index=9)
        rt += [0x07, 0x05, 9]
        // Patch total Radiotap header length (41)
        rt[2] = UInt8(rt.count & 0xFF)
        rt[3] = UInt8(rt.count >> 8)

        // 802.11 Beacon frame: type=0 (management), subtype=8 (beacon) -> FC byte0 = 0x80, byte1 = 0x00
        var beacon: [UInt8] = [
            0x80, 0x00,  // frame control
            0x00, 0x00,  // duration
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,  // addr1 (broadcast)
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // addr2 (TA)
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,  // addr3 (BSSID)
            0x52, 0x01,  // seq control: frag=2, seq=0x015 = 21
        ]
        // 12-byte Beacon fixed parameters (timestamp 8 + interval 2 + capability 2)
        beacon += [UInt8](repeating: 0, count: 12)
        // IE 0: SSID = "SwiftWiFi"
        let ssidBytes = Array("SwiftWiFi".utf8)
        beacon += [0, UInt8(ssidBytes.count)] + ssidBytes
        // IE 1: Supported Rates
        beacon += [1, 2, 0x82, 0x84]
        beacon += [0xDE, 0xAD, 0xBE, 0xEF]  // FCS, as the radiotap flags say

        let packet = Packet.decode(Data(rt + beacon), startingAt: .radiotap, using: .standard)
        let tap = try #require(packet.layer(Radiotap.self))
        #expect(tap.tsft == 0x0102_0304_0506_0708)
        #expect(tap.hasFCS == true)
        #expect(tap.rate == 108)
        #expect(tap.rateMbps == 54.0)
        #expect(tap.channelFrequency == 5180)
        #expect(tap.channelFlags == 0x0140)
        #expect(tap.fhss == 0x0201)
        #expect(tap.antennaSignal == -45)
        #expect(tap.antennaNoise == -92)
        #expect(tap.lockQuality == 77)
        #expect(tap.txAttenuation == 3)
        #expect(tap.dbTXAttenuation == 6)
        #expect(tap.txPower == 20)
        #expect(tap.antenna == 1)
        #expect(tap.dbAntennaSignal == 47)
        #expect(tap.dbAntennaNoise == 4)
        #expect(tap.rxFlags == 0x0002)
        #expect(tap.mcs == RadiotapMCS(known: 0x07, flags: 0x05, index: 9))

        let dot11 = try #require(packet.layer(Dot11.self))
        #expect(dot11.frameType == 0)  // management
        #expect(dot11.subtype == 8)
        #expect(dot11.subtypeName == "Beacon")
        #expect(dot11.sequenceNumber == 21)
        #expect(dot11.fragmentNumber == 2)
        #expect(dot11.ssid == "SwiftWiFi")
        #expect(dot11.managementElements.count == 2)
        #expect(dot11.managementElements[1].id == 1)
        #expect(dot11.bssid == Self.macA)
    }

    @Test("Radiotap extended presence + TSFT alignment + 2-byte FHSS, and 802.11 protected/BSSID")
    func wirelessFixes() throws {
        // Extended presence: bit 31 (ext) | bit 0 (TSFT) | bit 3 (Channel) | bit 4 (FHSS) | bit 5 (Signal)
        // Layout: 8 (fixed) + 4 (ext word) = 12 -> align(8) = 16 -> +8 TSFT = 24
        // -> Channel (4B) at 24..28 -> FHSS (2B) at 28..30 -> Signal (1B) at 30 -> total headerLen = 31.
        let present: UInt32 = 0x8000_0039
        var rt: [UInt8] = [
            0, 0, 31, 0,
            UInt8(present & 0xFF), UInt8((present >> 8) & 0xFF),
            UInt8((present >> 16) & 0xFF), UInt8(present >> 24),
            0, 0, 0, 0,  // 1 extended presence word (offset now 12)
            0, 0, 0, 0,  // 4-byte alignment padding before TSFT (offset now 16)
        ]
        rt += [UInt8](repeating: 0x11, count: 8)  // TSFT (offset 16..24)
        rt += [0x6C, 0x09, 0x00, 0x00]  // Channel 2412 MHz (offset 24..28)
        rt += [0x01, 0x02]  // 2-byte FHSS (offset 28..30)
        rt += [0xCE]  // Antenna signal: -50 dBm (offset 30)

        let decoded = try RadiotapDecoder().decode(Data(rt)).layer as! Radiotap
        #expect(decoded.channelFrequency == 2412)
        #expect(decoded.antennaSignal == -50)

        // Protected 802.11 data frame (toDS=1, isProtected=1): BSSID is address1, next is .payload (not .llc).
        var dot11: [UInt8] = [0x08, 0x41, 0x00, 0x00]  // type=2, toDS=1, protected=1
        dot11 += [0x11, 0x11, 0x11, 0x11, 0x11, 0x11]  // addr1 (BSSID)
        dot11 += [0x22, 0x22, 0x22, 0x22, 0x22, 0x22]  // addr2 (SA)
        dot11 += [0x33, 0x33, 0x33, 0x33, 0x33, 0x33]  // addr3 (DA)
        dot11 += [0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]  // seq + encrypted payload
        let pkt = Packet.decode(Data(dot11), startingAt: .dot11, using: .standard)
        #expect(pkt.summary == "802.11 | Payload")
        #expect(pkt.layer(Dot11.self)?.bssid?.description == "11:11:11:11:11:11")
    }

    @Test("the 802.11 layer does not see the frame check sequence")
    func frameCheckSequence() throws {
        // A probe request with one element, and an FCS that reads as an SSID "AB".
        let probe = hexBytes("4000 0000 ffffffffffff 222222222222 ffffffffffff 0000 010182")
        let wire = hexBytes("0000 0900 02000000 10") + probe + hexBytes("00024142")
        let packet = Packet.decode(wire, startingAt: .radiotap, using: .standard)
        let dot11 = try #require(packet.layer(Dot11.self))
        #expect(dot11.managementElements.map(\.id) == [1])
        #expect(packet.layer(Radiotap.self)?.payload.count == probe.count + 4)
        #expect(try packet.serializedData() == wire)

        var stack = DecodedStack()
        StackDecoder(registry: .standard).decode(wire, startingAt: .radiotap, into: &stack)
        #expect(stack.decodeFailure == nil)
    }

    @Test("padding between the 802.11 header and its payload is skipped")
    func dataPadding() throws {
        let addresses = "0000 111111111111 222222222222 333333333333 0000"
        let ip = hexBytes("aaaa03 000000 0800") + Data(ProtocolFixtures.ipv4Header)
        let asCaptured = SerializeOptions(fixLengths: false, computeChecksums: false)
        // A 26-byte QoS header needs two bytes, a 24-byte one none.
        for header in ["8801" + addresses + "0000 0000", "0801" + addresses] {
            let wire = hexBytes("0000 0900 02000000 20" + header) + ip
            let packet = Packet.decode(wire, startingAt: .radiotap, using: .standard)
            #expect(packet.summary.hasPrefix("Radiotap | 802.11 | LLC | IPv4"))
            #expect(packet.layer(Dot11.self)?.layerType == .dot11)
            #expect(try packet.serializedData(options: asCaptured) == wire)
        }
    }

    @Test("a crafted header reports its serialized length")
    func craftedHeaderLength() throws {
        let headers = [
            Radiotap(), Radiotap(flags: 0), Radiotap(rate: 2, channelFrequency: 2412),
            Radiotap(flags: 0, rate: 2, channelFrequency: 2412, antennaSignal: -40),
        ]
        for header in headers {
            #expect(try serializeLayers([header]).count == header.headerLength)
        }
    }
}
