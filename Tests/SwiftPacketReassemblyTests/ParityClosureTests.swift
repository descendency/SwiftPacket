import Foundation
import Testing

@testable import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

@Suite("GoPacket parity closure — decoders, serialization, pcapng, reassembly, bytediff")
struct ParityClosureTests {

    // MARK: - Helpers

    private static let macA = MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])!
    private static let macB = MACAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])!
    private static let ipA = IPv4Address(192, 0, 2, 10)
    private static let ipB = IPv4Address(192, 0, 2, 20)

    private func tcpPacket(
        srcIP: IPv4Address, dstIP: IPv4Address,
        srcPort: UInt16, dstPort: UInt16,
        seq: UInt32,
        syn: Bool = false, ack: Bool = false, psh: Bool = false, fin: Bool = false, rst: Bool = false,
        payload: Data = Data()
    ) throws -> Packet {
        let ip = IPv4(proto: .tcp, sourceAddress: srcIP, destinationAddress: dstIP)
        let tcp = TCP(
            sourcePort: srcPort, destinationPort: dstPort,
            sequenceNumber: seq, ack: ack, psh: psh, rst: rst, syn: syn, fin: fin)
        let wire = try serializeLayers(
            [ip, tcp, Payload(payload)],
            options: .init(fixLengths: true, computeChecksums: true))
        return Packet.decode(wire, startingAt: .ipv4, using: .standard)
    }

    // MARK: - 1. Radiotap full bitfields 0–19 & 802.11 depth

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

    // MARK: - 2. SCTP structured chunks + CRC-32C + serialization

    @Test("SCTP DATA/INIT/SACK chunk decoding and CRC-32C validation round-trip")
    func sctpChunksAndCRC32C() throws {
        // DATA chunk: TSN=10, streamID=2, seq=5, protoID=60, payload="hi!"
        let dataValue = Data([
            0, 0, 0, 10,  // TSN
            0, 2,         // stream ID
            0, 5,         // stream seq
            0, 0, 0, 60,  // payload protocol ID
            0x68, 0x69, 0x21,  // "hi!"
        ])
        // INIT chunk: initiateTag=0x11223344, a_rwnd=65536, out=10, in=10, initTSN=100
        let initValue = Data([
            0x11, 0x22, 0x33, 0x44,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x0A, 0x00, 0x0A,
            0x00, 0x00, 0x00, 100,
        ])
        // SACK chunk: cumTSN=9, a_rwnd=32768, 1 gap ack block (2..4), 1 dup TSN (11)
        let sackValue = Data([
            0, 0, 0, 9,
            0, 0, 0x80, 0,
            0, 1, 0, 1,
            0, 2, 0, 4,
            0, 0, 0, 11,
        ])
        let sctp = SCTP(
            sourcePort: 5000,
            destinationPort: 6000,
            verificationTag: 0xCAFE_BABE,
            chunks: [
                SCTPChunk(type: 0, flags: 0x03, value: dataValue),
                SCTPChunk(type: 1, flags: 0, value: initValue),
                SCTPChunk(type: 3, flags: 0, value: sackValue),
            ])
        let ip = IPv4(proto: .sctp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let wire = try serializeLayers(
            [ip, sctp], options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decoded = try #require(packet.layer(SCTP.self))
        #expect(decoded.sourcePort == 5000)
        #expect(decoded.destinationPort == 6000)
        #expect(decoded.verificationTag == 0xCAFE_BABE)
        #expect(decoded.isChecksumValid == true)
        #expect(decoded.chunks.count == 3)

        let dataChunk = try #require(decoded.chunks[0].dataChunk)
        #expect(dataChunk.tsn == 10)
        #expect(dataChunk.streamIdentifier == 2)
        #expect(dataChunk.streamSequenceNumber == 5)
        #expect(dataChunk.payloadProtocolID == 60)
        #expect(dataChunk.beginFragment && dataChunk.endFragment && !dataChunk.unordered)
        #expect(String(data: dataChunk.userData, encoding: .utf8) == "hi!")

        let initChunk = try #require(decoded.chunks[1].initChunk)
        #expect(initChunk.initiateTag == 0x1122_3344)
        #expect(initChunk.advertisedReceiverWindowCredit == 65_536)
        #expect(initChunk.outboundStreams == 10)
        #expect(initChunk.inboundStreams == 10)
        #expect(initChunk.initialTSN == 100)

        let sackChunk = try #require(decoded.chunks[2].sackChunk)
        #expect(sackChunk.cumulativeTSNAck == 9)
        #expect(sackChunk.advertisedReceiverWindowCredit == 32_768)
        #expect(sackChunk.gapAckBlocks.count == 1)
        #expect(sackChunk.gapAckBlocks[0].start == 2 && sackChunk.gapAckBlocks[0].end == 4)
        #expect(sackChunk.duplicateTSNs == [11])

        // Flipping a byte invalidates CRC-32C.
        var corrupted = wire
        corrupted[corrupted.count - 1] ^= 0xFF
        let bad = try #require(
            Packet.decode(corrupted, startingAt: .ipv4, using: .standard).layer(SCTP.self))
        #expect(bad.isChecksumValid == false)
    }

    // MARK: - 3. Geneve, L2TP, ERSPAN Type III, RUDP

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

    @Test("L2TP over UDP 1701 chains data packets to PPP and inner IPv4")
    func l2tpRoundTrip() throws {
        let outerIP = IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let outerUDP = UDP(sourcePort: 1701, destinationPort: 1701)
        let l2tp = L2TP(
            isControl: false,
            tunnelID: 42,
            sessionID: 99,
            ns: 7,
            nr: 3)
        let ppp = PPP(protocolNumber: 0x0021)  // IPv4
        let innerIP = IPv4(
            proto: .icmp,
            sourceAddress: IPv4Address(10, 1, 1, 1),
            destinationAddress: IPv4Address(10, 1, 1, 2))
        let icmp = ICMPv4(type: 8, code: 0, restOfHeader: 0x0001_0002)

        let wire = try serializeLayers(
            [outerIP, outerUDP, l2tp, ppp, innerIP, icmp],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decodedL2TP = try #require(packet.layer(L2TP.self))
        #expect(!decodedL2TP.isControl)
        #expect(decodedL2TP.tunnelID == 42)
        #expect(decodedL2TP.sessionID == 99)
        #expect(decodedL2TP.ns == 7)
        #expect(decodedL2TP.nr == 3)
        #expect(packet.layer(PPP.self)?.protocolNumber == 0x0021)
        #expect(packet.layer(ICMPv4.self)?.type == 8)
    }

    @Test("ERSPAN Type III decodes timestamp, direction, and inner Ethernet")
    func erspanTypeIII() throws {
        let erspan = ERSPAN(
            version: 2,
            vlan: 300,
            cos: 4,
            sessionID: 55,
            timestamp: 0x1122_3344,
            direction: true)
        let gre = GRE(protocolType: .erspanIII, sequenceNumber: 1)
        let outerIP = IPv4(proto: .gre, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let innerEth = Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4)
        let innerIP = IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)
        let innerUDP = UDP(sourcePort: 1234, destinationPort: 5678)

        let wire = try serializeLayers(
            [outerIP, gre, erspan, innerEth, innerIP, innerUDP],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let decoded = try #require(packet.layer(ERSPAN.self))
        #expect(decoded.version == 2)
        #expect(decoded.vlan == 300)
        #expect(decoded.cos == 4)
        #expect(decoded.sessionID == 55)
        #expect(decoded.timestamp == 0x1122_3344)
        #expect(decoded.direction == true)
        #expect(decoded.layerContents.count == 12)
        #expect(packet.layer(Ethernet.self) != nil)
        #expect(packet.layer(UDP.self)?.destinationPort == 5678)
    }

    @Test("RUDP decode and serialize with checksum")
    func rudpRoundTrip() throws {
        let rudp = RUDP(
            syn: true,
            ack: true,
            sequenceNumber: 12,
            ackNumber: 11)
        let wire = try serializeLayers(
            [rudp, Payload(Data("hello".utf8))],
            options: .init(fixLengths: true, computeChecksums: true))
        let packet = Packet.decode(wire, startingAt: .rudp, using: .standard)
        let decoded = try #require(packet.layer(RUDP.self))
        #expect(decoded.syn && decoded.ack && !decoded.rst)
        #expect(decoded.sequenceNumber == 12)
        #expect(decoded.ackNumber == 11)
        #expect(decoded.checksum != 0)
        #expect(String(data: decoded.payload, encoding: .utf8) == "hello")
    }

    // MARK: - 4. Serialization breadth (field-based crafting round-trips)

    @Test("Crafted DNS, DHCPv4, DHCPv6, NTP, MPLS, LLC, IGMP, IPsec, UDPLite, VRRP, GTPv1 serialize cleanly")
    func extendedSerializationRoundTrips() throws {
        // DNS
        let dns = DNS(
            id: 0xABCD, isResponse: true, opcode: 0, authoritativeAnswer: true,
            recursionDesired: true, recursionAvailable: true, responseCode: 0,
            questions: [DNSQuestion(name: "swift.org", type: 1, recordClass: 1)],
            answers: [
                DNSResourceRecord(
                    name: "swift.org", type: 1, recordClass: 1, ttl: 300,
                    rdata: Data([198, 51, 100, 1]))
            ])
        let dnsWire = try serializeLayers([dns])
        let decodedDNS = try #require(
            Packet.decode(dnsWire, startingAt: .dns, using: .standard).layer(DNS.self))
        #expect(decodedDNS.id == 0xABCD)
        #expect(decodedDNS.questions.first?.name == "swift.org")
        #expect(decodedDNS.answers.first?.ipv4 == IPv4Address(198, 51, 100, 1))

        // DHCPv4
        let dhcp4 = DHCPv4(
            op: 1, transactionID: 0x1234_5678,
            clientHardwareAddress: Data(Self.macA.bytes),
            options: [
                DHCPOption(code: 53, value: Data([1])),  // Discover
                DHCPOption(code: 50, value: Data([192, 168, 1, 50])),
            ])
        let dhcp4Wire = try serializeLayers([dhcp4])
        let decodedDHCP4 = try #require(
            Packet.decode(dhcp4Wire, startingAt: .dhcpv4, using: .standard).layer(DHCPv4.self))
        #expect(decodedDHCP4.transactionID == 0x1234_5678)
        #expect(decodedDHCP4.messageType == 1)
        #expect(decodedDHCP4.requestedAddress == IPv4Address(192, 168, 1, 50))

        // DHCPv6
        let dhcp6 = DHCPv6(
            messageType: 1, transactionID: 0x00AB_CDEF,
            options: [DHCPv6Option(code: 1, value: Data([0, 3, 0, 1, 0xAA, 0xBB]))])
        let dhcp6Wire = try serializeLayers([dhcp6])
        let decodedDHCP6 = try #require(
            Packet.decode(dhcp6Wire, startingAt: .dhcpv6, using: .standard).layer(DHCPv6.self))
        #expect(decodedDHCP6.messageType == 1)
        #expect(decodedDHCP6.transactionID == 0x00AB_CDEF)
        #expect(decodedDHCP6.options.first?.code == 1)

        // NTP
        let ntp = NTP(leapIndicator: 0, version: 4, mode: 3, stratum: 2, poll: 6, precision: -20)
        let ntpWire = try serializeLayers([ntp])
        let decodedNTP = try #require(
            Packet.decode(ntpWire, startingAt: .ntp, using: .standard).layer(NTP.self))
        #expect(decodedNTP.version == 4 && decodedNTP.mode == 3 && decodedNTP.stratum == 2)
        #expect(decodedNTP.precision == -20)

        // MPLS -> IPv4
        let mpls = MPLS(labels: [
            MPLSLabel(label: 100, trafficClass: 3, bottomOfStack: false, ttl: 64),
            MPLSLabel(label: 200, trafficClass: 0, bottomOfStack: true, ttl: 63),
        ])
        let mplsWire = try serializeLayers(
            [mpls, IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let mplsPkt = Packet.decode(mplsWire, startingAt: .mpls, using: .standard)
        #expect(mplsPkt.layer(MPLS.self)?.labels.map(\.label) == [100, 200])
        #expect(mplsPkt.layer(IPv4.self)?.sourceAddress == Self.ipA)

        // LLC + SNAP -> IPv4
        let llc = LLC(dsap: 0xAA, ssap: 0xAA, control: 0x03, oui: 0x000000, snapType: .ipv4)
        let llcWire = try serializeLayers(
            [llc, IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let llcPkt = Packet.decode(llcWire, startingAt: .llc, using: .standard)
        #expect(llcPkt.layer(LLC.self)?.oui == 0)
        #expect(llcPkt.layer(IPv4.self) != nil)

        // IGMP with checksum
        let igmp = IGMP(type: 0x11, maxResponseTime: 100, groupAddress: IPv4Address(224, 0, 0, 1))
        let igmpWire = try serializeLayers(
            [igmp], options: .init(fixLengths: true, computeChecksums: true))
        let decodedIGMP = try #require(
            Packet.decode(igmpWire, startingAt: .igmp, using: .standard).layer(IGMP.self))
        #expect(decodedIGMP.type == 0x11 && decodedIGMP.groupAddress == IPv4Address(224, 0, 0, 1))
        #expect(internetChecksum(igmpWire) == 0)

        // ESP & AH
        let esp = ESP(spi: 0xDEAD_BEEF, sequenceNumber: 42)
        let espWire = try serializeLayers([esp, Payload(Data([1, 2, 3, 4]))])
        let decodedESP = try #require(
            Packet.decode(espWire, startingAt: .esp, using: .standard).layer(ESP.self))
        #expect(decodedESP.spi == 0xDEAD_BEEF && decodedESP.sequenceNumber == 42)

        let ah = AH(
            nextHeader: .udp, spi: 0x1111_2222, sequenceNumber: 9,
            icv: Data(repeating: 0xAA, count: 12))
        let ahWire = try serializeLayers([
            IPv4(proto: .ah, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
            ah,
            UDP(sourcePort: 10, destinationPort: 20),
        ])
        let ahPkt = Packet.decode(ahWire, startingAt: .ipv4, using: .standard)
        #expect(ahPkt.layer(AH.self)?.spi == 0x1111_2222)
        #expect(ahPkt.layer(UDP.self)?.destinationPort == 20)

        // UDPLite with partial-coverage checksum
        let udpLite = UDPLite(sourcePort: 4000, destinationPort: 5000, checksumCoverage: 8)
        let udpLiteWire = try serializeLayers(
            [
                IPv4(proto: .udpLite, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                udpLite, Payload(Data("payload".utf8)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        let decodedUL = try #require(
            Packet.decode(udpLiteWire, startingAt: .ipv4, using: .standard).layer(UDPLite.self))
        #expect(decodedUL.checksumCoverage == 8 && decodedUL.checksum != 0)

        // VRRP with checksum
        let vrrp = VRRP(
            version: 2, type: 1, virtualRouterID: 51, priority: 200,
            advertisementInterval: 1,
            addresses: [IPv4Address(192, 0, 2, 1)])
        let vrrpWire = try serializeLayers(
            [vrrp], options: .init(fixLengths: true, computeChecksums: true))
        let decodedVRRP = try #require(
            Packet.decode(vrrpWire, startingAt: .vrrp, using: .standard).layer(VRRP.self))
        #expect(decodedVRRP.virtualRouterID == 51 && decodedVRRP.priority == 200)
        #expect(internetChecksum(vrrpWire) == 0)

        // IPv6Fragment
        let v6Frag = IPv6Fragment(
            nextHeader: .udp, fragmentOffset: 4, moreFragments: true, identification: 0x5566_7788)
        let v6FragWire = try serializeLayers([v6Frag, Payload(Data([1, 2, 3, 4]))])
        let decodedFrag = try #require(
            Packet.decode(v6FragWire, startingAt: .ipv6Fragment, using: .standard)
                .layer(IPv6Fragment.self))
        #expect(decodedFrag.fragmentOffset == 4 && decodedFrag.moreFragments)
        #expect(decodedFrag.identification == 0x5566_7788)

        // GTPv1 -> inner IPv4
        let gtp = GTPv1(messageType: 0xFF, teid: 0x0001_0203)
        let gtpWire = try serializeLayers(
            [gtp, IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB)],
            options: .init(fixLengths: true, computeChecksums: true))
        let gtpPkt = Packet.decode(gtpWire, startingAt: .gtpv1, using: .standard)
        #expect(gtpPkt.layer(GTPv1.self)?.teid == 0x0001_0203)
        #expect(gtpPkt.layer(IPv4.self)?.destinationAddress == Self.ipB)
    }

    // MARK: - 5. PcapNG NRB & DSB + In-memory encode

    @Test("PcapNG NRB and DSB blocks round-trip via both file writer and in-memory encode")
    func pcapngNRBAndDSB() throws {
        let frame = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                UDP(sourcePort: 1234, destinationPort: 53),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        let pkt = CapturedPacket(
            data: frame,
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1_700_000_000.5),
                captureLength: frame.count, originalLength: frame.count),
            linkType: .ethernet)

        let v6 = try #require(IPv6Address(string: "2001:db8::1"))
        let names: [PcapNGNameRecord] = [
            .ipv4(Self.ipA, names: ["client.example.com", "client"]),
            .ipv6(v6, names: ["v6host.example.com"]),
        ]
        let tlsSecrets = PcapNGDecryptionSecrets(
            secretsType: PcapNGDecryptionSecrets.tlsKeyLogType,
            data: Data("CLIENT_HANDSHAKE_TRAFFIC_SECRET aabb ccdd\n".utf8))
        let wgSecrets = PcapNGDecryptionSecrets(
            secretsType: PcapNGDecryptionSecrets.wireGuardKeyLogType,
            data: Data("LOCAL_STATIC_PRIVATE_KEY=deadbeef\n".utf8))

        // In-memory encoding round-trip
        let encoded = CaptureFileWriter.encode(
            packets: [pkt],
            linkType: .ethernet,
            format: .pcapng,
            interfaceName: "en0",
            nameRecords: names,
            decryptionSecrets: [tlsSecrets, wgSecrets])
        let memReader = try CaptureFileReader(data: encoded)
        #expect(memReader.format == .pcapng)
        #expect(memReader.parsedPackets.count == 1)
        #expect(memReader.parsedPackets[0].data == frame)
        #expect(memReader.nameRecords == names)
        #expect(memReader.decryptionSecrets == [tlsSecrets, wgSecrets])
        #expect(memReader.decryptionSecrets[0].utf8String?.contains("CLIENT_HANDSHAKE") == true)

        // File writer round-trip
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("parity-nrb-dsb-\(UUID().uuidString).pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        try writer.writeDecryptionSecrets(tlsSecrets)
        try writer.write(pkt, comment: "dns query")
        try writer.writeNameResolution(names)
        writer.close()

        let fileReader = try CaptureFileReader(contentsOf: url)
        #expect(fileReader.nameRecords == names)
        #expect(fileReader.decryptionSecrets == [tlsSecrets])
        #expect(fileReader.parsedPackets.count == 1)

        // Classic pcap writer rejects NRB/DSB with unsupportedInClassicPcap.
        let classicURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("parity-classic-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: classicURL) }
        let classicWriter = try CaptureFileWriter(url: classicURL, linkType: .ethernet, format: .pcap)
        defer { classicWriter.close() }
        #expect(throws: CaptureFileWriteError.unsupportedInClassicPcap) {
            try classicWriter.writeNameResolution(names)
        }
        #expect(throws: CaptureFileWriteError.unsupportedInClassicPcap) {
            try classicWriter.writeDecryptionSecrets(tlsSecrets)
        }
    }

    // MARK: - 6. IPDefragmenter OverlapPolicy

    @Test("IPDefragmenter OverlapPolicy resolves firstWins, lastWins, bsd, and linux distinctly")
    func ipDefragOverlapPolicies() async throws {
        // Test 1: Arrival order — frag1 at offset 8 (len 16, 'B'), frag2 at offset 0 (len 16, 'A').
        // Total length 24 bytes:
        //   firstWins: [0..8]='A', [8..24]='B'
        //   lastWins:  [0..16]='A', [16..24]='B'
        //   bsd:       offset 0 < offset 8 -> [0..16]='A', [16..24]='B'
        let fragAt8 = FragmentBuilder.ipv4Fragment(
            offset: 8, more: false, payload: [UInt8](repeating: 0x42, count: 16))
        let fragAt0 = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x41, count: 16))

        func run(_ policy: IPDefragmenter.OverlapPolicy, _ frags: [Data]) async throws -> Data {
            let defrag = IPDefragmenter(configuration: .init(overlapPolicy: policy))
            var result: DefragmentationResult = .incomplete
            for f in frags {
                result = await defrag.process(Packet.decode(f, startingAt: .ipv4, using: .standard))
            }
            let pkt = try #require(result.packet)
            return try #require(pkt.layer(IPv4.self)?.payload)
        }

        let firstRes = try await run(.firstWins, [fragAt8, fragAt0])
        #expect(firstRes == Data([UInt8](repeating: 0x41, count: 8) + [UInt8](repeating: 0x42, count: 16)))

        let lastRes = try await run(.lastWins, [fragAt8, fragAt0])
        #expect(lastRes == Data([UInt8](repeating: 0x41, count: 16) + [UInt8](repeating: 0x42, count: 8)))

        let bsdRes = try await run(.bsd, [fragAt8, fragAt0])
        #expect(bsdRes == Data([UInt8](repeating: 0x41, count: 16) + [UInt8](repeating: 0x42, count: 8)))

        // Test 2: Same offset (offset 0) arriving twice — BSD keeps earlier, Linux keeps later.
        let frag0Early = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x41, count: 8))
        let frag0Late = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0x43, count: 8))
        let tail = FragmentBuilder.ipv4Fragment(
            offset: 8, more: false, payload: [UInt8](repeating: 0x44, count: 8))

        let bsdTie = try await run(.bsd, [frag0Early, frag0Late, tail])
        #expect(bsdTie == Data([UInt8](repeating: 0x41, count: 8) + [UInt8](repeating: 0x44, count: 8)))

        let linuxTie = try await run(.linux, [frag0Early, frag0Late, tail])
        #expect(linuxTie == Data([UInt8](repeating: 0x43, count: 8) + [UInt8](repeating: 0x44, count: 8)))
    }

    // MARK: - 7. TCPReassembler OverlapPolicy & TCPConnectionAssembler

    @Test("TCPReassembler OverlapPolicy distinguishes firstWins and lastWins on buffered OOO overlaps")
    func tcpReassemblerOverlapPolicy() async throws {
        let pSyn = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80, seq: 99, syn: true)
        // Out-of-order segment at seq 104: "AAAAAA" (104..<110)
        let pOOO1 = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 104, ack: true, payload: Data("AAAAAA".utf8))
        // Overlapping OOO segment at seq 106: "BB" (106..<108)
        let pOOO2 = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 106, ack: true, payload: Data("BB".utf8))
        // In-order segment at seq 100: "1234" (100..<104) releases everything
        let pInOrder = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 1000, dstPort: 80,
            seq: 100, ack: true, payload: Data("1234".utf8))

        func assemble(_ policy: TCPReassembler.OverlapPolicy) async -> String {
            let reassembler = TCPReassembler(configuration: .init(overlapPolicy: policy))
            var out = Data()
            for p in [pSyn, pOOO1, pOOO2, pInOrder] {
                for d in await reassembler.process(p) {
                    out.append(d.data)
                }
            }
            return String(data: out, encoding: .utf8) ?? ""
        }

        #expect(await assemble(.firstWins) == "1234AAAAAA")
        #expect(await assemble(.lastWins) == "1234AABBAA")
    }

    @Test("TCPConnectionAssembler pairs client and server streams and tracks bidirectional lifecycle")
    func tcpConnectionAssembler() async throws {
        let assembler = TCPConnectionAssembler()
        let syn = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80, seq: 1000, syn: true)
        let synAck = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000, seq: 2000,
            syn: true, ack: true)
        let req = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80,
            seq: 1001, ack: true, psh: true, payload: Data("GET / HTTP/1.1\r\n\r\n".utf8))
        let resp = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000,
            seq: 2001, ack: true, psh: true, payload: Data("HTTP/1.1 200 OK\r\n\r\n".utf8))
        let clientFin = try tcpPacket(
            srcIP: Self.ipA, dstIP: Self.ipB, srcPort: 50000, dstPort: 80,
            seq: 1019, ack: true, fin: true)
        let serverFin = try tcpPacket(
            srcIP: Self.ipB, dstIP: Self.ipA, srcPort: 80, dstPort: 50000,
            seq: 2020, ack: true, fin: true)

        _ = await assembler.process(syn)
        _ = await assembler.process(synAck)
        let reqEvents = await assembler.process(req)
        let respEvents = await assembler.process(resp)

        #expect(reqEvents.count == 1)
        #expect(reqEvents[0].direction == .clientToServer)
        #expect(String(data: reqEvents[0].data, encoding: .utf8) == "GET / HTTP/1.1\r\n\r\n")
        #expect(reqEvents[0].isConnectionClosed == false)

        #expect(respEvents.count == 1)
        #expect(respEvents[0].direction == .serverToClient)
        #expect(respEvents[0].connection == reqEvents[0].connection)
        #expect(String(data: respEvents[0].data, encoding: .utf8) == "HTTP/1.1 200 OK\r\n\r\n")

        let snap = try #require(await assembler.snapshot(for: reqEvents[0].connection))
        #expect(snap.clientBytes == 18)
        #expect(snap.serverBytes == 19)
        #expect(!snap.clientClosed && !snap.serverClosed)

        let cFinEvents = await assembler.process(clientFin)
        #expect(cFinEvents.last?.isEnd == true)
        #expect(cFinEvents.last?.isConnectionClosed == false)

        let sFinEvents = await assembler.process(serverFin)
        #expect(sFinEvents.last?.isEnd == true)
        #expect(sFinEvents.last?.isConnectionClosed == true)
        #expect(await assembler.connectionCount == 0)
    }

    // MARK: - 8. ByteDiff

    @Test("ByteDiff detects equal, modified, inserted, and deleted byte hunks")
    func byteDiffOperations() {
        let base = Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
        // Identical
        #expect(ByteDiff.diff(base, base) == [.equal(lhs: 0..<8, rhs: 0..<8)])

        // Inserted 4-byte VLAN tag in the middle (at offset 4)
        let withTag = Data([0x00, 0x11, 0x22, 0x33, 0x81, 0x00, 0x00, 0x64, 0x44, 0x55, 0x66, 0x77])
        let insDiff = ByteDiff.diff(base, withTag)
        #expect(insDiff == [
            .equal(lhs: 0..<4, rhs: 0..<4),
            .inserted(rhs: 4..<8),
            .equal(lhs: 4..<8, rhs: 8..<12),
        ])

        // Deleted bytes
        let delDiff = ByteDiff.diff(withTag, base)
        #expect(delDiff == [
            .equal(lhs: 0..<4, rhs: 0..<4),
            .deleted(lhs: 4..<8),
            .equal(lhs: 8..<12, rhs: 4..<8),
        ])

        // Modified byte
        var modified = base
        modified[3] = 0xFF
        let modDiff = ByteDiff.diff(base, modified)
        #expect(modDiff == [
            .equal(lhs: 0..<3, rhs: 0..<3),
            .modified(lhs: 3..<4, rhs: 3..<4),
            .equal(lhs: 4..<8, rhs: 4..<8),
        ])

        let formatted = ByteDiff.format(base, modified)
        #expect(formatted.contains("- 0x0003: 33"))
        #expect(formatted.contains("+ 0x0003: ff"))
    }

    // MARK: - 9. Fuzzing new decoders & utilities

    @Test("Fuzzing Geneve, L2TP, ERSPAN, RUDP, SCTP chunks, pcapng metadata, and ByteDiff never traps")
    func fuzzNewDecoders() {
        var state: UInt64 = 0x5EED_C0DE_1234_5678
        func nextByte() -> UInt8 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(truncatingIfNeeded: state >> 56)
        }
        func randomData(length: Int) -> Data {
            Data((0..<length).map { _ in nextByte() })
        }

        let startLayers: [LayerType] = [.geneve, .l2tp, .erspan, .rudp, .sctp, .radiotap, .dot11]
        for i in 0..<400 {
            let len = i % 96
            let bytes = randomData(length: len)
            let layer = startLayers[i % startLayers.count]
            let pkt = Packet.decode(bytes, startingAt: layer, using: .standard)
            _ = pkt.summary
            if let sctp = pkt.layer(SCTP.self) {
                _ = sctp.isChecksumValid
                for chunk in sctp.chunks {
                    _ = chunk.dataChunk
                    _ = chunk.initChunk
                    _ = chunk.sackChunk
                }
            }
            if let dot11 = pkt.layer(Dot11.self) {
                _ = dot11.subtypeName
                _ = dot11.ssid
            }
            _ = try? CaptureFile.readPcapNGMetadata(bytes)
        }

        for i in 0..<50 {
            let a = randomData(length: (i * 7) % 120)
            let b = randomData(length: (i * 11) % 120)
            _ = ByteDiff.diff(a, b)
        }
    }
}
