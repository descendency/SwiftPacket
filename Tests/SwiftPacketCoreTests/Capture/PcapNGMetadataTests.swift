import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("pcapng metadata blocks — NRB, DSB, EPB, IDB, ISB")
struct PcapNGMetadataTests: DocumentationAddresses {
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

    @Test("SP-27 & SP-28: PcapNG EPB interfaceID/comment/direction and IDB/ISB reader metadata")
    func pcapNGMetadataCompleteness() throws {
        // Construct a little-endian pcapng with SHB, IDB (if_name, if_description, if_os),
        // EPB (opt_comment + epb_flags=outbound), and ISB (isb_ifrecv, isb_ifdrop).
        func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
        func u32LE(_ v: UInt32) -> [UInt8] {
            [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
        }
        func u64LE(_ v: UInt64) -> [UInt8] { u32LE(UInt32(v & 0xFFFF_FFFF)) + u32LE(UInt32(v >> 32)) }
        func opt(_ code: UInt16, _ value: [UInt8]) -> [UInt8] {
            let pad = (4 - value.count % 4) % 4
            return u16LE(code) + u16LE(UInt16(value.count)) + value + Array(repeating: 0, count: pad)
        }
        func block(_ type: UInt32, _ body: [UInt8]) -> [UInt8] {
            let total = UInt32(12 + body.count)
            return u32LE(type) + u32LE(total) + body + u32LE(total)
        }

        let shb = block(0x0A0D_0D0A, u32LE(0x1A2B_3C4D) + u16LE(1) + u16LE(0) + u64LE(0xFFFF_FFFF_FFFF_FFFF))
        let idbBody = u16LE(1) + u16LE(0) + u32LE(65535)
            + opt(2, Array("en0".utf8))
            + opt(3, Array("Primary Ethernet".utf8))
            + opt(12, Array("macOS".utf8))
            + opt(0, [])
        let idb = block(0x0000_0001, idbBody)

        let pktData: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        let epbBody = u32LE(0) + u32LE(0) + u32LE(1_000_000) + u32LE(4) + u32LE(4) + pktData
            + opt(1, Array("suspicious frame".utf8))
            + opt(2, u32LE(0x0000_0002))  // outbound
            + opt(0, [])
        let epb = block(0x0000_0006, epbBody)

        let isbBody = u32LE(0) + u32LE(0) + u32LE(2_000_000)
            + opt(4, u64LE(1234))  // received
            + opt(5, u64LE(5))     // dropped
            + opt(8, u64LE(1229))  // deliveredToUser
            + opt(0, [])
        let isb = block(0x0000_0005, isbBody)

        let reader = try CaptureFileReader(data: Data(shb + idb + epb + isb))
        let pkts = reader.parsedPackets
        #expect(pkts.count == 1)
        #expect(pkts[0].info.interfaceID == 0)
        #expect(pkts[0].info.comment == "suspicious frame")
        #expect(pkts[0].info.direction == .outbound)

        #expect(reader.interfaceDescriptions.count == 1)
        #expect(reader.interfaceDescriptions[0].name == "en0")
        #expect(reader.interfaceDescriptions[0].description == "Primary Ethernet")
        #expect(reader.interfaceDescriptions[0].os == "macOS")

        #expect(reader.interfaceStatistics.count == 1)
        #expect(reader.interfaceStatistics[0].received == 1234)
        #expect(reader.interfaceStatistics[0].dropped == 5)
        #expect(reader.interfaceStatistics[0].deliveredToUser == 1229)
    }
}
