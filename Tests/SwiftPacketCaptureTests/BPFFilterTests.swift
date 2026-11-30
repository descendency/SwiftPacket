import Foundation
import Testing
import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("BPF filtering")
struct BPFFilterTests: PrivateAddresses {

    // The Phase 3 golden packet: Ethernet / IPv4 / UDP(dst 53) / DNS.
    static func goldenPacket() -> CapturedPacket {
        let bytes = Data(
            ProtocolFixtures.ethernetHeader
                + ProtocolFixtures.ipv4Header
                + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery
        )
        let info = CaptureInfo(
            timestamp: .init(timeIntervalSince1970: 0),
            captureLength: bytes.count,
            originalLength: bytes.count
        )
        return CapturedPacket(data: bytes, info: info, linkType: .ethernet)
    }

    @Test("matching filters accept the packet")
    func matchingFilters() throws {
        let packet = Self.goldenPacket()
        #expect(try BPFProgram("udp port 53", linkType: .ethernet).matches(packet))
        #expect(try BPFProgram("udp", linkType: .ethernet).matches(packet))
        #expect(try BPFProgram("ip", linkType: .ethernet).matches(packet))
        #expect(try BPFProgram("dst port 53", linkType: .ethernet).matches(packet))
    }

    @Test("non-matching filters reject the packet")
    func nonMatchingFilters() throws {
        let packet = Self.goldenPacket()
        #expect(try !BPFProgram("tcp", linkType: .ethernet).matches(packet))
        #expect(try !BPFProgram("port 80", linkType: .ethernet).matches(packet))
        #expect(try !BPFProgram("icmp", linkType: .ethernet).matches(packet))
    }

    @Test("matching works on raw bytes too")
    func matchesRawBytes() throws {
        let bytes = Self.goldenPacket().data
        #expect(try BPFProgram("udp port 53", linkType: .ethernet).matches(bytes))
    }

    @Test("an invalid filter expression throws a PcapError")
    func invalidExpression() {
        #expect(throws: PcapError.self) {
            _ = try BPFProgram("this is not valid bpf ))(", linkType: .ethernet)
        }
    }

    @Test("BPFProgram enforces linkType match and handles empty data safely")
    func bpfLinkTypeSafety() throws {
        let program = try BPFProgram("udp port 53", linkType: .ethernet)
        let rawPkt = CapturedPacket(
            data: Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery),
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: 57, originalLength: 57),
            linkType: .raw)
        #expect(program.matches(rawPkt) == false)
        #expect(program.matches(Data()) == false)
    }

    @Test("CaptureFile.detectFormat(contentsOf:) and MultiLinkBPFProgram work across pcap/pcapng and mixed link types")
    func fileFormatDetectAndMultiLinkBPF() throws {
        let ethDNS = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 50000, destinationPort: 53)],
            options: .init(fixLengths: true, computeChecksums: true))
        let rawDNS = try serializeLayers(
            [IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 50000, destinationPort: 53)],
            options: .init(fixLengths: true, computeChecksums: true))
        let ethHTTP = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             TCP(sourcePort: 50000, destinationPort: 80)],
            options: .init(fixLengths: true, computeChecksums: true))

        let capEthDNS = CapturedPacket(
            data: ethDNS,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 1), captureLength: ethDNS.count, originalLength: ethDNS.count),
            linkType: .ethernet)
        let capRawDNS = CapturedPacket(
            data: rawDNS,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 2), captureLength: rawDNS.count, originalLength: rawDNS.count),
            linkType: .raw)
        let capEthHTTP = CapturedPacket(
            data: ethHTTP,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 3), captureLength: ethHTTP.count, originalLength: ethHTTP.count),
            linkType: .ethernet)

        let filter = try MultiLinkBPFProgram("udp port 53")
        #expect(try filter.matches(capEthDNS) == true)
        #expect(try filter.matches(capRawDNS) == true)
        #expect(try filter.matches(capEthHTTP) == false)

        // File format detection from URL without reading the full file
        let pcapURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("detect-\(UUID().uuidString).pcap")
        let pcapngURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("detect-\(UUID().uuidString).pcapng")
        defer {
            try? FileManager.default.removeItem(at: pcapURL)
            try? FileManager.default.removeItem(at: pcapngURL)
        }
        try CaptureFileWriter.encode(packets: [capEthDNS], linkType: .ethernet, format: .pcap)
            .write(to: pcapURL)
        try CaptureFileWriter.encode(packets: [capEthDNS], linkType: .ethernet, format: .pcapng)
            .write(to: pcapngURL)

        #expect(try CaptureFile.detectFormat(contentsOf: pcapURL) == .pcap)
        #expect(try CaptureFile.detectFormat(contentsOf: pcapngURL) == .pcapng)
    }
}
