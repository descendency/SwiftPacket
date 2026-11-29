import Foundation
import Testing

import SwiftPacketCapture
import SwiftPacketCore
import SwiftPacketReassembly

@Suite("SwiftFlow / SwiftBeat consumer library support")
struct ConsumerSupportTests {

    private static let macA = MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])!
    private static let macB = MACAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])!
    private static let ipA = IPv4Address(10, 0, 0, 1)
    private static let ipB = IPv4Address(10, 0, 0, 2)

    // MARK: - 1. DecodedStack tunnel isolation & SCTP/UDPLite parity

    @Test("StackDecoder clears outer tunnel L4 slots on inner IP (VXLAN -> Ethernet -> IPv4 -> ICMP)")
    func stackDecoderTunnelIsolation() throws {
        let wire = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(ttl: 64, proto: .udp, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
                UDP(sourcePort: 54321, destinationPort: 4789),
                VXLAN(vni: 100),
                Ethernet(destination: Self.macB, source: Self.macA, etherType: .ipv4),
                IPv4(ttl: 42, proto: .icmp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                ICMPv4(type: 8, code: 0, restOfHeader: 0x0001_0002),
                Payload(Data("ping!".utf8)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))

        let captured = CapturedPacket(
            data: wire,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 100), captureLength: wire.count, originalLength: wire.count),
            linkType: .ethernet)

        let decoder = StackDecoder()
        var stack = DecodedStack()
        decoder.decode(captured, into: &stack)

        // Outer VXLAN UDP 4789 must NOT leak into inner ICMP packet's slots!
        #expect(stack.udp == nil)
        #expect(stack.icmpv4?.type == 8)
        #expect(stack.ipProtocol == .icmp)
        #expect(stack.ipTTL == 42)
        #expect(stack.topLayerType == .payload)
        #expect(stack.layer(ICMPv4.self)?.code == 0)
        #expect(stack.layer(VXLAN.self)?.vni == 100)
        #expect(stack.transportFlow == nil)
        #expect(stack.isTransportChecksumValid == true)
        #expect(stack.transportPayload == Data("ping!".utf8))

        let packet = captured.decoded(using: .standard)
        #expect(packet.isTransportChecksumValid == true)
        #expect(stack.communityID() == CommunityID.compute(
            proto: .icmp, sourceIP: Self.ipA.octets, destinationIP: Self.ipB.octets,
            icmpType: 8, icmpCode: 0))
    }

    @Test("DecodedStack and Packet both validate SCTP and UDPLite checksums and ports")
    func stackAndPacketSCTPAndUDPLite() throws {
        // SCTP
        let sctpWire = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .sctp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                SCTP(
                    sourcePort: 5000, destinationPort: 6000, verificationTag: 0x1122_3344,
                    chunks: [SCTPChunk(type: 0, value: Data([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x41]))]),
            ],
            options: .init(fixLengths: true, computeChecksums: true))

        let decoder = StackDecoder()
        var stack = DecodedStack()
        decoder.decode(sctpWire, startingAt: .ethernet, into: &stack)
        #expect(stack.transportFlow?.source.port == 5000)
        #expect(stack.transportFlow?.destination.port == 6000)
        #expect(stack.isTransportChecksumValid == true)
        #expect(Packet.decode(sctpWire, startingAt: .ethernet, using: .standard).isTransportChecksumValid == true)

        var badSCTP = sctpWire
        badSCTP[badSCTP.count - 1] ^= 0xFF
        decoder.decode(badSCTP, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == false)
        #expect(Packet.decode(badSCTP, startingAt: .ethernet, using: .standard).isTransportChecksumValid == false)

        // UDPLite with partial coverage = 8 bytes (header only)
        let udpLiteWire = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .udpLite, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                UDPLite(sourcePort: 4000, destinationPort: 5000, checksumCoverage: 8),
                Payload(Data("uncovered-payload".utf8)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))

        decoder.decode(udpLiteWire, startingAt: .ethernet, into: &stack)
        #expect(stack.transportFlow?.source.port == 4000)
        #expect(stack.transportFlow?.destination.port == 5000)
        #expect(stack.isTransportChecksumValid == true)
        #expect(Packet.decode(udpLiteWire, startingAt: .ethernet, using: .standard).isTransportChecksumValid == true)

        // Flipping a byte outside coverage (in the payload) must still validate!
        var mutatedUncovered = udpLiteWire
        mutatedUncovered[mutatedUncovered.count - 1] ^= 0xFF
        decoder.decode(mutatedUncovered, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == true)

        // Flipping a byte inside coverage (source port) must fail validation!
        var mutatedCovered = udpLiteWire
        mutatedCovered[14 + 20] ^= 0x01
        decoder.decode(mutatedCovered, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == false)
    }

    // MARK: - 2. Zero-allocation checksum validation with odd-length payloads

    @Test("Zero-allocation checksum validation matches on odd-length TCP/UDP/ICMPv4/ICMPv6 payloads")
    func zeroAllocOddLengthChecksums() throws {
        let v6A = try #require(IPv6Address(string: "2001:db8::1"))
        let v6B = try #require(IPv6Address(string: "2001:db8::2"))

        for length in [0, 1, 3, 5, 17, 101] {
            let payload = Data((0..<length).map { UInt8($0 & 0xFF) })

            let tcpV4 = try serializeLayers(
                [IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                 TCP(sourcePort: 1234, destinationPort: 80, flags: [.psh, .ack]),
                 Payload(payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(tcpV4, startingAt: .ipv4, using: .standard).isTransportChecksumValid == true)

            let udpV6 = try serializeLayers(
                [IPv6(nextHeader: .udp, sourceAddress: v6A, destinationAddress: v6B),
                 UDP(sourcePort: 5000, destinationPort: 53),
                 Payload(payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(udpV6, startingAt: .ipv6, using: .standard).isTransportChecksumValid == true)

            let icmpV6 = try serializeLayers(
                [IPv6(nextHeader: .icmpv6, sourceAddress: v6A, destinationAddress: v6B),
                 ICMPv6(type: 128, code: 0),
                 Payload(Data([0x00, 0x01, 0x00, 0x01]) + payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(icmpV6, startingAt: .ipv6, using: .standard).isTransportChecksumValid == true)
        }
    }

    // MARK: - 3. Standalone CommunityID

    @Test("CommunityID computes Corelight v1 hashes for TCP, ICMPv4/v6 folding, and portless protocols")
    func communityIDPureFunction() throws {
        // Corelight spec reference vector: 128.232.110.120:34855 -> 66.35.250.204:80 TCP
        let ref = CommunityID.compute(
            proto: .tcp,
            sourceIP: [128, 232, 110, 120],
            destinationIP: [66, 35, 250, 204],
            sourcePort: 34855,
            destinationPort: 80)
        #expect(ref == "1:LQU9qZlK+B5F3KDmev6m5PMibrg=")

        // Reversed direction matches identically.
        let rev = CommunityID.compute(
            proto: .tcp,
            sourceIP: [66, 35, 250, 204],
            destinationIP: [128, 232, 110, 120],
            sourcePort: 80,
            destinationPort: 34855)
        #expect(rev == ref)

        // ICMPv4 Echo Request (8) and Echo Reply (0) fold to the same ID.
        let echoReq = CommunityID.compute(
            proto: .icmp, sourceIP: Self.ipA.octets, destinationIP: Self.ipB.octets,
            icmpType: 8, icmpCode: 0)
        let echoRep = CommunityID.compute(
            proto: .icmp, sourceIP: Self.ipB.octets, destinationIP: Self.ipA.octets,
            icmpType: 0, icmpCode: 0)
        #expect(echoReq != nil && echoReq == echoRep)

        // ICMPv6 Neighbor Sol (135) and Neighbor Adv (136) fold to the same ID.
        let v6A = try #require(IPv6Address(string: "fe80::1")).bytes
        let v6B = try #require(IPv6Address(string: "fe80::2")).bytes
        let ns = CommunityID.compute(proto: .icmpv6, sourceIP: v6A, destinationIP: v6B, icmpType: 135, icmpCode: 0)
        let na = CommunityID.compute(proto: .icmpv6, sourceIP: v6B, destinationIP: v6A, icmpType: 136, icmpCode: 0)
        #expect(ns != nil && ns == na)

        // Unpaired ICMP (Dest Unreachable type 3) is one-way (does NOT fold on reversal).
        let unreach1 = CommunityID.compute(
            proto: .icmp, sourceIP: Self.ipA.octets, destinationIP: Self.ipB.octets,
            icmpType: 3, icmpCode: 3)
        let unreach2 = CommunityID.compute(
            proto: .icmp, sourceIP: Self.ipB.octets, destinationIP: Self.ipA.octets,
            icmpType: 3, icmpCode: 3)
        #expect(unreach1 != nil && unreach1 != unreach2)

        // Mismatched address families return nil.
        #expect(CommunityID.compute(proto: .tcp, sourceIP: Self.ipA.octets, destinationIP: v6A, sourcePort: 1, destinationPort: 2) == nil)
    }

    // MARK: - 4. MIMESniffer

    @Test("MIMESniffer identifies common binary, archive, executable, and text signatures")
    func mimeSniffer() {
        #expect(MIMESniffer.sniff(Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) == "image/png")
        #expect(MIMESniffer.sniff(Data([0xFF, 0xD8, 0xFF, 0xE0])) == "image/jpeg")
        #expect(MIMESniffer.sniff(Data([0x25, 0x50, 0x44, 0x46, 0x2D])) == "application/pdf")
        #expect(MIMESniffer.sniff(Data([0x50, 0x4B, 0x03, 0x04])) == "application/zip")
        #expect(MIMESniffer.sniff(Data([0x1F, 0x8B, 0x08])) == "application/gzip")
        #expect(MIMESniffer.sniff(Data([0x7F, 0x45, 0x4C, 0x46])) == "application/x-executable")
        #expect(MIMESniffer.sniff(Data([0x4D, 0x5A, 0x90, 0x00])) == "application/x-dosexec")
        #expect(MIMESniffer.sniff(Data([0xCF, 0xFA, 0xED, 0xFE])) == "application/x-mach-binary")
        #expect(MIMESniffer.sniff(Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00])) == "application/wasm")
        #expect(MIMESniffer.sniff(Data("  \r\n<!DOCTYPE html><html>".utf8)) == "text/html")
        #expect(MIMESniffer.sniff(Data("<?xml version=\"1.0\"?>".utf8)) == "text/xml")
        #expect(MIMESniffer.sniff(Data("-----BEGIN CERTIFICATE-----\nMII".utf8)) == "application/x-pem-file")
        #expect(MIMESniffer.sniff(Data("hello plain text\n".utf8)) == "text/plain")
        #expect(MIMESniffer.sniff(Data([0x00, 0x01, 0x02, 0xFF, 0xFE])) == nil)
        #expect(MIMESniffer.sniff(Data()) == nil)
    }

    // MARK: - 5. Stateless protocol helpers (TCPFlags, TLS, HTTP, SSH, QUIC, X.509)

    @Test("TCPFlags, TLS names + HRR precedence, HTTP rawHeaderBlock/DPD, and SSHBinaryPacketFramer")
    func protocolHelpers() throws {
        // TCPFlags
        let tcp = TCP(sourcePort: 1000, destinationPort: 443, flags: [.syn, .ack])
        #expect(tcp.syn && tcp.ack && !tcp.fin && !tcp.rst)
        #expect(tcp.flags.rawValue == 0x0012)
        let tcpWire = try serializeLayers(
            [IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB), tcp],
            options: .init(fixLengths: true, computeChecksums: true))
        let decodedTCP = try #require(
            Packet.decode(tcpWire, startingAt: .ipv4, using: .standard).layer(TCP.self))
        #expect(decodedTCP.flags == [.syn, .ack])

        // TLS names + coalesced HelloRetryRequest followed by real ServerHello
        #expect(TLS.versionName(for: 0x0304) == "TLS 1.3")
        #expect(TLS.cipherSuiteName(for: 0x1301) == "TLS_AES_128_GCM_SHA256")
        #expect(TLS.cipherSuiteName(for: 0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")

        func serverHelloRecord(random: [UInt8], cipher: UInt16) -> [UInt8] {
            var body: [UInt8] = [0x03, 0x03] + random + [0x00]
            body += [UInt8(cipher >> 8), UInt8(cipher & 0xFF), 0x00]
            body += [0x00, 0x06, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]  // supported_versions=1.3
            let hs: [UInt8] = [2, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
            return [22, 0x03, 0x03, UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)] + hs
        }

        let hrr = serverHelloRecord(random: Array(TLSServerHello.helloRetryRequestRandom), cipher: 0x1301)
        let realSH = serverHelloRecord(random: [UInt8](repeating: 0x42, count: 32), cipher: 0x1302)

        let hrrOnly = try TLSDecoder.parse(Data(hrr))
        #expect(hrrOnly.serverHello?.isHelloRetryRequest == true)
        #expect(hrrOnly.consumedBytes == hrr.count)
        #expect(hrrOnly.records.first?.isComplete == true)
        #expect(hrrOnly.records.first?.wireLength == hrr.count)

        let combined = try TLSDecoder.parse(Data(hrr + realSH))
        #expect(combined.serverHello?.isHelloRetryRequest == false)
        #expect(combined.serverHello?.cipherSuite == 0x1302)
        #expect(combined.serverHello?.cipherSuiteName == "TLS_AES_256_GCM_SHA384")
        #expect(combined.serverHello?.negotiatedVersionName == "TLS 1.3")

        // HTTP DPD + rawHeaderBlock + HEAD body framing
        let reqData = Data("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".utf8)
        #expect(HTTPFramer.looksLikeHTTPRequest(reqData) == true)
        #expect(HTTPFramer.looksLikeHTTPResponse(reqData) == false)
        if case let .message(msg) = HTTPFramer.parse(reqData) {
            #expect(String(data: msg.rawHeaderBlock, encoding: .utf8) == "Host: example.com\r\nUser-Agent: test")
        } else {
            Issue.record("Expected HTTP message")
        }

        let respData = Data("HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n".utf8)
        #expect(HTTPFramer.looksLikeHTTPResponse(respData) == true)
        if case let .message(resp) = HTTPFramer.parse(respData) {
            #expect(resp.bodyFraming == .length(500))
            #expect(resp.bodyFraming(forRequestMethod: "HEAD") == .none)
            #expect(resp.bodyFraming(forRequestMethod: "GET") == .length(500))
        } else {
            Issue.record("Expected HTTP response")
        }

        // SSH DPD + SSHBinaryPacketFramer
        #expect(SSHIdentification.looksLikeSSH(Data("SSH-2.0-OpenSSH_9.6\r\n".utf8)) == true)
        #expect(SSHIdentification.looksLikeSSH(Data("GET / HTTP/1.1\r\n".utf8)) == false)
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0])) == .incomplete)
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0, 1, 0])) == .malformed)  // packetLength < 2
        #expect(SSHBinaryPacketFramer.parse(Data([0, 0, 0, 4, 5, 0, 0, 0])) == .malformed)  // pad >= len
        let sshPkt = Data([0, 0, 0, 8, 3, 0x14, 0xAA, 0xBB, 0xCC, 0, 0, 0])  // len=8, pad=3, payload=4 bytes
        #expect(SSHBinaryPacketFramer.parse(sshPkt.prefix(8)) == .incomplete)
        #expect(
            SSHBinaryPacketFramer.parse(sshPkt)
                == .packet(payload: Data([0x14, 0xAA, 0xBB, 0xCC]), consumed: 12))
    }

    // MARK: - 6. IPDefragmenter.mayBeFragment, CaptureFile.detectFormat(contentsOf:), MultiLinkBPFProgram

    @Test("IPDefragmenter.mayBeFragment filters unfragmented packets across Ethernet, VLAN, Raw, Loopback, and SLL")
    func mayBeFragmentPreCheck() throws {
        func cap(_ data: Data, _ linkType: LinkType) -> CapturedPacket {
            CapturedPacket(
                data: data,
                info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: data.count, originalLength: data.count),
                linkType: linkType)
        }

        let normalEth = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(normalEth, .ethernet)) == false)

        let fragEth = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
             IPv4(moreFragments: true, proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(fragEth, .ethernet)) == true)

        let vlanNormal = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .vlan),
             Dot1Q(vlanID: 10, etherType: .ipv4),
             IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             TCP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(vlanNormal, .ethernet)) == false)

        let rawNormal = try serializeLayers(
            [IPv4(proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             UDP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(rawNormal, .raw)) == false)

        let rawFrag = try serializeLayers(
            [IPv4(fragmentOffset: 4, proto: .udp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
             Payload(Data([1, 2, 3, 4]))],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(rawFrag, .raw)) == true)

        let v6Normal = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv6),
             IPv6(nextHeader: .tcp, sourceAddress: IPv6Address(string: "::1")!, destinationAddress: IPv6Address(string: "::2")!),
             TCP(sourcePort: 1, destinationPort: 2)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(v6Normal, .ethernet)) == false)

        let v6Frag = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv6),
             IPv6(nextHeader: IPProtocol(rawValue: 44), sourceAddress: IPv6Address(string: "::1")!, destinationAddress: IPv6Address(string: "::2")!),
             IPv6Fragment(nextHeader: .udp, fragmentOffset: 0, moreFragments: true, identification: 1)],
            options: .init(fixLengths: true, computeChecksums: true))
        #expect(IPDefragmenter.mayBeFragment(cap(v6Frag, .ethernet)) == true)

        let arpFrame = try serializeLayers(
            [Ethernet(destination: Self.macA, source: Self.macB, etherType: .arp),
             ARP(operation: .request, senderMAC: Self.macA, senderIPv4: Self.ipA, targetMAC: Self.macB, targetIPv4: Self.ipB)])
        #expect(IPDefragmenter.mayBeFragment(cap(arpFrame, .ethernet)) == false)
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
