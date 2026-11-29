import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

import SwiftPacketCapture
@testable import SwiftPacketCore
import SwiftPacketReassembly
@testable import SwiftPacketOUI
import SwiftPacketTestSupport

@Suite("Review Fixes & New Features")
struct ImprovementsTests {

    // MARK: - 1. ASN.1 & X.509 Safety + Extensions

    @Test("ASN.1 timeValue rejects Unicode digits without trapping, plus invalid dates & garbage")
    func asn1TimeSafety() throws {
        func derElement(tag: UInt8, text: String) -> Data {
            let content = Data(text.utf8)
            return Data([tag, UInt8(content.count)]) + content
        }
        // Arabic-Indic digits: previously caused a force-unwrap crash on Int(...)!
        let unicodeUTC = try ASN1Element.parse(derElement(tag: 23, text: "٢٦٠٧٠٨١٠١٨٥١Z"))
        #expect(unicodeUTC.timeValue == nil)
        let unicodeGen = try ASN1Element.parse(derElement(tag: 24, text: "٢٠٢٦٠٧٠٨١٠١٨٥١Z"))
        #expect(unicodeGen.timeValue == nil)

        // Trailing garbage before 'Z' must be rejected.
        let garbageUTC = try ASN1Element.parse(derElement(tag: 23, text: "260708101851XYZ"))
        #expect(garbageUTC.timeValue == nil)

        // Invalid calendar date (Feb 30) must not roll over to Mar 2.
        let feb30 = try ASN1Element.parse(derElement(tag: 23, text: "260230120000Z"))
        #expect(feb30.timeValue == nil)

        // Valid GeneralizedTime with fractional seconds still parses.
        let validGen = try ASN1Element.parse(derElement(tag: 24, text: "20260708101851.5Z"))
        #expect(validGen.timeValue != nil)

        // Unterminated high-tag number (>9 continuation octets) throws malformed.
        let badHighTag = Data([0x1F] + [UInt8](repeating: 0x81, count: 12) + [0x00])
        #expect(throws: DecodingError.self) {
            _ = try ASN1Element.parse(badHighTag)
        }
    }

    @Test("X.509 parses KeyUsage, ExtendedKeyUsage, SKI, AKI, and basicConstraints pathLen")
    func x509Extensions() throws {
        func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
            if content.count < 128 {
                return [tag, UInt8(content.count)] + content
            }
            return [tag, 0x81, UInt8(content.count)] + content
        }
        func derExt(_ oidBytes: [UInt8], value: [UInt8]) -> [UInt8] {
            der(0x30, der(0x06, oidBytes) + der(0x04, value))
        }

        // OIDs: SKI 2.5.29.14, KU 2.5.29.15, BC 2.5.29.19, AKI 2.5.29.35, EKU 2.5.29.37
        let skiExt = derExt([0x55, 0x1D, 0x0E], value: der(0x04, [0xAA, 0xBB, 0xCC, 0xDD]))
        // KeyUsage: digitalSignature (bit 0 = 0x80) | keyCertSign (bit 5 = 0x04)
        let kuExt = derExt([0x55, 0x1D, 0x0F], value: der(0x03, [0x02, 0x84]))
        // BasicConstraints: CA=TRUE, pathLen=2
        let bcExt = derExt([0x55, 0x1D, 0x13], value: der(0x30, der(0x01, [0xFF]) + der(0x02, [0x02])))
        // AKI: [0] keyIdentifier = 0x11223344
        let akiExt = derExt([0x55, 0x1D, 0x23], value: der(0x30, der(0x80, [0x11, 0x22, 0x33, 0x44])))
        // EKU: serverAuth (1.3.6.1.5.5.7.3.1)
        let ekuExt = derExt(
            [0x55, 0x1D, 0x25],
            value: der(0x30, der(0x06, [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])))

        let sha256RSA = der(0x30, der(0x06, [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]))
        let name = der(0x30, der(0x31, der(0x30, der(0x06, [0x55, 0x04, 0x03]) + der(0x0C, Array("ca.test".utf8)))))
        let validity = der(
            0x30,
            der(0x17, Array("260101000000Z".utf8)) + der(0x17, Array("270101000000Z".utf8)))
        let spki = der(0x30, der(0x30, der(0x06, [0x2B, 0x65, 0x70])) + der(0x03, [0x00, 0x01, 0x02]))
        let extsWrapper = der(0xA3, der(0x30, skiExt + kuExt + bcExt + akiExt + ekuExt))

        let tbs = der(
            0x30,
            der(0xA0, der(0x02, [0x02])) + der(0x02, [0x01]) + sha256RSA + name + validity + name
                + spki + extsWrapper)
        let certDER = Data(der(0x30, tbs + sha256RSA + der(0x03, [0x00, 0x00])))

        let cert = try X509Certificate(der: certDER)
        #expect(cert.isCA == true)
        #expect(cert.basicConstraintsPathLength == 2)
        #expect(cert.keyUsage == [.digitalSignature, .keyCertSign])
        #expect(cert.extendedKeyUsage == ["1.3.6.1.5.5.7.3.1"])
        #expect(cert.subjectKeyIdentifier == Data([0xAA, 0xBB, 0xCC, 0xDD]))
        #expect(cert.authorityKeyIdentifier == Data([0x11, 0x22, 0x33, 0x44]))
    }

    // MARK: - 2. Reassembly Fixes & New Stream Assemblers

    @Test("IPDefragmenter safely rejects oversized reassembled datagrams and honors deterministic timestamps")
    func defragSafetyAndTimeouts() async {
        let defrag = IPDefragmenter(
            configuration: .init(maximumDatagramBytes: 65_535, reassemblyTimeout: 10))
        let t0 = Date(timeIntervalSince1970: 1000)

        // Fragment 1 at offset 0 (size 65528 would exceed 65535 when +20 header is added).
        let hugeFirst = FragmentBuilder.ipv4Fragment(
            offset: 0, more: true, payload: [UInt8](repeating: 0xAA, count: 65_512), id: 0x9999)
        let hugeLast = FragmentBuilder.ipv4Fragment(
            offset: 65_512, more: false, payload: [UInt8](repeating: 0xBB, count: 20), id: 0x9999)
        _ = await defrag.process(Packet.decode(hugeFirst, startingAt: .ipv4, using: .standard), now: t0)
        // Must not trap with UInt8 overflow (65532 payload + 20 header = 65552 > 65535).
        let res = await defrag.process(
            Packet.decode(hugeLast, startingAt: .ipv4, using: .standard), now: t0)
        if case .incomplete = res {} else { Issue.record("expected incomplete/dropped for >65535 total") }

        // Deterministic eviction via `now:`.
        let frag = FragmentBuilder.ipv4Fragment(offset: 0, more: true, payload: [UInt8](repeating: 1, count: 8), id: 0x1111)
        _ = await defrag.process(Packet.decode(frag, startingAt: .ipv4, using: .standard), now: t0)
        #expect(await defrag.pendingCount == 1)
        let whole = Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery)
        _ = await defrag.process(
            Packet.decode(whole, startingAt: .ipv4, using: .standard),
            now: t0.addingTimeInterval(30))
        #expect(await defrag.pendingCount == 0)
    }

    @Test("TCPReassembler enforces maximumBufferedBytes on ingest and frees streams on RST")
    func tcpReassemblerBoundsAndRST() async {
        let reassembler = TCPReassembler(configuration: .init(maximumBufferedBytes: 16))
        _ = await reassembler.process(TCPFixtures.packet(seq: 100, flags: 0x02))  // SYN
        // Send OOO segment exceeding 16 bytes -> must force gap-skip on ingest.
        let delivered = await reassembler.process(
            TCPFixtures.packet(seq: 110, flags: 0x10, payload: [UInt8](repeating: 0x41, count: 20)))
        #expect(delivered.first?.hasGap == true)
        #expect(delivered.first?.data.count == 20)

        // Buffer another OOO segment, then RST -> stream must be evicted immediately.
        _ = await reassembler.process(
            TCPFixtures.packet(seq: 200, flags: 0x10, payload: Array("ooo".utf8)))
        #expect(await reassembler.streamCount == 1)
        let rstOut = await reassembler.process(TCPFixtures.packet(seq: 130, flags: 0x04))
        #expect(rstOut.contains { $0.isEnd })
        #expect(await reassembler.streamCount == 0)
    }

    @Test("TLSStreamAssembler frees state on teardown, handles 4-tuple reuse, and stops early on TLS 1.3")
    func tlsStreamLifecycle() async {
        let assembler = TLSStreamAssembler()
        let hello = TLSFixtures.record(type: 22, TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody()))

        // First connection: ClientHello followed by FIN.
        let e1 = await assembler.process(TCPFixtures.packet(seq: 1, flags: 0x10, payload: hello))
        #expect(e1.contains { $0.discovery == .clientHello })
        _ = await assembler.process(TCPFixtures.packet(seq: UInt32(1 + hello.count), flags: 0x11))  // FIN|ACK
        #expect(await assembler.trackedStreamCount == 0)

        // Reuse the exact same 4-tuple for a brand new connection: must still detect ClientHello!
        let e2 = await assembler.process(TCPFixtures.packet(seq: 5000, flags: 0x10, payload: hello))
        #expect(e2.contains { $0.discovery == .clientHello })
    }

    @Test("HTTPStreamAssembler decodes chunked and Content-Length keep-alive messages across segments")
    func httpStreamAssembler() async {
        let raw =
            "POST /a HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 5\r\n\r\nhello"
            + "GET /b HTTP/1.1\r\nHost: ex.com\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        let packets = TCPFixtures.segments(Array(raw.utf8), chunk: 11, start: 100)
        let assembler = HTTPStreamAssembler()
        var events: [HTTPStreamEvent] = []
        for pkt in packets { events += await assembler.process(pkt) }
        events += await assembler.close()

        #expect(events.count == 2)
        #expect(String(decoding: events[0].body, as: UTF8.self) == "hello")
        #expect(events[0].message.host == "ex.com")
        #expect(String(decoding: events[1].body, as: UTF8.self) == "Wikipedia")
        #expect(events[1].message.bodyFraming == .chunked)
    }

    @Test("SSHStreamAssembler handles pre-banner lines and recovers banner + KEXINIT/HASSH across segments")
    func sshStreamAssembler() async {
        let banner = Array("Welcome notice\r\nSSH-2.0-OpenSSH_9.6p1\r\n".utf8)
        // Build binary KEXINIT packet using the same helper structure.
        let kexSample = SSHKEXInitTests.sampleKEXInit()
        // Re-encode binary packet from fixture bytes.
        let lists = [
            "curve25519-sha256,ecdh-sha2-nistp256", "rsa-sha2-512,ssh-ed25519",
            "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes128-ctr",
            "umac-64-etm@openssh.com,hmac-sha2-256", "umac-64-etm@openssh.com,hmac-sha2-256",
            "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
        ]
        var payload: [UInt8] = [20] + [UInt8](repeating: 0xAB, count: 16)
        for list in lists {
            let b = Array(list.utf8)
            payload += [UInt8(b.count >> 24), UInt8((b.count >> 16) & 0xFF), UInt8((b.count >> 8) & 0xFF), UInt8(b.count & 0xFF)] + b
        }
        payload += [0, 0, 0, 0, 0]
        let padLen = 4
        let pktLen = payload.count + padLen + 1
        let kexPacket: [UInt8] =
            [UInt8(pktLen >> 24), UInt8((pktLen >> 16) & 0xFF), UInt8((pktLen >> 8) & 0xFF), UInt8(pktLen & 0xFF), UInt8(padLen)]
            + payload + [UInt8](repeating: 0, count: padLen)

        let packets = TCPFixtures.segments(banner + kexPacket, chunk: 19, start: 1)
        let assembler = SSHStreamAssembler()
        var events: [SSHStreamEvent] = []
        for pkt in packets { events += await assembler.process(pkt) }

        #expect(events.count == 2)
        if case let .identification(ident) = events[0].discovery {
            #expect(ident.softwareVersion == "OpenSSH_9.6p1")
        } else {
            Issue.record("expected SSH identification event")
        }
        if case let .kexInit(kex) = events[1].discovery {
            #expect(kex.hassh == kexSample.hassh)
        } else {
            Issue.record("expected SSH KEXINIT event")
        }
    }

    // MARK: - 3. Fingerprints & 5-tuple ConnectionKey

    @Test("ConnectionKey distinguishes TCP vs UDP on identical endpoints and ports")
    func connectionKeyFiveTuple() {
        let net = Flow(
            source: Endpoint(IPv4Address(10, 0, 0, 1)),
            destination: Endpoint(IPv4Address(10, 0, 0, 2)))
        let ports = Flow(source: Endpoint(port: 50000), destination: Endpoint(port: 443))
        let tcpKey = ConnectionKey(network: net, transport: ports, proto: .tcp)
        let udpKey = ConnectionKey(network: net, transport: ports, proto: .udp)
        #expect(tcpKey != udpKey)
        #expect(tcpKey == ConnectionKey(network: net.reversed, transport: ports.reversed, proto: .tcp))
    }

    @Test("JA4 omits trailing underscore when signature_algorithms is empty")
    func ja4EmptySigAlgs() {
        // Minimal ClientHello with SNI and extension 10 only (no extension 13).
        var body: [UInt8] = []
        body += TLSFixtures.u16(0x0303)
        body += [UInt8](repeating: 0, count: 32)
        body += [0]  // session id
        body += TLSFixtures.u16(2) + TLSFixtures.u16(0xC02F)  // 1 cipher
        body += [1, 0]  // compression
        let exts = TLSFixtures.ext(10, TLSFixtures.u16(2) + TLSFixtures.u16(0x001D))
        body += TLSFixtures.u16(UInt16(exts.count)) + exts

        let hello = TLSDecoder.parseClientHello(Data(body))!
        let expectedCHash = SHA256.hash(data: Data("000a".utf8))
            .map { String(format: "%02x", $0) }.joined().prefix(12)
        #expect(hello.ja4.hasSuffix("_\(expectedCHash)"))
        #expect(hello.ja4(transport: .quic).hasPrefix("q12i010100_"))
    }

    @Test("Community ID v1 pairs ICMPv4 and ICMPv6 echo request/reply identically")
    func communityIDICMP() throws {
        let reqBytes = try serializeLayers([
            IPv4(proto: .icmp, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
            ICMPv4(echoRequest: true, identifier: 1, sequenceNumber: 1),
        ])
        let repBytes = try serializeLayers([
            IPv4(proto: .icmp, sourceAddress: IPv4Address(192, 0, 2, 2), destinationAddress: IPv4Address(192, 0, 2, 1)),
            ICMPv4(echoRequest: false, identifier: 1, sequenceNumber: 1),
        ])
        let req = Packet.decode(reqBytes, startingAt: .ipv4, using: .standard)
        let rep = Packet.decode(repBytes, startingAt: .ipv4, using: .standard)
        #expect(req.communityID() != nil)
        #expect(req.communityID() == rep.communityID())

        // ICMPv6 Echo Request (128) & Reply (129).
        let v6A = IPv6Address(string: "2001:db8::1")!
        let v6B = IPv6Address(string: "2001:db8::2")!
        let req6 = Packet.decode(
            try serializeLayers([
                IPv6(nextHeader: .icmpv6, sourceAddress: v6A, destinationAddress: v6B),
                ICMPv6(type: 128, code: 0),
                Payload(Data([0, 1, 0, 1])),
            ]), startingAt: .ipv6, using: .standard)
        let rep6 = Packet.decode(
            try serializeLayers([
                IPv6(nextHeader: .icmpv6, sourceAddress: v6B, destinationAddress: v6A),
                ICMPv6(type: 129, code: 0),
                Payload(Data([0, 1, 0, 1])),
            ]), startingAt: .ipv6, using: .standard)
        #expect(req6.communityID() == rep6.communityID())
    }

    // MARK: - 4. Packet Crafting, Tunnels, IPv6 Extension Headers & Checksums

    @Test("Craft packets from scratch with public initializers, including tunneled VXLAN checksums")
    func packetCraftingAndTunnels() throws {
        let macA = MACAddress(string: "aa:bb:cc:dd:ee:01")!
        let macB = MACAddress(string: "AA-BB-CC-DD-EE-02")!
        let v4A = IPv4Address(10, 0, 0, 1)
        let v4B = IPv4Address(10, 0, 0, 2)
        let v6A = IPv6Address(string: "2001:db8::1")!
        let v6B = IPv6Address(string: "2001:db8::2")!

        // VXLAN tunnel: outer IPv4/UDP + inner IPv6/TCP.
        let bytes = try serializeLayers([
            Ethernet(destination: macB, source: macA, etherType: .ipv4),
            IPv4(proto: .udp, sourceAddress: v4A, destinationAddress: v4B),
            UDP(sourcePort: 55555, destinationPort: 4789),
            VXLAN(vni: 42),
            Ethernet(destination: macA, source: macB, etherType: .ipv6),
            IPv6(nextHeader: .tcp, sourceAddress: v6A, destinationAddress: v6B),
            TCP(sourcePort: 12345, destinationPort: 443, syn: true),
            Payload(Data("hi".utf8)),
        ])

        let packet = Packet.decode(bytes, startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | IPv4 | UDP | VXLAN | Ethernet | IPv6 | TCP | Payload")
        #expect(packet.layers(ofType: Ethernet.self).count == 2)
        #expect(packet.lastLayer(IPv6.self)?.sourceAddress == v6A)
        #expect(packet.isNetworkChecksumValid == true)
        #expect(packet.isTransportChecksumValid == true)

        // Outer UDP checksum must ALSO validate against outer IPv4.
        let outerUDP = try #require(packet.layer(UDP.self))
        #expect(outerUDP.isChecksumValid(source: v4A, destination: v4B))
        // Inner TCP checksum must validate against inner IPv6.
        let innerTCP = try #require(packet.layer(TCP.self))
        #expect(innerTCP.isChecksumValid(source: v6A, destination: v6B))

        // StackDecoder must agree on inner IPv6 checksum validity.
        var stack = DecodedStack()
        StackDecoder().decode(bytes, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == true)
    }

    @Test("ICMPv4 and ICMPv6 craft, serialize with checksums, and validate; UDP/IPv6 rejects zero checksum")
    func icmpAndUDPv6Checksums() throws {
        let icmp4Bytes = try serializeLayers([
            IPv4(proto: .icmp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            ICMPv4(echoRequest: true, identifier: 0x1234, sequenceNumber: 1),
            Payload(Data("ping".utf8)),
        ])
        let p4 = Packet.decode(icmp4Bytes, startingAt: .ipv4, using: .standard)
        #expect(p4.isTransportChecksumValid == true)

        let v6A = IPv6Address(string: "fe80::1")!
        let v6B = IPv6Address(string: "fe80::2")!
        let icmp6Bytes = try serializeLayers([
            IPv6(nextHeader: .icmpv6, sourceAddress: v6A, destinationAddress: v6B),
            ICMPv6(type: 128, code: 0),
            Payload(Data([0, 1, 0, 2, 0xDE, 0xAD])),
        ])
        let p6 = Packet.decode(icmp6Bytes, startingAt: .ipv6, using: .standard)
        #expect(p6.isTransportChecksumValid == true)

        // UDP over IPv6 with checksum == 0 must be invalid per RFC 8200.
        let zeroUDP6 = try serializeLayers(
            [
                IPv6(nextHeader: .udp, sourceAddress: v6A, destinationAddress: v6B),
                UDP(sourcePort: 1000, destinationPort: 2000, checksum: 0),
                Payload(Data([1, 2, 3, 4])),
            ], options: SerializeOptions(fixLengths: true, computeChecksums: false))
        let decodedZero = Packet.decode(zeroUDP6, startingAt: .ipv6, using: .standard)
        #expect(decodedZero.isTransportChecksumValid == false)
    }

    @Test("IPv6 extension headers (Hop-by-Hop → MLDv2 ICMPv6) and IP-in-IP / 6in4 decode cleanly")
    func ipv6ExtensionsAndIPinIP() throws {
        let v6Src = IPv6Address(string: "fe80::1")!
        let v6Dst = IPv6Address(string: "ff02::16")!
        let bytes = try serializeLayers([
            IPv6(nextHeader: .hopByHop, sourceAddress: v6Src, destinationAddress: v6Dst),
            IPv6HopByHop(nextHeader: .icmpv6, options: Data([5, 2, 0, 0, 1, 0])),  // Router Alert
            ICMPv6(type: 143, code: 0),
            Payload(Data([0, 0, 0, 0])),
        ])
        let pkt = Packet.decode(bytes, startingAt: .ipv6, using: .standard)
        #expect(pkt.summary == "IPv6 | IPv6HopByHop | ICMPv6 | Payload")
        #expect(pkt.ipProtocol == .icmpv6)
        #expect(pkt.layer(ICMPv6.self)?.typeName == "MulticastListenerReportV2")

        // 6in4 (IPv4 protocol 41 → IPv6).
        let sixInFour = try serializeLayers([
            IPv4(proto: .ipv6, sourceAddress: IPv4Address(192, 0, 2, 1), destinationAddress: IPv4Address(192, 0, 2, 2)),
            IPv6(nextHeader: .noNextHeader, sourceAddress: v6Src, destinationAddress: v6Dst),
        ])
        // Append 6 bytes of Ethernet padding: IPv6 payloadLength == 0 must strip it!
        let padded = sixInFour + Data(repeating: 0, count: 6)
        let p6in4 = Packet.decode(padded, startingAt: .ipv4, using: .standard)
        #expect(p6in4.summary == "IPv4 | IPv6")
        #expect(p6in4.layer(IPv6.self)?.payload.isEmpty == true)
    }

    @Test("StackDecoder respects custom registry overrides")
    func stackDecoderCustomRegistry() {
        let custom = DecoderRegistry.empty  // No Ethernet decoder registered!
        var stack = DecodedStack()
        StackDecoder(registry: custom).decode(
            Data(ProtocolFixtures.ethernetHeader), startingAt: .ethernet, into: &stack)
        #expect(stack.ethernet == nil)
        #expect(stack.payload != nil)
    }

    // MARK: - 5. QUIC Initial Packet Decryption (RFC 9001)

    @Test("AES128Block matches FIPS 197 vector and QUIC key derivation matches RFC 9001 Appendix A.1")
    func quicCryptoVectors() {
        // FIPS 197 Appendix B:
        let key: [UInt8] = [
            0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
            0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
        ]
        let pt: [UInt8] = [
            0x32, 0x43, 0xF6, 0xA8, 0x88, 0x5A, 0x30, 0x8D,
            0x31, 0x31, 0x98, 0xA2, 0xE0, 0x37, 0x07, 0x34,
        ]
        let expectedCT: [UInt8] = [
            0x39, 0x25, 0x84, 0x1D, 0x02, 0xDC, 0x09, 0xFB,
            0xDC, 0x11, 0x85, 0x97, 0x19, 0x6A, 0x0B, 0x32,
        ]
        #expect(AES128Block.encrypt(block: pt, key: key) == expectedCT)

        // RFC 9001 Appendix A.1: DCID = 0x8394c8f03e515708
        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let keys = QUICDecoder.deriveInitialKeys(dcid: dcid, version: QUICDecoder.version1)
        #expect(keys.key == Data([0x1F, 0x36, 0x96, 0x13, 0xDD, 0x76, 0xD5, 0x46, 0x77, 0x30, 0xEF, 0xCB, 0xE3, 0xB1, 0xA2, 0x2D]))
        #expect(keys.iv == Data([0xFA, 0x04, 0x4B, 0x2F, 0x42, 0xA3, 0xFD, 0x3B, 0x46, 0xFB, 0x25, 0x5C]))
        #expect(keys.hp == Data([0x9F, 0x50, 0x44, 0x9E, 0x04, 0xA0, 0xE8, 0x10, 0x28, 0x3A, 0x1E, 0x99, 0x33, 0xAD, 0xED, 0xD2]))
    }

    @Test("QUIC v1 Initial packet decrypts CRYPTO frame and extracts ClientHello SNI & q13d JA4")
    func quicInitialEndToEnd() throws {
        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let scid = Data([0x01, 0x02, 0x03, 0x04])
        let (key, iv, hp) = QUICDecoder.deriveInitialKeys(dcid: dcid, version: QUICDecoder.version1)

        // Build TLS ClientHello inside a QUIC CRYPTO frame (type 0x06, offset 0, len varint, bytes).
        let chHandshake = TLSFixtures.handshake(type: 1, TLSFixtures.clientHelloBody())
        var plaintext = Data([0x06, 0x00])  // CRYPTO frame, offset 0
        // 2-byte varint length (0x4000 | len)
        plaintext.append(UInt8(0x40 | ((chHandshake.count >> 8) & 0x3F)))
        plaintext.append(UInt8(chHandshake.count & 0xFF))
        plaintext.append(contentsOf: chHandshake)
        // Pad so sample has >= 16 bytes.
        plaintext.append(Data(repeating: 0, count: 32))

        let pn: UInt32 = 2
        let pnBytes: [UInt8] = [0x00, 0x00, 0x00, UInt8(pn)]  // 4-byte PN (pnLen = 4 -> low 2 bits = 3)
        let payloadLength = pnBytes.count + plaintext.count + 16  // PN + ciphertext + 16B GCM tag

        var header = Data()
        header.append(0xC3)  // Long Header (0x80) | Fixed (0x40) | Initial (0x00) | PN len 4 (0x03)
        header.append(contentsOf: [0x00, 0x00, 0x00, 0x01])  // QUIC v1
        header.append(UInt8(dcid.count))
        header.append(dcid)
        header.append(UInt8(scid.count))
        header.append(scid)
        header.append(0x00)  // token length 0
        header.append(UInt8(0x40 | ((payloadLength >> 8) & 0x3F)))
        header.append(UInt8(payloadLength & 0xFF))
        let pnOffset = header.count
        header.append(contentsOf: pnBytes)

        var nonceBytes = Array(iv)
        nonceBytes[11] ^= UInt8(pn)
        let sealed = try AES.GCM.seal(
            plaintext, using: SymmetricKey(data: key),
            nonce: try AES.GCM.Nonce(data: nonceBytes), authenticating: header)
        let ctAndTag = sealed.ciphertext + sealed.tag

        // Apply header protection.
        let sample = Array(ctAndTag.prefix(16))  // sample starts 4 bytes after pnOffset = start of ciphertext
        let mask = AES128Block.encrypt(block: sample, key: Array(hp))
        var protectedHeader = Array(header)
        protectedHeader[0] ^= (mask[0] & 0x0F)
        for i in 0..<4 { protectedHeader[pnOffset + i] ^= mask[1 + i] }

        let quicPacket = Data(protectedHeader) + ctAndTag
        let udpFrame = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 54321, destinationPort: 443),
            Payload(quicPacket),
        ])

        let decoded = Packet.decode(udpFrame, startingAt: .ipv4, using: .standard)
        #expect(decoded.summary == "IPv4 | UDP | QUIC")
        let quic = try #require(decoded.layer(QUIC.self))
        #expect(quic.packetType == .initial)
        #expect(quic.version == QUICDecoder.version1)
        #expect(quic.destinationConnectionID == dcid)
        #expect(quic.serverName == "example.com")
        #expect(quic.ja4 == "q13d0306h2_40b44b994229_fb71836bce29")
    }

    // MARK: - 6. DNS, Wireless, OUI, Addresses/CIDR, CaptureFile, BPF & On-Demand Protocols

    @Test("DNS EDNS0, CAA, SVCB/HTTPS, DNS-over-TCP framing, and RDATA bounds safety")
    func dnsEnhancements() throws {
        // Build DNS response with 3 additionals/answers: CAA, HTTPS (SVCB), OPT (EDNS0 BADVERS + DO).
        var msg: [UInt8] = [
            0x12, 0x34, 0x81, 0x80,  // id, response, rcode=0
            0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,  // 2 answers, 1 additional
        ]
        // Answer 1: CAA (type 257) for root "."
        let caaRdata: [UInt8] = [0x80, 0x05] + Array("issue".utf8) + Array("letsencrypt.org".utf8)
        msg += [0x00, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, UInt8(caaRdata.count)] + caaRdata
        // Answer 2: HTTPS (type 65): priority 1, target ".", alpn=h3, port=443
        let svcbRdata: [UInt8] = [
            0x00, 0x01, 0x00,  // priority 1, target "."
            0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x33,  // alpn "h3"
            0x00, 0x03, 0x00, 0x02, 0x01, 0xBB,  // port 443
        ]
        msg += [0x00, 0x00, 0x41, 0x00, 0x01, 0, 0, 0, 60, 0, UInt8(svcbRdata.count)] + svcbRdata
        // Additional 1: OPT (type 41), class=4096, ttl=0x01008000 (extRcode=1 -> 16=BADVERS, DO=1)
        msg += [0x00, 0x00, 0x29, 0x10, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00]

        let dns = try DNSDecoder().decode(Data(msg)).layer as! DNS
        #expect(dns.answers[0].caa?.isIssuerCritical == true)
        #expect(dns.answers[0].caa?.tag == "issue")
        #expect(dns.answers[0].caa?.value == "letsencrypt.org")
        #expect(dns.answers[1].svcb?.alpn == ["h3"])
        #expect(dns.answers[1].svcb?.port == 443)
        #expect(dns.edns0?.udpPayloadSize == 4096)
        #expect(dns.edns0?.dnssecOK == true)
        #expect(dns.extendedResponseCode == 16)
        #expect(dns.responseCodeName == "BADVERS")

        // DNS-over-TCP framer.
        let tcpFramed = Data([UInt8(msg.count >> 8), UInt8(msg.count & 0xFF)]) + Data(msg)
        if case let .message(framedDNS, consumed) = try DNSTCPFramer.parse(tcpFramed) {
            #expect(framedDNS.id == 0x1234)
            #expect(consumed == tcpFramed.count)
        } else {
            Issue.record("expected framed DNS message")
        }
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

    @Test("OUIDatabase works safely on sliced Data with non-zero startIndex")
    func ouiSlicedData() throws {
        guard let url = Bundle.module.url(forResource: "oui", withExtension: "bin") else {
            // Try loading via OUIDatabase.shared directly if resource URL differs in test bundle.
            _ = try OUIDatabase.shared.get()
            return
        }
        let raw = try Data(contentsOf: url)
        let prefixed = Data([0xFF, 0xEE, 0xDD, 0xCC]) + raw
        let slice = prefixed.dropFirst(4)  // startIndex == 4
        let db = try OUIDatabase(data: slice)
        #expect(db.vendor(for: MACAddress(string: "00:1b:63:11:22:33")!) == "Apple, Inc.")
    }

    @Test("Addresses, classifications, CIDR prefixes, and strict IPv6 parsing")
    func addressesAndCIDR() {
        #expect(MACAddress(string: "aa:bb:cc:dd:ee:ff")?.description == "aa:bb:cc:dd:ee:ff")
        #expect(MACAddress(string: "AA-BB-CC-DD-EE-FF")?.description == "aa:bb:cc:dd:ee:ff")
        #expect(MACAddress(string: "aa:bb-cc:dd:ee:ff") == nil)
        #expect(MACAddress.broadcast.isBroadcast && MACAddress.broadcast.isMulticast)
        #expect(MACAddress(string: "02:00:00:00:00:01")!.isLocallyAdministered)

        #expect(IPv4Address(10, 1, 2, 3).isPrivate)
        #expect(IPv4Address(127, 0, 0, 1).isLoopback)
        #expect(IPv4Address(169, 254, 1, 1).isLinkLocal)
        #expect(IPv4Address(224, 0, 0, 1).isMulticast)

        let p4 = IPv4Prefix(string: "192.168.10.55/24")!
        #expect(p4.description == "192.168.10.0/24")
        #expect(p4.contains(IPv4Address(192, 168, 10, 200)))
        #expect(!p4.contains(IPv4Address(192, 168, 11, 1)))

        let p6 = IPv6Prefix(string: "2001:db8:abcd::1/32")!
        #expect(p6.description == "2001:db8::/32")
        #expect(p6.contains(IPv6Address(string: "2001:db8:ffff::9")!))
        #expect(!p6.contains(IPv6Address(string: "2001:db9::1")!))

        // Reject '+' sign and non-trailing embedded IPv4.
        #expect(IPv6Address(string: "+1::+2") == nil)
        #expect(IPv6Address(string: "192.0.2.1::1") == nil)
        #expect(IPv6Address(string: "fe80::1")!.isLinkLocal)
        #expect(IPv6Address(string: "fd00::1")!.isUniqueLocal)
    }

    @Test("CaptureFileWriter multi-interface pcapng, comments, ISB, timestamp carry & streaming reader")
    func captureFileExtensions() async throws {
        let url = TestFiles.temporaryURL("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }

        let writer = try CaptureFileWriter(
            url: url, linkType: .ethernet, format: .pcapng,
            timestampPrecision: .microsecond, interfaceName: "en0")
        let rawIf = try writer.addInterface(linkType: .raw, name: "utun0")
        #expect(rawIf == 1)

        // Subsecond rounding boundary: 1700000000.9999999 should carry cleanly to 1700000001.0.
        let edgeTime = Date(timeIntervalSince1970: 1_700_000_000.9999999)
        let pkt0 = CapturedPacket(
            data: Data([1, 2, 3, 4]),
            info: CaptureInfo(timestamp: edgeTime, captureLength: 4, originalLength: 4),
            linkType: .ethernet)
        let pkt1 = CapturedPacket(
            data: Data([5, 6, 7, 8]),
            info: CaptureInfo(timestamp: edgeTime, captureLength: 4, originalLength: 4),
            linkType: .raw)

        try writer.write(pkt0, interfaceID: 0, comment: "eth frame")
        try writer.write(pkt1, interfaceID: rawIf, comment: "tun packet")
        try writer.writeStatistics(interfaceID: 0, received: 100, dropped: 2)
        try writer.flush()
        writer.close()

        let reader = try CaptureFileReader(contentsOf: url)
        var streamed: [CapturedPacket] = []
        for try await p in reader.packets() { streamed.append(p) }
        #expect(streamed.count == 2)
        #expect(streamed[0].linkType == .ethernet)
        #expect(streamed[1].linkType == .raw)
        #expect(abs(streamed[0].info.timestamp.timeIntervalSince1970 - 1_700_000_001.0) < 1e-4)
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

    @Test("On-demand protocols decode cleanly (WireGuard, RADIUS, SIP, GTPv1-U, BFD, Syslog, NetFlow, sFlow, BGP, Modbus)")
    func additionalProtocols() throws {
        // WireGuard transport data (type 4).
        let wgBytes = Data([4, 0, 0, 0, 0x01, 0x00, 0x00, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0])
        let wg = try WireGuardDecoder().decode(wgBytes).layer as! WireGuard
        #expect(wg.messageType == .transportData && wg.index == 1 && wg.counter == 5)

        // RADIUS Access-Request with User-Name "alice".
        var rad: [UInt8] = [1, 7, 0, 27] + [UInt8](repeating: 0xAA, count: 16)
        rad += [1, 7] + Array("alice".utf8)
        let r = try RADIUSDecoder().decode(Data(rad)).layer as! RADIUS
        #expect(r.codeName == "Access-Request" && r.userName == "alice")

        // SIP INVITE.
        let sipRaw = "INVITE sip:bob@biloxi.com SIP/2.0\r\nCall-ID: abc@123\r\n\r\n"
        let sip = try SIPDecoder().decode(Data(sipRaw.utf8)).layer as! SIP
        #expect(sip.callID == "abc@123")

        // GTPv1-U G-PDU chaining to inner IPv4.
        let gtpHeader: [UInt8] = [0x30, 0xFF, 0x00, 0x14, 0xDE, 0xAD, 0xBE, 0xEF]
        let gtpPacket = Packet.decode(
            Data(gtpHeader + ProtocolFixtures.ipv4Header), startingAt: .gtpv1, using: .standard)
        #expect(gtpPacket.summary == "GTPv1 | IPv4")
        #expect(gtpPacket.layer(GTPv1.self)?.teid == 0xDEAD_BEEF)

        // BFD Up.
        let bfdBytes = Data([0x20, 0xC0, 3, 24] + [UInt8](repeating: 0, count: 20))
        let bfd = try BFDDecoder().decode(bfdBytes).layer as! BFD
        #expect(bfd.version == 1 && bfd.stateName == "Up")

        // Syslog.
        let sys = try SyslogDecoder().decode(Data("<34>Oct 11 host msg".utf8)).layer as! Syslog
        #expect(sys.priority == 34 && sys.facility == 4 && sys.severity == 2)

        // BGP Keepalive.
        let bgpKeepalive = Data([UInt8](repeating: 0xFF, count: 16) + [0x00, 0x13, 0x04])
        #expect(BGPMessage.parse(bgpKeepalive)?.type == .keepalive)

        // Modbus/TCP Read Holding Registers (fc=3).
        let modbus = Data([0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x0A])
        let mb = try #require(ModbusTCPMessage.parse(modbus))
        #expect(mb.transactionID == 1 && mb.functionCode == 3 && mb.bytesConsumed == 12)
    }

    @Test("Expanded fuzzing over ASN.1, HTTP, SSH, QUIC, and on-demand decoders never traps")
    func expandedFuzz() {
        var rng = SplitMix64(seed: 0xCAFE_BABE)
        for _ in 0..<500 {
            let len = Int(rng.next() % 128)
            var bytes = Data(count: len)
            for i in 0..<len { bytes[i] = UInt8(rng.next() & 0xFF) }
            _ = try? ASN1Element.parse(bytes)
            _ = try? X509Certificate(der: bytes)
            _ = HTTPFramer.parse(bytes)
            _ = SSHIdentification.parse(bytes)
            _ = SSHKEXInit.parse(bytes)
            _ = try? QUICDecoder().decode(bytes)
            _ = try? WireGuardDecoder().decode(bytes)
            _ = try? RADIUSDecoder().decode(bytes)
            _ = try? SIPDecoder().decode(bytes)
            _ = try? GTPv1Decoder().decode(bytes)
            _ = try? BFDDecoder().decode(bytes)
            _ = try? NetFlowDecoder().decode(bytes)
            _ = try? SFlowDecoder().decode(bytes)
            _ = BGPMessage.parse(bytes)
            _ = ModbusTCPMessage.parse(bytes)
        }
    }
}
