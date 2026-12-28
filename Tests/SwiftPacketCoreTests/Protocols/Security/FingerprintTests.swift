import Foundation
import Testing

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Fingerprints — JA4, JA4S, HASSH, Community ID")
struct FingerprintTests: PrivateAddresses {
    @Test("JA4 matches an independent computation of the client fixture")
    func ja4() {
        let hello = TLSDecoder.parseClientHello(Data(TLSFixtures.clientHelloBody()))
        let ja4 = try? #require(hello?.ja4)
        #expect(ja4 == "t13d0306h2_40b44b994229_fb71836bce29")
    }

    @Test("JA4S matches an independent computation of the server fixture")
    func ja4s() {
        let hello = TLSDecoder.parseServerHello(Data(TLSFixtures.serverHelloBody()))
        #expect(hello?.ja4s == "t1201h2_c02f_0b08e3dcc50f")
    }

    @Test("HASSH matches the MD5 of the client KEXINIT algorithm lists")
    func hassh() {
        let kexInit = SSHKEXInitTests.sampleKEXInit()
        #expect(kexInit.hassh == "ac29ecc577efbcf842470d0d7a1c9800")
    }

    @Test("Community ID matches the published reference vector, both directions")
    func communityID() {
        func tcpPacket(src: String, sport: UInt16, dst: String, dport: UInt16) -> Packet {
            var ip = ProtocolFixtures.ipv4Header
            ip[9] = 6  // TCP
            ip.replaceSubrange(12..<16, with: IPv4Address(string: src)!.octets)
            ip.replaceSubrange(16..<20, with: IPv4Address(string: dst)!.octets)
            let tcp: [UInt8] = [
                UInt8(sport >> 8), UInt8(sport & 0xFF), UInt8(dport >> 8), UInt8(dport & 0xFF),
                0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xFF, 0xFF, 0, 0, 0, 0,
            ]
            return Packet.decode(Data(ip + tcp), startingAt: .ipv4, using: .standard)
        }

        let forward = tcpPacket(src: "128.232.110.120", sport: 34855, dst: "66.35.250.204", dport: 80)
        let reverse = tcpPacket(src: "66.35.250.204", sport: 80, dst: "128.232.110.120", dport: 34855)
        #expect(forward.communityID() == "1:LQU9qZlK+B5F3KDmev6m5PMibrg=")
        #expect(forward.communityID() == reverse.communityID())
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

    @Test("JA4 counts are two digits and stop at 99", arguments: [(0, "00"), (9, "09"), (10, "10"), (99, "99"), (150, "99")])
    func ja4Counts(count: Int, expected: String) throws {
        var body = TLSFixtures.u16(0x0303) + [UInt8](repeating: 0, count: 32) + [0]
        body += TLSFixtures.u16(0x00FF) + [0]
        let extensions = (0..<count).flatMap { TLSFixtures.ext(0x4000 + UInt16($0), []) }
        body += TLSFixtures.u16(UInt16(extensions.count)) + extensions
        let hello = try #require(TLSDecoder.parseServerHello(Data(body)))
        #expect(hello.extensionTypes.count == count)
        #expect(hello.ja4s.hasPrefix("t12\(expected)00_00ff_"))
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

    @Test("SP-20..SP-24: JA4T/JA4TS, JA4X, JA4H, JA4SSH, and DHCPv4/v6 fingerprints")
    func fingerprints() throws {
        // SP-20: JA4T / JA4TS
        // Options: MSS(2)=1460, SACKPermitted(4), Timestamp(8), NOP(1), WScale(3)=7
        let tcpOpts = Data([
            2, 4, 0x05, 0xB4,
            4, 2,
            8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
            1,
            3, 3, 7,
        ])
        let syn = TCP(sourcePort: 50000, destinationPort: 443, window: 64240, options: tcpOpts, flags: [.syn])
        #expect(syn.mss == 1460)
        #expect(syn.windowScale == 7)
        #expect(syn.ja4t == "64240_2-4-8-1-3_1460_7")
        #expect(syn.ja4ts == "64240_2-4-8-1-3_1460_7")

        let noOpts = TCP(sourcePort: 50000, destinationPort: 443, window: 8192, flags: [.syn])
        #expect(noOpts.ja4t == "8192_00_00_00")

        // SP-22: JA4H
        let reqBytes = Data(
            "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Test\r\nAccept-Language: en-US,en;q=0.9\r\nReferer: https://ref.example\r\nCookie: z=1; a=2\r\n\r\n"
                .utf8)
        guard case let .message(httpReq) = HTTPFramer.parse(reqBytes) else {
            Issue.record("Expected HTTP request"); return
        }
        let ja4h = try #require(httpReq.ja4h)
        // Method=ge, Ver=11, Cookie=c, Referer=r, Count=03 (Host, User-Agent, Accept-Language), Lang=enus
        #expect(ja4h.hasPrefix("ge11cr03enus_"))
        #expect(ja4h.split(separator: "_").count == 4)

        // SP-23: JA4SSH
        #expect(JA4SSH.mode(of: [36, 72, 36, 72, 100]) == 36)  // tie broken by smaller length
        #expect(
            JA4SSH.fingerprint(
                clientModePacketLength: 36, serverModePacketLength: 72,
                clientPackets: 100, serverPackets: 100,
                clientAckPackets: 50, serverAckPackets: 0) == "c36s72_c100s100_c50s0")

        // SP-24: DHCPv4 & DHCPv6 fingerprints
        let dhcp4 = DHCPv4(
            transactionID: 1,
            options: [
                DHCPOption(code: 53, value: Data([1])),
                DHCPOption(code: 55, value: Data([1, 3, 6, 15, 28, 51, 58, 59])),
                DHCPOption(code: 60, value: Data("MSFT 5.0".utf8)),
            ])
        #expect(dhcp4.parameterRequestList == [1, 3, 6, 15, 28, 51, 58, 59])
        #expect(dhcp4.fingerprint == "1,3,6,15,28,51,58,59")
        #expect(dhcp4.vendorClassIdentifier == "MSFT 5.0")

        let dhcp6 = DHCPv6(
            messageType: 1, transactionID: 0x123456,
            options: [
                DHCPv6Option(code: 1, value: Data([0, 1])),
                DHCPv6Option(code: 6, value: Data([0, 23, 0, 24])),  // DNS servers + domain search
            ])
        #expect(dhcp6.optionRequestList == [23, 24])
        #expect(dhcp6.fingerprint == "1:1,6:23,24")
    }

    @Test("SP-21: X509Certificate.ja4x hashes issuer, subject, and extension OIDs")
    func ja4xFingerprint() throws {
        // Build a minimal valid v3 DER X.509 certificate with 1 extension (basicConstraints 2.5.29.19)
        func tlv(_ tag: UInt8, _ content: Data) -> Data {
            var out = Data([tag])
            if content.count < 128 {
                out.append(UInt8(content.count))
            } else {
                out.append(0x82)
                out.append(UInt8(content.count >> 8))
                out.append(UInt8(content.count & 0xFF))
            }
            out.append(content)
            return out
        }
        let oidCN = tlv(0x06, Data([0x55, 0x04, 0x03]))
        let oidBC = tlv(0x06, Data([0x55, 0x1D, 0x13]))
        let oidSHA256RSA = tlv(0x06, Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]))
        let oidEd25519 = tlv(0x06, Data([0x2B, 0x65, 0x70]))

        let rdnCN = tlv(0x31, tlv(0x30, oidCN + tlv(0x0C, Data("example.com".utf8))))
        let name = tlv(0x30, rdnCN)
        let algID = tlv(0x30, oidSHA256RSA + tlv(0x05, Data()))
        let validity = tlv(0x30, tlv(0x17, Data("250101000000Z".utf8)) + tlv(0x17, Data("300101000000Z".utf8)))
        let spki = tlv(0x30, tlv(0x30, oidEd25519) + tlv(0x03, Data([0x00]) + Data(repeating: 1, count: 32)))
        let bcExt = tlv(0x30, oidBC + tlv(0x04, tlv(0x30, Data())))
        let exts = tlv(0xA3, tlv(0x30, bcExt))

        let tbs = tlv(0x30, tlv(0xA0, tlv(0x02, Data([0x02]))) + tlv(0x02, Data([0x01])) + algID + name + validity + name + spki + exts)
        let certDER = tlv(0x30, tbs + algID + tlv(0x03, Data([0x00, 0x01])))

        let cert = try X509Certificate(der: certDER)
        #expect(cert.extensionOIDs == ["2.5.29.19"])
        let parts = cert.ja4x.split(separator: "_")
        #expect(parts.count == 3)
        #expect(parts[0] == parts[1])  // self-issued -> same issuer & subject OID list
        #expect(parts[2] != "000000000000")
    }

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

    @Test("JA4 and JA4S take the ALPN characters from the raw bytes", arguments: [
        ([], "00"), ([0x68], "hh"), ([0x68, 0x32], "h2"), ([0xAB], "ab"), ([0xAB, 0xCD], "ad"),
        ([0x30, 0xAB], "3b"), ([0x30, 0x31, 0xAB, 0xCD], "3d"), ([0x30, 0xAB, 0xCD, 0x31], "01"),
    ] as [([UInt8], String)])
    func ja4ALPNBytes(value: [UInt8], expected: String) throws {
        let list = [UInt8(value.count)] + value
        let alpn = TLSFixtures.ext(16, TLSFixtures.u16(UInt16(list.count)) + list)
        let client = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: alpn)))
        #expect(client.ja4.hasPrefix("t12i0101\(expected)_"))

        var server = TLSFixtures.u16(0x0303) + [UInt8](repeating: 0, count: 32) + [0]
        server += TLSFixtures.u16(0x00FF) + [0]
        server += TLSFixtures.u16(UInt16(alpn.count)) + alpn
        let hello = try #require(TLSServerHello.parse(Data(server)))
        #expect(hello.ja4s.hasPrefix("t1201\(expected)_"))
    }

    @Test("JA4 writes DTLS versions as d1, d2 and d3", arguments: [
        (UInt16(0xFEFF), "d1"), (0xFEFD, "d2"), (0xFEFC, "d3"),
    ])
    func ja4DTLSVersions(version: UInt16, expected: String) throws {
        let versions = TLSFixtures.ext(43, [2] + TLSFixtures.u16(version))
        let body = TLSFixtures.clientHello(version: 0xFEFD, isDTLS: true, extensions: versions)
        let client = try #require(TLSClientHello.parse(body, isDTLS: true))
        #expect(client.ja4(transport: .dtls).hasPrefix("d\(expected)i0101"))

        var server = TLSFixtures.u16(version) + [UInt8](repeating: 0, count: 32) + [0]
        server += TLSFixtures.u16(0x1301) + [0]
        let hello = try #require(TLSServerHello.parse(Data(server)))
        #expect(hello.ja4s(transport: .dtls).hasPrefix("d\(expected)0000_"))
    }

    @Test("JA4 marks a domain whenever the SNI extension is present")
    func ja4EmptySNIExtension() throws {
        let body = TLSFixtures.clientHello(extensions: TLSFixtures.ext(0, []))
        let hello = try #require(TLSClientHello.parse(body))
        #expect(hello.serverName == nil)
        #expect(hello.ja4.hasPrefix("t12d010100_"))
    }

    @Test("JA4 ignores GREASE signature algorithms")
    func ja4GREASESignatureAlgorithms() throws {
        func ja4(_ algorithms: [UInt16]) throws -> String {
            let list = algorithms.flatMap(TLSFixtures.u16)
            let content = TLSFixtures.u16(UInt16(list.count)) + list
            let body = TLSFixtures.clientHello(extensions: TLSFixtures.ext(13, content))
            return try #require(TLSClientHello.parse(body)).ja4
        }
        #expect(try ja4([0x2A2A, 0x0403, 0x0804]) == ja4([0x0403, 0x0804]))
        #expect(try ja4([0x2A2A]) == ja4([]))
    }

    @Test("JA4T lists the End of Option List and its padding")
    func ja4tEndOfOptionList() {
        // The options of a macOS / iOS SYN.
        var options: [UInt8] = [2, 4, 0x05, 0xB4, 1, 3, 3, 6, 1, 1]
        options += [8, 10, 0, 0, 0, 1, 0, 0, 0, 0]
        options += [4, 2, 0, 0]
        let syn = TCP(
            sourcePort: 50000, destinationPort: 443, window: 65535, options: Data(options), flags: [.syn])
        #expect(syn.ja4t == "65535_2-1-3-1-1-8-4-0-0_1460_6")
        #expect(syn.parsedOptions.map(\.kind) == [2, 1, 3, 1, 1, 8, 4])
    }

    @Test("JA4X covers names that are not text and OIDs with 128-bit components")
    func ja4xUnusualEntries() throws {
        func hash(_ text: String) -> String {
            SHA256.hash(data: Data(text.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined()
        }
        let der = X509Fixtures.der
        let uuidOID: [UInt8] = [0x69, 0x82] + [UInt8](repeating: 0x80, count: 17) + [0x00]
        let uuidExtension = der(0x30, der(0x06, uuidOID) + der(0x04, [5, 0]))
        let constraints = der(0x30, der(0x06, [0x55, 0x1D, 0x13]) + der(0x04, [0x30, 0]))
        let cert = try X509Certificate(
            der: X509Fixtures.certificate(
                issuerCommonName: der(0x03, [0, 0xAB]), extensions: uuidExtension + constraints))

        let uuidHex = "6982" + String(repeating: "80", count: 17) + "00"
        #expect(cert.ja4x == "\(hash("550403"))_\(hash("550403"))_\(hash(uuidHex + ",551d13"))")
        #expect(cert.extensionOIDs == ["2.25.170141183460469231731687303715884105728", "2.5.29.19"])
    }
}
