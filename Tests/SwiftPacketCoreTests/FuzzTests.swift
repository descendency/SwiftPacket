import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

/// Hardening tests: the decoder's core promise is that it never traps, no matter
/// how malformed the input. These tests exercise that by throwing large volumes
/// of random, truncated, and mutated bytes at the decode path. Because a trap
/// aborts the whole test process, *reaching the assertions at all* is most of
/// the guarantee; the assertions add invariant checks on top.
@Suite("Decoder fuzzing and hardening")
struct FuzzTests {

    private static let linkTypes: [LinkType] = [.ethernet, .raw, .null, .loop, LinkType(rawValue: 9999)]

    private static func capture(_ bytes: Data, link: LinkType) -> CapturedPacket {
        let info = CaptureInfo(
            timestamp: .init(timeIntervalSince1970: 0),
            captureLength: bytes.count,
            originalLength: bytes.count
        )
        return CapturedPacket(data: bytes, info: info, linkType: link)
    }

    // Decoding must always terminate with a well-formed packet, and any decoded
    // packet must be re-serializable without trapping.
    private static func check(_ bytes: Data, link: LinkType) {
        let packet = capture(bytes, link: link).decoded(using: .standard)
        #expect(packet.layers.count <= 32)
        _ = packet.summary
        _ = packet.networkLayer
        _ = packet.transportLayer
        // Every layer type is serializable; re-serialization must not trap.
        _ = try? packet.serializedData(options: SerializeOptions(fixLengths: false, computeChecksums: false))
    }

    @Test("random bytes never trap the decoder")
    func randomBytes() {
        var rng = SplitMix64(seed: 0xDEAD_BEEF)
        for _ in 0..<5000 {
            let length = Int(rng.next() % 256)
            var bytes = Data(count: length)
            for index in 0..<length {
                bytes[index] = UInt8(rng.next() & 0xFF)
            }
            let link = Self.linkTypes[Int(rng.next() % UInt64(Self.linkTypes.count))]
            Self.check(bytes, link: link)
        }
    }

    @Test("every truncation of a real packet decodes safely")
    func truncation() {
        let full = Data(
            ProtocolFixtures.ethernetHeader
                + ProtocolFixtures.ipv4Header
                + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery
        )
        for length in 0...full.count {
            Self.check(full.prefix(length), link: .ethernet)
        }
    }

    @Test("single-byte mutations of a real packet decode safely")
    func mutation() {
        let base = Array(
            Data(
                ProtocolFixtures.ethernetHeader
                    + ProtocolFixtures.ipv4Header
                    + ProtocolFixtures.udpHeader
                    + ProtocolFixtures.dnsQuery
            )
        )
        for index in base.indices {
            for delta: UInt8 in [0x01, 0x7F, 0x80, 0xFF] {
                var mutated = base
                mutated[index] = base[index] &+ delta
                Self.check(Data(mutated), link: .ethernet)
            }
        }
    }

    @Test("a self-referential DNS compression pointer terminates")
    func dnsCompressionLoop() throws {
        // Header (qd=1) then a name that is a pointer to offset 12 — itself.
        var bytes = Data([
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ])
        bytes.append(contentsOf: [0xC0, 0x0C])  // pointer -> offset 12 (this pointer)

        // Decoding must return (with a failure), not hang.
        let packet = Self.capture(bytes, link: .ethernet)
        let result = packet.decoded(using: DecoderRegistry.standard)
        _ = result.summary  // reaching here means it terminated

        // And decoding the DNS message directly surfaces a thrown error.
        #expect(throws: DecodingError.self) {
            _ = try DNSDecoder().decode(bytes)
        }
    }

    @Test("random DNS-shaped messages never trap")
    func randomDNS() {
        var rng = SplitMix64(seed: 0x1234_5678)
        for _ in 0..<2000 {
            let length = Int(rng.next() % 128)
            var bytes = Data(count: length)
            for index in 0..<length {
                bytes[index] = UInt8(rng.next() & 0xFF)
            }
            _ = try? DNSDecoder().decode(bytes)
        }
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
            _ = OCSPRequest(der: bytes)
            _ = OCSPResponse(der: bytes)
            _ = PortableExecutable(Data("MZ".utf8) + bytes)
            _ = HTTPFramer.parse(bytes)
            _ = SSHIdentification.parse(bytes)
            _ = SSHKEXInit.parse(bytes)
            _ = try? QUICDecoder().decode(bytes)
            _ = try? WireGuardDecoder().decode(bytes)
            _ = try? RADIUSDecoder().decode(bytes)
            _ = SNMPMessage.parse(Data([0x30, UInt8(bytes.count & 0x7F), 2, 1, UInt8(bytes.count & 3), 4]) + bytes)
            _ = try? SIPDecoder().decode(bytes)
            _ = try? CoAPDecoder().decode(bytes)
            _ = try? CoAPDecoder().decode(Data([0x40, 1, 0, 1]) + bytes)
            _ = try? KerberosDecoder().decode(bytes)
            _ = SIPFramer.parse(bytes)
            _ = SyslogTCPFramer.parse(bytes)
            _ = TACACSPlusPacket.parse(bytes)
            for type in [TACACSPlusPacket.PacketType.authentication, .authorization, .accounting] {
                for sequence: UInt8 in 1...3 {
                    _ = try? TACACSPlusMessage(type: type, sequenceNumber: sequence, body: bytes)
                }
            }
            _ = try? GTPv1Decoder().decode(bytes)
            _ = try? BFDDecoder().decode(bytes)
            _ = try? NetFlowDecoder().decode(bytes)
            for format: UInt8 in 1...5 {
                // One sample with so many records, in a valid header.
                let start: [UInt8] = [0, 0, 0, 5, 0, 0, 0, 1, 10, 0, 0, 1] + [UInt8](repeating: 0, count: 15)
                let size = Data([1, 0, 0, 0, format, 0, 0, UInt8(bytes.count >> 8), UInt8(truncatingIfNeeded: bytes.count)])
                let layer = try? SFlowDecoder().decode(Data(start) + size + bytes).layer as? SFlow
                _ = try? layer?.samples()
            }
            _ = BGPMessage.parse(bytes)
            _ = ModbusTCPMessage.parse(bytes)
            _ = RPCMessage.parse(bytes)
            for procedure: UInt32 in 0..<24 {
                for version: UInt32 in 1...4 {
                    _ = try? PortMapperCall(version: version, procedure: procedure, bytes)
                    _ = try? PortMapperReply(version: version, procedure: procedure, bytes)
                    _ = try? NFSMountReply(version: version, procedure: procedure, bytes)
                }
                _ = try? NFS3.Call(procedure: procedure, bytes)
                _ = try? NFS3.Reply(procedure: procedure, bytes)
                _ = NFS2.names(procedure: procedure, bytes)
            }
            _ = try? NFS4Compound(call: Data(count: 11) + bytes)
            _ = RloginRequest.parse(Data([0]) + bytes)
            _ = RemoteShellRequest.parse(Data([0x30, 0]) + bytes)
            for type: UInt8 in 0x10...0x16 { _ = NetBIOSDatagram.parse(Data([type]) + bytes) }
            for type: UInt8 in 0x80...0x86 { _ = NetBIOSSessionMessage.parse(Data([type, 0, 0, 20]) + bytes) }
            for code: UInt8 in 0...16 { _ = BrowserMessage(Data([code]) + bytes) }
            _ = MailslotMessage.parse(Data([0xFF, 0x53, 0x4D, 0x42, 0x25]) + Data(count: 27) + Data([17]) + bytes)
            for type: UInt16 in 32...33 { _ = NetBIOSRecord(DNSResourceRecord(name: "", type: type, rdata: bytes)) }
            _ = NCPMessage.parse(Data("DmdT".utf8) + Data([0, 0, 0, 40]) + bytes)
            _ = NCPMessage.parse(Data("tNcP".utf8) + Data([0, 0, 0, 40]) + bytes)
            for start in ["", "d", "l", "i", "d1:ad2:id", "d1:t2:aa1:y1:r1:r"] { _ = Bencode.parse(Data(start.utf8) + bytes) }
            _ = BitTorrentDHTMessage.parse(Data("d1:ad2:id".utf8) + bytes + Data("e".utf8))
            _ = BitTorrentTrackerReply(Data("d8:intervali1e5:peers".utf8) + bytes)
            _ = BitTorrentMessage(bytes)
            for type: UInt8 in [0, 1, 2, 0x30, 0x40, 0x80, 0x81, 0x99] {
                _ = GnutellaMessage.parse(Data(count: 16) + Data([type, 3, 0, UInt8(bytes.count & 31), 0, 0, 0]) + bytes)
            }
            _ = GnutellaHandshake.parse(Data("GNUTELLA/0.6 200 OK\r\n".utf8) + bytes)
            _ = (RDPFramer.parse(bytes), RDPFramer.parse(Data([3, 0, 0, 7]) + bytes), CredSSPMessage.parse(bytes))
            _ = (RDPClientInfo(bytes), RDPEUDPHandshake(bytes))
            readMessaging(bytes)
        }
    }

    /// MQTT, RFB, IRC and XMPP.
    private func readMessaging(_ data: Data) {
        if let packet = MQTTPacket.parse(data) {
            _ = packet.connect
            for version: UInt8 in [4, 5] {
                _ = (packet.connectAnswer(version: version), packet.publish(version: version))
                _ = (packet.acknowledgment(version: version), packet.subscribe(version: version))
                _ = (packet.unsubscribe(version: version), packet.subscribeAnswer(version: version))
                _ = packet.reason(version: version)
            }
        }
        _ = (RFBVersion.parse(data), RFBServerInit.parse(data), RFBAppleChallenge.parse(data))
        _ = IRCMessage.parse(String(decoding: data, as: UTF8.self))?.directOffer
        _ = IRCDirectOffer("DCC SEND " + String(decoding: data, as: UTF8.self))
        var rest = data
        while case .token(_, let size) = XMPPToken.read(rest) {
            #expect(size > 0 && size <= rest.count)
            rest = rest.dropFirst(size)
        }
    }

    private let kerberosRequest = hexBytes(
        """
        6a81c23081bfa103020105a20302010aa330302e3019a103020102a2120410300ea003020112a207040570726f6f663011a104
        02020080a20904073005a0030101ffa48180307ea00703050040810010a1123010a003020101a10930071b05616c696365a20e
        1b0c4558414d504c452e54455354a511180f32303337303931333032343830355aa706020412345678a80930070201120202ff
        79a911300f300da003020102a10604040a010001ab17301561133011a003020105a1041b024558a2043002a000
        """)
    private let ldapSearch = hexBytes(
        """
        30819e020107636d040a64633d6578616d706c650a01020a010002010a020105010100a04aa315040b6f626a656374436c6173
        730406706572736f6ea211a40f0402636e3009800161810162820163a114a5080403756964040135a6080403756964040139a4
        0804046d61696c300030040402636ea02a30280416312e322e3834302e3131333535362e312e342e333139010101040b300902
        016404046e657874
        """)

    @Test("Deterministic fuzzing across DTLS, HTTP2/HPACK, HTTPChunk, SSH, SMB2/NTLM, Kerberos, LDAP, PG/MySQL/RESP, OSPFv3, LLDP never traps")
    func fuzzNewParsers() {
        var rng: UInt64 = 0x9E37_79B9_7F4A_7C15
        func nextByte() -> UInt8 {
            rng ^= rng << 13
            rng ^= rng >> 7
            rng ^= rng << 17
            return UInt8(truncatingIfNeeded: rng)
        }
        for i in 0..<250 {
            let len = i % 96
            var bytes = [UInt8](repeating: 0, count: len)
            for j in 0..<len { bytes[j] = nextByte() }
            let data = Data(bytes)

            _ = try? DTLSDecoder().decode(data)
            _ = try? QUICDecoder().decode(data)
            _ = QUICDecoder.decryptServerInitial(packet: data, clientDCID: data.prefix(8), version: 1)
            _ = TLSClientHello.parse(data)
            _ = TLSServerHello.parse(data)
            _ = HTTPChunkFramer.parseChunk(data)
            _ = HTTP2Framer.parseFrame(data)
            var hpackTable = HPACKDynamicTable()
            _ = try? HPACKDecoder.decode(data, dynamicTable: &hpackTable)
            _ = SSHBinaryPacket.parse(data)
            _ = SSHKEXDHReply.parsePayload(data)
            _ = try? LinuxSLL2Decoder().decode(data)
            _ = SMTPFramer.parse(data)
            _ = FTPFramer.parse(data)
            _ = IMAPFramer.parse(data)
            _ = POP3Framer.parse(data)
            _ = NTLMMessage.parse(data)
            // Every command in both directions, with the places in the body after the header.
            for command in 0..<19 as Range<UInt8> {
                for flags in [0, 1] as [UInt8] {
                    let start = hexBytes("fe534d42 4000 0000 00000000") + Data([command, 0, 0, 0, flags]) + Data(count: 47)
                    _ = SMB2Message.parse(start + data)?.contents
                    if data.count > 8 {
                        // Small numbers reach the parts that places and sizes point to.
                        _ = SMB2Message.parse(start + Data(data.map { $0 & 0x63 * ($0 & 1) }))?.contents
                    }
                }
            }
            for level in 0..<48 as Range<UInt8> {
                for type in 1...3 as ClosedRange<UInt8> { _ = SMB2Information.parse(data, .init(type: type, level: level)) }
                _ = SMB2DirectoryEntry.parse(data, level: level)
            }
            for code in [0x0006_0194, 0x0011_C017, 0x0014_0204, 0x0014_0078, 0x0014_40F2, 0x0014_01FC] as [UInt32] {
                for isReply in [false, true] { _ = SMB2ControlData.parse(data, code: code, isReply: isReply) }
            }
            for type in 0..<20 as Range<UInt8> {
                _ = DCERPCMessage.parse([5, 0, type, 3, 0x10, 0, 0, 0, UInt8(16 + data.count), 0, 0, 0, 0, 0, 0, 0] + data)
            }
            _ = (SMB2Change.parse(data), SMB1Negotiate.parse(hexBytes("ff534d42 72") + Data(count: 27) + data), SPNEGOToken.parse(data))
            // Whole messages with one or two changed bytes.
            for fixture in [kerberosRequest, ldapSearch] {
                var changed = fixture
                for _ in 0...(i % 2) { changed[Int(nextByte()) % changed.count] = nextByte() }
                _ = (KerberosMessage.parse(changed)?.contents, LDAPMessage.parse(changed)?.body, LDAPMessage.parse(changed)?.controls)
            }
            for type in [1, 2, 3, 11, 19, 128, 129, 133, 136, 138, 165, 167] as [Int32] {
                _ = KerberosPreauthentication(type: type, value: data).content
            }
            for type in Array(0...64) + [99, 108, 109, 249, 250, 256, 257] as [UInt16] {
                _ = DNSResourceRecord(name: "a", type: type, rdata: data).content
            }
            for code in 0..<20 as Range<UInt16> { _ = DNSEDNSOption(code: code, data) }
            // Messages of TLS, frames of HTTP/2, HTTP/3 and QUIC, and what they carry.
            for version in [0x0303, 0x0304] as [UInt16] {
                for type in 0..<26 as Range<UInt8> {
                    var reader = TLSHandshakeReader(version: version, cipherSuite: i % 2 == 0 ? 0xC02F : 0x0033)
                    _ = reader.receive(Data([type, 0, UInt8(data.count >> 8), UInt8(data.count & 0xFF)]) + data)
                }
            }
            var http2 = HTTP2Connection()
            _ = try? http2.receive(HTTP2.connectionPreface, fromServer: false)
            for type in 0..<18 as Range<UInt8> {
                let head = Data([0, UInt8(data.count >> 8), UInt8(data.count & 0xFF), type, nextByte(), 0, 0, 0, 1])
                _ = try? http2.receive(head + data, fromServer: type % 2 == 0)
                var http3 = HTTP3Connection()
                _ = http3.receive(hexBytes("00 04 03 01 40dc"), streamID: 3, fromServer: true)
                _ = http3.receive(hexBytes("02 3fbd01") + data, streamID: 6, fromServer: false)
                _ = http3.receive(Data([type, UInt8(data.count & 0x3F)]) + data, streamID: 0, fromServer: false, isFinal: true)
            }
            for type in 0..<0x34 as Range<UInt8> { _ = QUICFrame.parseAll(Data([type]) + data) }
            _ = (try? GRPCMessage.parse(data), try? WebSocketFrame.parse(data), try? HTTP3Datagram.parse(data))
            _ = (try? QPACKDecoderInstruction.parse(data), QUICTransportParameters.parse(data).preferredAddress)
            _ = QUICTransportParameters.parse(data).versionInformation
            var quic = QUICConnection()
            for first in [0x40, 0xC0, 0xD0, 0xF0] as [UInt8] {
                _ = quic.receive(Data([first, 0, 0, 0, 1]) + data, fromServer: i % 2 == 0)
                _ = quic.receive(Data([first, 0, 0, 0, 0]) + data, fromServer: i % 2 == 0)
            }
            for method in [nil, .password(""), .publicKey(algorithm: "", key: Data(), signature: nil), .keyboardInteractive(submethods: "")] as [SSHAuthMethod?] {
                for type in 0...255 as ClosedRange<UInt8> { _ = try? SSHMessage.parse(Data([type]) + data, method: method) }
            }
            for name in ["pty-req", "x11-req", "env", "exit-signal"] {
                _ = try? SSHMessage.parse(Data([98, 0, 0, 0, 0, 0, 0, 0, UInt8(name.utf8.count)]) + Data(name.utf8) + Data([1]) + data)
            }
            for type in 0...255 as ClosedRange<UInt8> { _ = try? SFTPPacket.parse(Data([0, 0, 0, UInt8(data.count & 0x7F), type]) + data) }
            _ = (try? SCPMessage.parse(data), try? SCPMessage.parse(Data("C".utf8) + data + Data([10])))
            var ssh = SSHConnection()
            _ = ssh.receive(Data("SSH-2.0-a\r\n".utf8) + data, fromServer: i % 2 == 0)
            // Mail, calls, the web and flow records.
            fuzzText(data, i)
            _ = PostgreSQLFramer.parseStartup(data)
            _ = PostgreSQLFramer.parseMessage(data)
            if let mp = MySQLPacket.parse(data) {
                _ = mp.parseInitialHandshake()
                _ = mp.parseHandshakeResponse()
                _ = mp.comQuerySQL
            }
            // One session of each protocol, with the bytes on both sides and in several states.
            var mysql = MySQLSession()
            for (fromServer, start) in [(true, hexBytes("0a3800") + Data(count: 40)), (false, hexBytes("00a29b09") + Data(count: 36))] {
                _ = mysql.receive(MySQLPacket(sequenceID: 0, payload: start, bytesConsumed: 0), fromServer: fromServer)
            }
            _ = mysql.receive(MySQLPacket(sequenceID: 0, payload: hexBytes("00000002000000"), bytesConsumed: 0), fromServer: true)
            for command in 0..<36 {
                _ = mysql.receive(MySQLPacket(sequenceID: 0, payload: Data([UInt8(command)]) + data, bytesConsumed: 0), fromServer: false)
                for first in [0, 1, 2, 0xfb, 0xfe, 0xff] as [UInt8] {
                    _ = mysql.receive(MySQLPacket(sequenceID: 0, payload: Data([first]) + data, bytesConsumed: 0), fromServer: true)
                }
            }
            var postgres = PostgreSQLSession()
            _ = postgres.receive(data, fromServer: false)
            _ = postgres.receive(hexBytes("00000009 00030000 00"), fromServer: false)
            for type in 0x30..<0x7b as Range<UInt8> {
                let message = Data([type, 0, 0, 0, UInt8(4 + data.count)]) + data
                _ = postgres.receive(message, fromServer: true)
                _ = postgres.receive(message, fromServer: false)
            }
            for code in 0...255 as ClosedRange<UInt8> { _ = DHCPOptionValue(code: code, bytes: data) }
            for format in [Inflate.Format.raw, .zlib, .gzip] { _ = Inflate.expand(data, format) }
            if let ntp = try? NTPDecoder().decode(data).layer as? NTP {
                _ = (ntp.extensions, ntp.authenticator, ntp.encryptedExtensions(key: data.prefix(32)))
                _ = (ntp.control?.variables, ntp.control?.associations, ntp.privateMessage?.hosts)
            }
            for start in ["<1>1 - - - - - ", "<1>Nov 14 22:13:20 a ", "CEF:0|", "LEEF:2.0|a|b|c|d|x", "<1>1 2023-11-14T22:13:20"] {
                _ = (try? SyslogDecoder().decode(Data(start.utf8) + data).layer as? Syslog)?.contents
            }
            for type in 1...5 as ClosedRange<UInt8> {
                let bytes = Data(repeating: 0xff, count: 16) + Data([0, UInt8(19 + data.count), type]) + data
                if let message = BGPMessage.parse(bytes) {
                    _ = (message.open, message.update(), message.notification, message.routeRefresh)
                }
            }
            for function in 0...255 as ClosedRange<UInt8> {
                let bytes = Data([0, 0, 0, 0, 0, UInt8(2 + data.count), 1, function]) + data
                if let message = ModbusTCPMessage.parse(bytes) {
                    _ = (message.body(isRequest: true), message.body(isRequest: false))
                }
            }
            for start in [0x10, 0x20, 0x32, 0x40, 0x82, 0x90, 0xa2, 0xb0, 0xe0] as [UInt8] {
                readMessaging(Data([start, UInt8(min(data.count, 127))]) + data)
            }
            readMessaging(Data("<a b='".utf8) + data + Data("'>".utf8))
            _ = RESPFramer.parse(data)
            _ = try? OSPFDecoder().decode(data)
            _ = try? LLDPDecoder().decode(data)
            _ = ICMPv6(type: 137, code: 0, payload: data).redirect
            _ = ICMPv6(type: 134, code: 0, payload: data).routerAdvertisement
        }
    }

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

    /// Gives bytes to the parsers of protocols that are text, in several states.
    private func fuzzText(_ data: Data, _ round: Int) {
        let text = String(decoding: data, as: UTF8.self)
        let line = Data([10])
        for type in ["multipart/mixed; boundary=a", "message/rfc822", "message/delivery-status", "text/plain; charset*0*=x''%"] {
            let message = MIMEEntity(Data("Content-Type: \(type)\nContent-Transfer-Encoding: quoted-printable\n\n--a\n".utf8) + data + Data("\n--a--".utf8))
            _ = (message.allParts.map(\.body), message.reportFields, message.signature?.kind, message.text)
        }
        _ = (MIMEEntity(data).allParts, MIMEValue(text), MIMEText.headerText("=?utf-8?q?" + text + "?= =?"), MailAddress.parseList(text))
        _ = (DKIMSignature("a=rsa-sha256;d=;s=;h=;bh=;b=;l=" + text)?.matchesBody(of: MIMEEntity(data)), DotTerminatedText.parse(data))
        _ = (PGPArmor.parse(Data("-----BEGIN PGP X-----\n\n".utf8) + data + Data("\n-----END PGP X-----".utf8)), ContentLineComponent.parse(text))
        for name in ["PLAIN", "LOGIN", "CRAM-MD5", "SCRAM-SHA-1", "OAUTHBEARER", "XOAUTH2"] {
            var login = SASLExchange(mechanism: name, initialResponse: data)
            login.add(text, fromServer: true)
            _ = (login.username, login.password, login.bearerToken, login.scramParameters?.salt, login.isAuthentic(password: ""), login.authorizationIdentity)
        }
        var smtp = SMTPConnection()
        var pop3 = POP3Connection()
        var imap = IMAPConnection()
        var ftp = FTPConnection()
        for (server, client) in [("220 a", "EHLO a"), ("250-a", "AUTH LOGIN"), ("334 ", "MAIL FROM:"), ("354 a", "DATA"), ("250 ", "BDAT 9")] {
            _ = smtp.receive(Data(server.utf8) + data + line, fromServer: true)
            for event in smtp.receive(Data(client.utf8) + data + line, fromServer: false) {
                if case .command(let command) = event { _ = (command.mailbox, command.parameters, command.chunk?.size) }
            }
        }
        for (server, client) in [("+OK", "LIST"), ("+OK ", "AUTH PLAIN"), ("+ ", "RETR 1"), ("+OK ", "STAT"), (".", "UIDL")] {
            for event in pop3.receive(Data(server.utf8) + data + line, fromServer: true) {
                if case .response(let response) = event { _ = (response.code, response.sizes, response.identifiers, response.mailbox?.size, response.capabilities) }
            }
            _ = pop3.receive(Data(client.utf8) + data + line, fromServer: false)
        }
        for start in ["* 1 FETCH (ENVELOPE (", "* 1 FETCH (BODYSTRUCTURE ((", "* 1 FETCH (BODY[", "* LIST (", "* ESEARCH ", "* STATUS a (", "* OK [", "+ ", "a OK ", "* "] {
            for event in imap.receive(Data(start.utf8) + data + line, fromServer: true) {
                guard case .response(let response) = event else { continue }
                _ = (response.fetch?.sections.map(\.entity), response.mailbox?.name, response.searchResult, response.mailboxStatus?.name, response.capabilities)
            }
            _ = imap.receive(Data("a APPEND {1}\n".utf8) + data + line, fromServer: false)
        }
        for (server, client) in [("220 ", "USER "), ("227 (", "PASV"), ("229 (", "EPSV"), ("200 ", "EPRT |"), ("150 ", "RETR ")] {
            _ = ftp.receive(Data(client.utf8) + data + line, fromServer: false)
            _ = ftp.receive(Data(server.utf8) + data + line, fromServer: true)
        }
        _ = (FTPListEntry.parseFacts(text), FTPListEntry.parseUnixList(text))
        var http = HTTPConnection()
        for part in ["GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n", "GET / HTTP/1.1\r\nContent-Length: 3\r\n\r\n"] {
            _ = http.receive(Data(part.utf8) + data, fromServer: false)
        }
        _ = http.receive(Data("HTTP/1.1 101 a\r\nUpgrade: websocket\r\n\r\n".utf8) + data, fromServer: true)
        _ = (HTTPSetCookie(text), HTTPByteRange.parse("bytes=" + text), HTTPContentRange("bytes " + text), HTTPPreference.parseList(text))
        _ = (ServerSentEvent.parse(data), HTTPForm(urlEncoded: text), HTTPAuthentication(text), HTTPAuthentication.parseList(text))
        _ = (try? SessionDescription.parse(data), try? SessionDescription.parse(Data("v=0\nm=audio 1 a 0\na=crypto:".utf8) + data))
        for type in ["application/sdp", "application/pidf+xml", "application/isup", "application/dtmf-relay", "application/simple-message-summary", "message/sipfrag"] {
            let head = Data("REGISTER a SIP/2.0\r\nVia: \(text)\r\nContact: \(text)\r\nc: \(type)\r\n\r\n".utf8)
            guard let sip = try? SIPDecoder().decode(head + data).layer as? SIP else { continue }
            _ = (sip.vias, sip.registration, sip.sessionDescription, sip.presence, sip.telephoneMessage?.name, sip.keyPress, sip.messageSummary, sip.fragment)
        }
        for mark in "+-:$*_#,(!=%~>|" { _ = RESPFramer.parse(Data("\(mark)".utf8) + data + Data("\r\n".utf8)) }
        _ = (RESPFramer.parseCommand(data + line), RESPFramer.parse(Data("$?\r\n;".utf8) + data))
        var flows = NetFlowSession()
        for version in [9, 10] as [UInt8] {
            for set in [0, 1, 2, 3] as [UInt8] {
                let header = Data([0, version, 0xFF, 0xFF] + Array(repeating: 0, count: version == 9 ? 16 : 12))
                let length = UInt8(4 + min(data.count, 200))
                guard let message = try? NetFlowDecoder().decode(header + Data([0, set, 0, length]) + data.prefix(200) + Data([1, 0, 0, length]) + data).layer as? NetFlow
                else { continue }
                _ = try? flows.receive(message)
            }
        }
    }
}
