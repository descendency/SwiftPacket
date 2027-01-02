import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The messages of MS-RDPBCGR, MS-CSSP and MS-RDPEUDP.
@Suite("Remote Desktop Protocol")
struct RDPTests {
    private func le16(_ value: Int) -> Data { Data([UInt8(value & 0xFF), UInt8(value >> 8 & 0xFF)]) }
    private func le32(_ value: Int) -> Data { le16(value & 0xFFFF) + le16(value >> 16) }
    private func utf16(_ text: String, _ size: Int) -> Data {
        var bytes = Data(text.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
        bytes.append(Data(count: size - bytes.count))
        return bytes
    }
    private func tpkt(_ body: Data) -> Data { Data([3, 0, UInt8((body.count + 4) >> 8), UInt8((body.count + 4) & 0xFF)]) + body }
    private func ber(_ tag: [UInt8], _ content: Data) -> Data {
        Data(tag + [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]) + content
    }
    private func per(_ count: Int) -> Data { Data([UInt8(0x80 | count >> 8), UInt8(count & 0xFF)]) }
    private func join(_ parts: [Data]) -> Data { parts.reduce(Data(), +) }
    private func block(_ type: Int, _ content: Data) -> Data { le16(type) + le16(content.count + 4) + content }
    private let domain = hexBytes("3019 020122 020102 020100 020101 020100 020101 0202ffff 020102")

    private func connectInitial(_ blocks: Data) -> Data {
        let request = hexBytes("0008 0010 0001 c000 44756361") + per(blocks.count) + blocks
        let user = hexBytes("0005 0014 7c00 01") + per(request.count) + request
        let fields = join([
            hexBytes("040101 040101 0101ff"), domain, domain, domain, ber([4], user),
        ])
        return tpkt(hexBytes("02f080") + ber([0x7F, 0x65], fields))
    }
    private func connectResponse(_ blocks: Data, result: UInt8 = 0, conference: UInt8 = 0) -> Data {
        let answer = hexBytes("14 760a 0101") + Data([conference]) + hexBytes("01 c000 4d63446e") + per(blocks.count) + blocks
        let user = hexBytes("0005 0014 7c00 01") + per(answer.count) + answer
        let fields = join([
            Data([0x0A, 1, result]), hexBytes("020100"), domain, ber([4], user),
        ])
        return tpkt(hexBytes("02f080") + ber([0x7F, 0x66], fields))
    }
    private var clientCore: Data {
        join([
            le32(0x80004), le16(1280), le16(1024), le16(0xCA01), le16(0xAA03), le32(0x409), le32(2600),
            utf16("ELTONS-DEV2", 32), le32(4), le32(0), le32(12), Data(count: 64),
        ])
    }
    private func message(_ data: Data) throws -> RDPMessage {
        guard case .message(let message, let count) = RDPFramer.parse(data + [3, 0]) else {
            throw DecodingError.malformed("no message")
        }
        #expect(count == data.count)
        return message
    }

    @Test("A request has a cookie or a token, and the protection that the client knows")
    func request() throws {
        let plain = hexBytes("0300002c 27e00000000000") + Data("Cookie: mstshash=eltons\r\n".utf8) + hexBytes("0100080000000000")
        guard case .connectionRequest(let first) = try message(plain) else { throw DecodingError.malformed("type") }
        #expect(first.cookie == "eltons")
        #expect(first.protocols?.names == ["RDP"])
        #expect(RDPFramer.looksLikeConnectionRequest(plain))

        let token = Data("Cookie: msts=3640205228.15629.0000\r\n".utf8)
        let balanced = tpkt(Data([UInt8(6 + token.count + 8)]) + hexBytes("e00000000000") + token + hexBytes("010008000b000000"))
        guard case .connectionRequest(let second) = try message(balanced) else { throw DecodingError.malformed("type") }
        #expect(second.cookie == nil)
        #expect(second.routingToken == "Cookie: msts=3640205228.15629.0000")
        #expect(second.protocols?.names == ["SSL", "HYBRID", "HYBRID_EX"])

        let old = hexBytes("0300000b 06e00000000000")
        guard case .connectionRequest(let third) = try message(old) else { throw DecodingError.malformed("type") }
        #expect(third == RDPConnectionRequest(Data()))
        #expect(!RDPFramer.looksLikeConnectionRequest(old))
        #expect(RDPFramer.looksLikeConnectionRequest(hexBytes("03000013 0ee00000000000 0100080003000000")))
        // A controller of Siemens.
        #expect(!RDPFramer.looksLikeConnectionRequest(hexBytes("03000016 11e00000000100 c1020100c2020102c0010a")))
    }

    @Test("A server selects, refuses or knows nothing")
    func confirm() throws {
        #expect(try message(hexBytes("03000013 0ed00000123400 0201080002000000")) == .connectionConfirm(.selected(.credSSP, flags: 1)))
        #expect(
            try message(hexBytes("03000013 0ed00000123400 0300080005000000"))
                == .connectionConfirm(.failure(RDPNegotiationFailure(rawValue: 5))))
        #expect(RDPNegotiationFailure(rawValue: 5).description == "HYBRID_REQUIRED_BY_SERVER")
        #expect(RDPNegotiationFailure(rawValue: 9).description == "FAILURE_9")
        #expect(try message(hexBytes("0300000b 06d00000123400")) == .connectionConfirm(.accepted))
        #expect(RDPFramer.parse(hexBytes("03000013 0ed00000123400 0201070002000000")) == .malformed)
    }

    @Test("The client's settings, from old and from new clients")
    func client() throws {
        let later = join([
            le16(0xCA01), le16(1), le32(0), le16(24), le16(7), le16(3), utf16("69712-783-0357974", 64),
            Data([7, 0]), le32(2),
        ])
        let channels = join([
            le32(2), Data("rdpdr\0\0\0".utf8), le32(0x80800000), Data("cliprdr\0".utf8), le32(0xC0A00000),
        ])
        let blocks = join([
            block(0xC001, clientCore + later), block(0xC004, le32(13) + le32(0)),
            block(0xC002, le32(27) + le32(0)), block(0xC003, channels),
            block(0xC005, le32(0) + le32(2) + Data(count: 40)),
        ])
        guard case .clientSettings(let settings) = try message(connectInitial(blocks)) else {
            throw DecodingError.malformed("type")
        }
        let core = try #require(settings.core)
        #expect((core.name, core.build) == ("ELTONS-DEV2", 2600))
        #expect((core.desktopWidth, core.desktopHeight, core.keyboardLayout) == (1280, 1024, 0x409))
        #expect(core.highColorDepth == 24)
        #expect(core.wants32Bits)
        #expect(core.productID == "69712-783-0357974")
        #expect(core.selectedProtocol == .credSSP)
        #expect(settings.encryptionMethods == 27)
        #expect(settings.channels.map(\.name) == ["rdpdr", "cliprdr"])
        #expect(settings.redirectedSession == nil)
        #expect(settings.monitorCount == 2)

        // The block of an old client, and more channels than can be.
        guard case .clientSettings(let old) = try message(connectInitial(block(0xC001, clientCore) + block(0xC003, le32(32) + Data(count: 384))))
        else { throw DecodingError.malformed("type") }
        #expect(old.core?.name == "ELTONS-DEV2")
        #expect(old.core?.highColorDepth == nil)
        #expect(old.channels.isEmpty)
    }

    private func security(_ method: Int, _ level: Int, _ certificate: Data) -> Data {
        block(0x0C02, le32(method) + le32(level) + le32(32) + le32(certificate.count) + Data(count: 32) + certificate)
    }

    @Test("The server's settings and its certificates")
    func server() throws {
        let key = join([
            Data("RSA1".utf8), le32(72), le32(512), le32(63), le32(65537), Data(count: 72),
        ])
        let proprietary = join([
            le32(1), le32(1), le32(1), le16(6), le16(key.count), key, le16(8), le16(72), Data(count: 72),
        ])
        let blocks = block(0x0C01, le32(0x80004)) + block(0x0C03, le16(1003) + le16(2) + le16(1004) + le16(1005)) + security(2, 2, proprietary)
        guard case .serverSettings(let settings) = try message(connectResponse(blocks)) else {
            throw DecodingError.malformed("type")
        }
        #expect((settings.result, settings.conferenceResult) == (0, 0))
        #expect((settings.encryptionMethod, settings.encryptionLevel) == (2, 2))
        #expect(settings.certificate == .proprietary(keyBits: 512, exponent: 65537))
        #expect(!settings.isCertificateTemporary)
        #expect((settings.mainChannel, settings.channels) == (1003, [1004, 1005]))

        let chain = join([
            le32(Int(0x8000_0002)), le32(2), le32(3), Data([1, 2, 3]), le32(1), Data([9]),
        ])
        guard case .serverSettings(let x509) = try message(connectResponse(security(16, 4, chain))) else {
            throw DecodingError.malformed("type")
        }
        #expect(x509.certificate == .x509([Data([1, 2, 3]), Data([9])]))
        #expect(x509.isCertificateTemporary)
        #expect(RDPServerSettings.methodName(16) == "FIPS")

        // Inside TLS nothing else is encrypted, and a refusal can end early.
        guard case .serverSettings(let none) = try message(connectResponse(block(0x0C02, le32(0) + le32(0)))) else {
            throw DecodingError.malformed("type")
        }
        #expect((none.encryptionMethod, none.certificate) == (0, nil))
        let refusal = tpkt(hexBytes("02f080 7f6603 0a010f"))
        guard case .serverSettings(let refused) = try message(refusal) else { throw DecodingError.malformed("type") }
        #expect((refused.result, refused.conferenceResult) == (15, nil))
        // Packed encoding puts the result into the upper half of its byte.
        for written: UInt8 in [0x10, 1] {
            guard case .serverSettings(let rejected) = try message(connectResponse(Data(), conference: written)) else {
                throw DecodingError.malformed("type")
            }
            #expect(rejected.conferenceResult == 1)
        }
    }

    @Test("The user, without the password")
    func user() throws {
        let texts = ["CORP", "ann", "secret", "", ""]
        let strings = texts.reduce(into: Data()) { $0 += utf16($1, $1.count * 2 + 2) }
        let address = utf16("10.1.2.3", 18)
        let info = join([
            le16(0x40), le16(0), le32(0), le32(0x1B), texts.reduce(into: Data()) { $0 += le16($1.count * 2) },
            strings, le16(2), le16(address.count), address,
        ])
        let content = hexBytes("02f080 64 0006 03eb 70") + per(info.count) + info
        guard case .data(let channel, true, let data) = try message(tpkt(content)) else { throw DecodingError.malformed("type") }
        #expect(channel == 1003)
        let user = try #require(RDPClientInfo(data))
        #expect((user.domain, user.user, user.hasPassword, user.isAutomaticLogin) == ("CORP", "ann", true, true))
        #expect(user.clientAddress == "10.1.2.3")
        #expect(RDPClientInfo(le16(0x48) + info.dropFirst(2)) == nil)
        #expect(!String(describing: user).contains("secret"))
        for count in 0..<data.count { _ = RDPClientInfo(data.prefix(count)) }
    }

    @Test("Other messages are skipped by their length")
    func others() throws {
        #expect(try message(hexBytes("0300000c 02f080 0401000100")) == .other)
        #expect(try message(hexBytes("03000009 02f080 2180")) == .disconnect(reason: 3))
        #expect(try message(hexBytes("00 05 010203")) == .other)
        #expect(try message(hexBytes("44 8006 010203")) == .other)
        #expect(RDPFramer.parse(hexBytes("44 80")) == .incomplete)
        #expect(RDPFramer.parse(hexBytes("05 00")) == .malformed)
        #expect(RDPFramer.parse(hexBytes("03000004")) == .malformed)
        #expect(RDPFramer.parse(Data()) == .incomplete)
    }

    @Test("CredSSP shows its tokens and errors")
    func credSSP() {
        let token = hexBytes("3012 a003020106 a10b 3009 3007 a005 0403 010203")
        #expect(CredSSPMessage.parse(token.prefix(5)) == .incomplete)
        guard case .message(let first, 20) = CredSSPMessage.parse(token + [0]) else {
            Issue.record("no message")
            return
        }
        #expect((first.version, first.tokens, first.errorCode) == (6, [Data([1, 2, 3])], nil))
        guard case .message(let last, _) = CredSSPMessage.parse(hexBytes("300e a003020106 a4070205 00c000006d")) else {
            Issue.record("no message")
            return
        }
        #expect(last.errorCode == 0xC000_006D)
        #expect(!last.hasCredentials)
        #expect(CredSSPMessage.parse(hexBytes("3085")) == .malformed)
        #expect(CredSSPMessage.parse(hexBytes("3084 7fffffff")) == .malformed)
        #expect(CredSSPMessage.parse(hexBytes("3000")) == .malformed)
        #expect(CredSSPMessage.parse(hexBytes("0300")) == .malformed)
    }

    @Test("The handshake of RDP over UDP")
    func datagrams() throws {
        let syn = join([
            hexBytes("ffffffff 0040 1a01 a7eb5da4 04d0 04d0"), Data(repeating: 7, count: 16), Data(count: 16),
            hexBytes("0001 0101"), Data(repeating: 9, count: 32),
        ])
        let request = try #require(RDPEUDPHandshake(syn + Data(count: 1232 - syn.count)))
        #expect(!request.isAnswer)
        #expect(request.sequenceNumber == 0xA7EB_5DA4)
        #expect((request.upstreamMTU, request.downstreamMTU) == (1232, 1232))
        #expect(request.version == 0x101)
        #expect(request.correlationID == Data(repeating: 7, count: 16))
        #expect(request.isLossy)
        #expect(request.cookieHash == Data(repeating: 9, count: 32))
        let synAck = hexBytes("a7eb5da4 0040 1005 0547d72b 04d0 04d0 0001 0002")
        let answer = try #require(RDPEUDPHandshake(synAck + Data(count: 1232 - synAck.count)))
        #expect(answer.isAnswer && answer.cookieHash == nil)
        #expect(answer.acknowledged == request.sequenceNumber)
        #expect(RDPEUDPHandshake.version(of: request, and: answer) == 2)
        #expect(RDPEUDPHandshake.version(of: request, and: request) == 3)

        #expect(RDPEUDPHandshake(syn) == nil)
        var other = syn + Data(count: 1232 - syn.count)
        other[3] = 0  // a request confirms nothing
        #expect(RDPEUDPHandshake(other) == nil)
        #expect(RDPEUDPHandshake(Data(repeating: 0xFF, count: 1200)) == nil)
        #expect(RDPEUDPHandshake(Data(count: 1200)) == nil)
    }

    @Test("Damaged and hostile messages are refused, not read past their end")
    func damaged() {
        let key = join([
            Data("RSA1".utf8), le32(72), le32(512), le32(63), le32(65537), Data(count: 72),
        ])
        let certificate = join([
            le32(1), le32(1), le32(1), le16(6), le16(key.count), key,
        ])
        let messages = [
            connectInitial(block(0xC001, clientCore) + block(0xC003, le32(1) + Data(count: 12))),
            connectResponse(security(2, 2, certificate) + block(0x0C03, le16(1003) + le16(1) + le16(1004))),
            connectResponse(security(1, 1, le32(2) + le32(1) + le32(2) + Data([1, 2]))),
        ]
        for message in messages {
            for count in 0..<message.count { #expect(RDPFramer.parse(message.prefix(count)) == .incomplete) }
            for index in message.indices {
                for value: UInt8 in [0, 0x7F, 0x80, 0xFF] {
                    var copy = message
                    copy[index] = value
                    _ = RDPFramer.parse(copy)
                }
            }
        }
    }
}
