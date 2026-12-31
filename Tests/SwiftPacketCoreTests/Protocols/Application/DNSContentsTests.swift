import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The record data comes from dnspython 2.7.
@Suite("DNS contents")
struct DNSContentsTests {
    private static let vectors: [(UInt16, String, DNSRecordContent)] = [
        (13, "0541524d3634056d61634f53",
            .hostInformation(cpu: "ARM64", system: "macOS")),
        (17, "0561646d696e076578616d706c650004696e666f076578616d706c6500",
            .responsiblePerson(mailbox: "admin.example", textName: "info.example")),
        (18, "0001026462076578616d706c6500",
            .afsDatabase(subtype: 1, host: "db.example")),
        (36, "000a026b78076578616d706c6500",
            .keyExchanger(preference: 10, host: "kx.example")),
        (35, "0064000a0175074532552b73697014215e2e2a24217369703a61406578616d706c652100",
            .namingAuthority(.init(order: 100, preference: 10, flags: "u", services: "E2U+sip", regularExpression: "!^.*$!sip:a@example!", replacement: ""))),
        (37, "0001000508010203",
            .certificate(type: 1, keyTag: 5, algorithm: 8, Data([1, 2, 3]))),
        (43, "4f660802abababababababababababababababababababababababababababababababab",
            .delegationSigner(keyTag: 20326, algorithm: 8, digestType: 2, digest: Data(repeating: 0xab, count: 32))),
        (46, "0001080200000e1070dbd88070b2fa003039076578616d706c650001020304",
            .signature(.init(typeCovered: 1, algorithm: 8, labels: 2, originalTTL: 3600, expiration: 1893456000, inception: 1890777600, keyTag: 12345, signer: "example", signature: Data([1, 2, 3, 4])))),
        (47, "0162076578616d706c65000006400100000002041b000000000000000000000000000000000000000000000000000020",
            .nextSecure(next: "b.example", types: [1, 15, 46, 1234])),
        (50, "0101000c04aabbccdd14174eb2409fe28bcb4887a1836f957f0a8425e27b000140",
            .nextSecure3(.init(algorithm: 1, flags: 1, iterations: 12, salt: hexBytes("aabbccdd"), nextHash: hexBytes("174eb2409fe28bcb4887a1836f957f0a8425e27b"), types: [1]))),
        (51, "0100000c04aabbccdd",
            .nextSecure3Parameters(algorithm: 1, flags: 0, iterations: 12, salt: hexBytes("aabbccdd"))),
        (44, "0402cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            .sshFingerprint(algorithm: 4, type: 2, Data(repeating: 0xcd, count: 32))),
        (52, "030101efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef",
            .certificateAssociation(usage: 3, selector: 1, matchingType: 1, Data(repeating: 0xef, count: 32))),
        (62, "000000420003000460000008",
            .childSynchronization(serial: 66, flags: 3, types: [1, 2, 28])),
        (63, "7848b91c0101121212121212121212121212121212121212121212121212121212121212121212121212121212121212121212121212",
            .zoneDigest(serial: 2_018_031_900, scheme: 1, algorithm: 1, digest: Data(repeating: 0x12, count: 48))),
        (108, "00005e00532a",
            .hardwareAddress(hexBytes("00005e00532a"))),
        (256, "000a000168747470733a2f2f6578616d706c652e746573742f",
            .uri(priority: 10, weight: 1, target: "https://example.test/")),
        (42, "00011503c0a82000011c83c0a82600020801ff",
            .addressPrefixes([.init(family: 1, length: 21, isNegated: false, address: Data([192, 168, 32])), .init(family: 1, length: 28, isNegated: true, address: Data([192, 168, 38])), .init(family: 2, length: 8, isNegated: false, address: Data([255]))])),
        (61, "010203",
            .openPGPKey(Data([1, 2, 3]))),
    ]

    @Test("Record data", arguments: vectors)
    func records(type: UInt16, bytes: String, expected: DNSRecordContent) {
        #expect(DNSResourceRecord(name: "a.example", type: type, rdata: hexBytes(bytes)).content == expected)
    }

    @Test("The place of RFC 1876 and the tag of the root key")
    func special() throws {
        guard case .location(let latitude, let longitude, let altitude, let size, let horizontal, let vertical) =
            DNSResourceRecord(name: "a", type: 29, rdata: hexBytes("001216138b3cf018810cbce0009895b8")).content
        else { throw DecodingError.malformed("no place") }
        #expect(abs(latitude - 52.373_055_6) < 1e-6 && abs(longitude - 4.892_222_2) < 1e-6 && altitude == -2)
        #expect(size == 1 && horizontal == 10000 && vertical == 10)
        // The key that signs the root zone since 2018.
        let key = hexBytes(
            """
            0101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4ce896d6f9086f3c5e177fbfe1181
            63aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c8
            0dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232c7c1537c79f4b7ac28ff11682f21681bf6d6
            aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8
            e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b
            5f6367e94c0d47502451357be1b5
            """)
        guard case .publicKey(let root) = DNSResourceRecord(name: "", type: 48, rdata: key).content else {
            throw DecodingError.malformed("no key")
        }
        #expect(root.flags == 257 && root.algorithm == 8 && root.keyTag == 20326)
    }

    @Test("EDNS options and header flags")
    func options() throws {
        let options = hexBytes("0003 0002 6e31  0008 0007 0001 18 00 c00002  000a 0008 0102030405060708  000b 0002 0064  000c 0003 000000  000f 0005 0012 616263  ffff 0001 00")
        let message = try #require(
            try DNSDecoder().decode(
                hexBytes("0001 81b0 0000 0000 0000 0001 00 0029 04d0 0000 8000 00") + Data([UInt8(options.count)]) + options).layer as? DNS)
        #expect(message.authenticData && message.checkingDisabled && message.recursionAvailable)
        let expected: [DNSEDNSOption] = [
                .nameServerIdentifier(Data("n1".utf8)), .clientSubnet(family: 1, sourcePrefix: 24, scopePrefix: 0, address: Data([192, 0, 2])),
                .cookie(client: Data([1, 2, 3, 4, 5, 6, 7, 8]), server: Data()), .keepalive(timeout: 100), .padding(3),
                .extendedError(code: 18, text: "abc"), .other(code: 0xffff, Data([0])),
        ]
        #expect(message.edns0?.options == expected)
    }
}
