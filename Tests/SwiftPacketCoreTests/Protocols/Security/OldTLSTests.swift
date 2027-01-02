import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("TLS before AES-GCM")
struct OldTLSTests {
    struct Connection: Sendable, CustomTestStringConvertible {
        var suite: UInt16 = 0
        var version: UInt16 = 0
        var master = ""
        var encryptsFirst = false
        var messages: [(fromServer: Bool, hex: String)] = []
        var testDescription: String {
            "\(String(version, radix: 16)) \(TLS.cipherSuiteName(for: suite))\(encryptsFirst ? " encrypt-then-MAC" : "")"
        }

        var records: [(fromServer: Bool, record: TLSRecord)] {
            messages.flatMap { message -> [(Bool, TLSRecord)] in
                var (rest, result) = (hexBytes(message.hex), [(Bool, TLSRecord)]())
                while let record = TLSRecord.parse(rest) {
                    result.append((message.fromServer, record))
                    rest = Data(rest.dropFirst(record.wireLength))
                }
                #expect(rest.isEmpty)
                return result
            }
        }
        var keyLog: SSLKeyLog {
            // The random number of the ClientHello follows the headers and the version.
            .parse("CLIENT_RANDOM \(messages[0].hex.dropFirst(22).prefix(64)) \(master)")
        }
    }

    static let connections: [Connection] = {
        var all: [Connection] = []
        for line in OldTLSFixtures.connections.split(separator: "\n") {
            let words = line.split(separator: " ")
            if line.hasPrefix("  ") {
                all[all.count - 1].messages[all[all.count - 1].messages.count - 1].hex += words[0]
            } else if words[0] == "C" || words[0] == "S" {
                all[all.count - 1].messages.append((words[0] == "S", String(words[1])))
            } else {
                all.append(
                    Connection(
                        suite: UInt16(words[0], radix: 16)!, version: UInt16(words[2], radix: 16)!,
                        master: String(words[1]), encryptsFirst: words.count == 4))
            }
        }
        return all
    }()

    @Test("The connections of another implementation open", arguments: connections)
    func whole(connection: Connection) throws {
        var session = TLSSessionDecryptor(keyLog: connection.keyLog)
        var text = [Data(), Data()]
        var finished = 0
        for (fromServer, record) in connection.records {
            let received = session.receive(record, fromServer: fromServer)
            let content = try #require(received)
            if content.contentType == 23 { text[fromServer ? 1 : 0] += content.bytes }
            if content.contentType == 22, content.wasEncrypted { finished += content.bytes.first == 20 ? 1 : 0 }
        }
        #expect(session.version == connection.version)
        #expect(finished == 2)
        let (first, second) = ("first request\n", "second, longer request with more than one block\n")
        #expect(String(decoding: text[0], as: UTF8.self) == first + second)
        // Up to TLS 1.0, that implementation sends the first byte on its own, and the server answers it.
        let isSplit = connection.version < 0x0302 && TLS.cipherSuiteName(for: connection.suite).contains("CBC")
        let answer = isSplit ? "answer to fanswer to irst request\n" : "answer to " + first + "answer to " + second
        #expect(String(decoding: text[1], as: UTF8.self) == answer)
    }

    @Test("A changed, missing or repeated record does not open", arguments: connections)
    func damage(connection: Connection) throws {
        let sealed = connection.records.drop { !$0.record.isChangeCipherSpec }
        func results(_ change: (Int, TLSRecord) -> [TLSRecord]) -> [Bool] {
            var session = TLSSessionDecryptor(keyLog: connection.keyLog)
            for (side, record) in connection.records.dropLast(sealed.count) { _ = session.receive(record, fromServer: side) }
            return sealed.enumerated().flatMap { index, item in
                change(index, item.record).map { session.receive($0, fromServer: item.fromServer) != nil }
            }
        }
        #expect(results { [$1] }.allSatisfy { $0 })
        let count = sealed.count
        #expect(results { $0 == count - 1 ? [$1, $1] : [$1] }.last == false)
        for place in [0, 9, 20] {
            let changed = results { index, record in
                guard index == count - 1 else { return [record] }
                var bytes = Data(record.fragment)
                bytes[place] ^= 1
                return [
                    TLSRecord(
                        contentType: record.contentType, legacyVersion: record.legacyVersion,
                        declaredLength: record.declaredLength, fragment: bytes)
                ]
            }
            #expect(changed.last == false)
        }
    }

    @Test("Every suite with a cipher that is known has keys")
    func suites() {
        let (secret, random) = (Data(repeating: 1, count: 48), Data(repeating: 2, count: 32))
        var counts = [Bool: Int]()
        for suite in UInt16(0x0001)...0xFFFE where suite >> 8 != 0x13 {
            let name = TLS.cipherSuiteName(for: suite)
            guard name.hasPrefix("TLS_"), name.contains("_WITH_") else { continue }
            let isUnknown = ["EXPORT", "IDEA", "SEED", "CAMELLIA", "ARIA", "GOST", "SM4", "RC2", "KRB5", "ECCPWD_WITH_AES_128_CCM", "ECCPWD_WITH_AES_256_CCM"].contains { name.contains($0) }
            let decryptor = TLSRecordDecryptor(
                masterSecret: secret, clientRandom: random, serverRandom: random, cipherSuite: suite, version: 0x0303,
                isClient: true)
            #expect((decryptor == nil) == (isUnknown || name == "TLS_NULL_WITH_NULL_NULL"), "\(name)")
            counts[isUnknown, default: 0] += 1
        }
        #expect(counts[false, default: 0] > 150, "\(counts)")
    }

    @Test("DES and RC4 of their specifications")
    func ciphers() throws {
        let des = try #require(DESBlockCipher(hexBytes("133457799bbcdff1")))
        let zero = [UInt8](repeating: 0, count: 8)
        #expect(des.decryptCBC(hexBytes("85e813540f0ab405"), initial: zero).map { Data($0) } == hexBytes("0123456789abcdef"))
        // NIST SP 800-67, appendix B.
        let triple = try #require(DESBlockCipher(hexBytes("0123456789abcdef 23456789abcdef01 456789abcdef0123")))
        let sealed = hexBytes("a826fd8ce53b855f cce21c8112256fe6 68d5c05dd9b6b900")
        let plain = "The qufck brown fox jump"
        var opened = Data()
        for start in stride(from: 0, to: 24, by: 8) {
            opened += try #require(triple.decryptCBC(sealed.dropFirst(start).prefix(8), initial: zero))
        }
        #expect(String(decoding: opened, as: UTF8.self) == plain)
        #expect(DESBlockCipher([1, 2, 3]) == nil)
        #expect(des.decryptCBC([1], initial: zero) == nil)

        // RFC 6229, a key of 128 bits at offset 0 and 16.
        var stream = try #require(RC4Stream(1...16))
        #expect(Data(stream.apply([UInt8](repeating: 0, count: 16))) == hexBytes("9ac7cc9a609d1ef7b2932899cde41b97"))
        #expect(Data(stream.apply([UInt8](repeating: 0, count: 16))) == hexBytes("5248c4959014126a6e8a84f11d1a9e1c"))
    }
}
