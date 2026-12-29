import Foundation
import SwiftPacketTestSupport
import Testing
@testable import SwiftPacketCore

@Suite("Decode storage and routing")
struct DecodeAllocationTests {
    @Test("QUIC preserves ordered, duplicate and unknown entries across every prefix")
    func parameters() {
        let entries: [([UInt8], UInt64, [UInt8])] = [
            ([1, 1, 63], 1, [63]),
            ([0x40, 3, 0x40, 2, 0x44, 0xB0], 3, [0x44, 0xB0]),
            ([4, 4, 128, 1, 0, 0], 4, [128, 1, 0, 0]),
            ([5, 8, 192, 0, 0, 1, 0, 0, 0, 0], 5, [192, 0, 0, 1, 0, 0, 0, 0]),
            ([12, 0], 12, []),
            ([1, 1, 7], 1, [7]),
            ([0x80, 0, 1, 0, 1, 9], 256, [9]),
            ([192, 0, 0, 0, 0, 0, 0, 15, 1, 42], 15, [42]),
        ]
        var bytes = Data([0, 1, 2])
        var expected: [QUICTransportParameters.RawParameter] = []
        for (encoded, id, value) in entries {
            for byte in encoded {
                let partial = QUICTransportParameters.parse(bytes.dropFirst(3))
                #expect(partial.rawParameters == expected)
                #expect(partial.parameterIDs == expected.map(\.id))
                bytes.append(byte)
            }
            expected.append(.init(id: id, value: Data(value)))
        }
        let parsed = QUICTransportParameters.parse(bytes.dropFirst(3))
        #expect(parsed.rawParameters == expected)
        #expect(parsed.maxIdleTimeout == 7)
        #expect(parsed.maxUDPPayloadSize == 1200)
        #expect(parsed.initialMaxData == 65536)
        #expect(parsed.initialMaxStreamDataBidiLocal == 4_294_967_296)
        #expect(parsed.disableActiveMigration)
        #expect(parsed.initialSourceConnectionID == Data([42]))
        let invalid = QUICTransportParameters.parse(Data([1, 1, 64, 12, 0, 3] + Array(repeating: 255, count: 8)))
        #expect(invalid.maxIdleTimeout == nil)
        #expect(invalid.parameterIDs == [1, 12])
        #expect(invalid.disableActiveMigration)
    }

    @Test("Both QUIC extension codes retain raw values beyond borrowed input", arguments: [UInt16(57), 0xFFA5])
    func borrowedParameters(code: UInt16) throws {
        let long = Array(UInt8(0)..<32)
        var payload: [UInt8] = [0, 32]
        payload.append(contentsOf: long)
        for _ in 0..<32 { payload.append(contentsOf: [1, 1, 7]) }
        var bytes = Array(TLSFixtures.clientHello(extensions: TLSFixtures.ext(code, payload)))
        let decoded = bytes.withUnsafeMutableBytes { buffer in
            TLSClientHello.parse(Data(bytesNoCopy: buffer.baseAddress!, count: buffer.count, deallocator: .none))?
                .quicTransportParameters
        }
        bytes.withUnsafeMutableBytes { buffer in _ = buffer.initializeMemory(as: UInt8.self, repeating: 0) }
        let parameters = try #require(decoded)
        #expect(parameters.originalDestinationConnectionID == Data(long))
        #expect(parameters.rawParameters.count == 33)
        #expect(parameters == QUICTransportParameters.parse(Data(payload)))
    }

    @Test("Common offers, duplicates, reordered and incomplete lists")
    func offers() throws {
        let common = [UInt8(2), 104, 50, 8] + Array("http/1.1".utf8)
        let alpn = TLSFixtures.ext(16, [0, 12] + common)
        let versions = TLSFixtures.ext(43, [4, 3, 4, 3, 3])
        let ext = alpn + versions
        let hello = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext)))
        #expect(hello.alpnProtocols == ["h2", "http/1.1"])
        #expect(hello.firstALPNValue == Data("h2".utf8))
        #expect(hello.supportedVersions == [0x304, 0x303])
        let more = TLSFixtures.ext(43, [5, 3, 3, 3, 4, 0]) + TLSFixtures.ext(16, [0, 3, 2, 104, 51])
        let repeated = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext + more)))
        #expect(repeated.alpnProtocols == ["h2", "http/1.1", "h3"])
        #expect(repeated.supportedVersions == [0x304, 0x303, 0x303, 0x304])
        #expect(repeated.firstALPNValue == hello.firstALPNValue)
        let again = try #require(TLSClientHello.parse(TLSFixtures.clientHello(extensions: ext)))
        #expect(again.alpnProtocols == hello.alpnProtocols)
        #expect(again.supportedVersions == hello.supportedVersions)
        #expect(again.ja4 == hello.ja4)
    }

    @Test("TLS routing preserves all content types and boundary lengths on slices")
    func routing() {
        for type in UInt8.min...UInt8.max {
            let input = Data([0, 0, type, 3, 3, 0, 1]).dropFirst(2)
            #expect(TLSDecoder.looksLikeTLSRecord(input) == (20...23).contains(type))
        }
        for major in [UInt8(2), 3, 4] {
            for minor in [UInt8(0), 4, 5] {
                for length in [0, 1, 18432, 18433, 65535] {
                    let header = Data([22, major, minor] + TLSFixtures.u16(UInt16(length)))
                    let valid = major == 3 && minor <= 4 && (1...18432).contains(length)
                    #expect(TLSDecoder.looksLikeTLSRecord(header) == valid)
                    #expect(!TLSDecoder.looksLikeTLSRecord(header.dropLast()))
                }
            }
        }
    }

    @Test("SSH directional lists share only exact wire matches")
    func directionalLists() throws {
        let lists = ["kex", "host", "a,b", "a,b", "abc", "abd", "none", "", "en,fr", "fr,en"]
        var payload = [UInt8(20)] + Array(repeating: 0, count: 16)
        for list in lists {
            payload += [0, 0, 0, UInt8(list.utf8.count)]
            payload += list.utf8
        }
        for end in 0..<payload.count {
            #expect(SSHKEXInit.parsePayload(Data(payload.prefix(end))) == nil)
        }
        let parsed = try #require(SSHKEXInit.parsePayload(Data(payload)))
        #expect(parsed.encryptionAlgorithmsClientToServer == ["a", "b"])
        #expect(parsed.encryptionAlgorithmsServerToClient == ["a", "b"])
        #expect(parsed.macAlgorithmsClientToServer == ["abc"])
        #expect(parsed.macAlgorithmsServerToClient == ["abd"])
        #expect(parsed.compressionAlgorithmsClientToServer == ["none"])
        #expect(parsed.compressionAlgorithmsServerToClient.isEmpty)
        #expect(parsed.languagesClientToServer == ["en", "fr"])
        #expect(parsed.languagesServerToClient == ["fr", "en"])
    }
}
