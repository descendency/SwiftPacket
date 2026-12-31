import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("HTTP/3 and QPACK")
struct HTTP3Tests {
    @Test("The examples of RFC 9204 appendix B")
    func qpack() throws {
        var decoder = QPACKDecoder(maximumCapacity: 220)
        func section(_ hex: String) throws -> [String] {
            guard case .section(let section) = try decoder.decode(hexBytes(hex)) else { return ["blocked"] }
            return section.headers.map { "\($0.name)=\($0.value)" }
        }
        #expect(try section("0000 510b 2f69 6e64 6578 2e68 746d 6c") == [":path=/index.html"])
        #expect(try section("0381 10 11") == ["blocked"])
        let inserts = hexBytes("3fbd01 c00f 7777772e6578616d706c652e636f6d c10c 2f73616d706c652f70617468")
        // The last instruction arrives in two parts.
        let first = try decoder.receiveInstructions(inserts.dropLast(3))
        #expect(first.instructions.count == 2 && first.instructions[0] == .setCapacity(220) && decoder.insertCount == 1)
        let rest = try decoder.receiveInstructions(Data(inserts.dropFirst(first.consumed)))
        #expect(rest.instructions == [.insertWithNameReference(HTTPHeader(name: ":path", value: "/sample/path"), isStatic: true, isHuffman: false)])
        #expect(try section("0381 10 11") == [":authority=www.example.com", ":path=/sample/path"])
        _ = try decoder.receiveInstructions(hexBytes("4a637573746f6d2d6b6579 0c637573746f6d2d76616c7565 02"))
        #expect(try section("0500 80 c1 81") == [":authority=www.example.com", ":path=/", "custom-key=custom-value"])
        // One more entry drops the oldest one.
        let last = try decoder.receiveInstructions(hexBytes("810d637573746f6d2d76616c756532")).instructions
        #expect(last == [.insertWithNameReference(HTTPHeader(name: "custom-key", value: "custom-value2"), isStatic: false, isHuffman: false)])
        #expect(decoder.insertCount == 5)
        #expect(throws: DecodingError.self) { try section("0500 83") }
        #expect(try QPACKDecoderInstruction.parse(hexBytes("84 01 48 ff")).instructions == [
            .sectionAcknowledgment(streamID: 4), .insertCountIncrement(1), .streamCancellation(streamID: 8),
        ])
        #expect(throws: DecodingError.self) { try QPACKDecoderInstruction.parse(Data([0])) }
        #expect(QPACKDecoder.staticTable.count == 99 && QPACKDecoder.staticTable[98].value == "sameorigin")
    }

    @Test("A request waits for the table entries of another stream")
    func blocked() throws {
        var connection = HTTP3Connection()
        func receive(_ stream: UInt64, _ hex: String, fromServer: Bool = false, isFinal: Bool = false) -> [HTTP3Connection.Event.Content] {
            connection.receive(hexBytes(hex), streamID: stream, fromServer: fromServer, isFinal: isFinal).map(\.content)
        }
        let part1 = receive(3, "00 04 03 01 40dc", fromServer: true)
        #expect(part1 == [
            .opened(.control), .frame(.settings([HTTP3Setting(identifier: 1, value: 220)])),
        ])
        let part2 = receive(0, "01 04 0381 10 11 00 02 6162", isFinal: true)
        #expect(part2.isEmpty)
        let part3 = receive(6, "02")
        #expect(part3 == [.opened(.qpackEncoder)])
        let events = receive(6, "3fbd01 c00f 7777772e6578616d706c652e636f6d c10c 2f73616d706c652f70617468")
        #expect(events.count == 6)
        guard case .frame(.headers(let section)) = events[3] else { throw DecodingError.malformed("no request") }
        #expect(section[":path"] == "/sample/path" && section.fields[0].coding == .indexedPostBase)
        #expect(events[4...] == [.data(Data("ab".utf8)), .ended])
        let part4 = receive(2, "00 00 01 00")
        #expect(part4 == [.opened(.control)])
        #expect(connection.brokenStreams == [2])
        let part5 = receive(14, "21 aa")
        #expect(part5 == [.opened(.other(type: 0x21)), .data(Data([0xAA]))])
    }
}
