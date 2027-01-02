import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("DNP3")
struct DNP3Tests {
    /// A frame with its checksums.
    private func frame(
        _ userData: [UInt8], control: UInt8 = 0xc4, to destination: UInt16 = 10, from source: UInt16 = 1
    ) -> Data {
        func sealed(_ block: [UInt8]) -> [UInt8] {
            let sum = DNP3Frame.checksum(Data(block))
            return block + [UInt8(sum & 0xff), UInt8(sum >> 8)]
        }
        func le(_ value: UInt16) -> [UInt8] { [UInt8(value & 0xff), UInt8(value >> 8)] }
        var bytes = sealed([5, 0x64, UInt8(userData.count + 5), control] + le(destination) + le(source))
        for start in stride(from: 0, to: userData.count, by: 16) {
            bytes += sealed(Array(userData[start..<min(start + 16, userData.count)]))
        }
        return Data(bytes)
    }
    private func message(_ hex: String) throws -> DNP3Message {
        try #require(DNP3Message(hexBytes(hex), source: 1, destination: 10))
    }
    private func objects(_ hex: String) throws -> [DNP3Object] {
        let (list, isComplete) = try message(hex).objects
        #expect(isComplete)
        return list
    }

    @Test("A frame of the link layer")
    func link() throws {
        // A request to reset the link.
        let reset = hexBytes("05 64 05 c0 01 00 00 04 e9 21")
        guard case .frame(let found) = DNP3Frame.parse(reset + Data([5])) else {
            Issue.record("Expected a frame")
            return
        }
        #expect(found.functionName == "RESET_LINK_STATES" && found.isFromMaster && found.isPrimary)
        #expect(found.destination == 1 && found.source == 1024 && found.userData.isEmpty && found.bytesConsumed == 10)
        #expect(DNP3Frame.hasHeader(reset))
        // The check value of this CRC for the digits 1 to 9.
        #expect(DNP3Frame.checksum(Data("123456789".utf8)) == 0xea82)
    }

    @Test("Every shorter frame is incomplete, and each wrong bit is found")
    func damage() throws {
        let whole = frame(Array(0..<40))
        #expect(whole.count == 10 + 40 + 6)
        for count in 0..<whole.count { #expect(DNP3Frame.parse(whole.prefix(count)) == .incomplete) }
        for index in whole.indices {
            var bytes = whole
            bytes[index] ^= 0x10
            switch DNP3Frame.parse(bytes) {
            case .invalid(let count): #expect(index < 10 && count > 0)
            case .corrupt(let count): #expect(index >= 10 && count == whole.count)
            default: Issue.record("byte \(index)")
            }
        }
        // A start in the middle of other bytes, also at their end.
        #expect(DNP3Frame.parse(Data([1, 2, 5, 3, 5, 0x64, 9])) == .invalid(bytesToSkip: 4))
        #expect(DNP3Frame.parse(Data([1, 2, 5])) == .invalid(bytesToSkip: 2))
        // A length that cannot be.
        var short = Array(hexBytes("05 64 04 c0 01 00 00 04"))
        let sum = DNP3Frame.checksum(Data(short))
        short += [UInt8(sum & 0xff), UInt8(sum >> 8)]
        #expect(DNP3Frame.parse(Data(short)) == .invalid(bytesToSkip: 10))
    }

    @Test("The transport function joins segments, and ignores those out of order")
    func transport() throws {
        func parts(_ list: [[UInt8]], from source: UInt16 = 1) throws -> [DNP3Frame] {
            try list.map {
                guard case .frame(let found) = DNP3Frame.parse(frame($0, from: source)) else {
                    throw DecodingError.malformed("frame")
                }
                return found
            }
        }
        var reassembler = DNP3Reassembler(maxBytes: 8)
        func add(_ frame: DNP3Frame) -> DNP3Message? { reassembler.add(frame) }
        let list = try parts([[0x7f, 0xc1, 1], [0x00, 60, 2], [0x81, 6]])
        #expect(add(list[1]) == nil)  // without the first
        #expect(add(list[0]) == nil)
        #expect(add(list[2]) == nil)  // too early
        #expect(add(list[1]) == nil)
        #expect(add(list[1]) == nil)  // again
        #expect(add(try parts([[0x81, 9]], from: 2)[0]) == nil)  // from another station
        let joined = add(list[2])
        let message = try #require(joined)
        #expect(message.function == .read && message.sequence == 1 && message.body == Data([60, 2, 6]))
        #expect(add(list[2]) == nil)
        // A message that is too long, and one without an application layer.
        #expect(add(list[0]) == nil)
        #expect(add(try parts([[0x80] + [UInt8](repeating: 0, count: 7)])[0]) == nil)
        #expect(add(list[1]) == nil)
        #expect(add(try parts([[0xc0]])[0]) == nil)
        reassembler.reset()
    }

    @Test("Requests name points, and responses have their values")
    func objects() throws {
        let poll = try objects("c1 01 3c 02 06 3c 03 06 3c 04 06 1e 00 00 00 03 14 00 17 02 05 09")
        #expect(poll.map(\.group) == [60, 60, 60, 30, 20])
        #expect(poll[0].points == .all && poll[3].points == .range(0, 3) && poll[3].data.isEmpty)
        #expect(poll[4].items.map(\.index) == [5, 9])

        // 10 packed bits, two analog inputs, and an event with its index.
        let answer = try message("e1 81 90 00 01 01 00 00 09 ff 02 1e 02 00 04 05 01 0a 00 01 0b 00 02 03 17 01 07 81 0100")
        #expect(answer.indications?.names == ["NEED_TIME", "DEVICE_RESTART"])
        #expect(answer.isFirst && answer.isLast && answer.needsConfirmation && !answer.isUnsolicited)
        let list = answer.objects.list
        #expect(list[0].data == hexBytes("ff02") && list[0].items.isEmpty)
        #expect(list[1].items == [.init(index: 4, value: hexBytes("010a00")), .init(index: 5, value: hexBytes("010b00"))])
        #expect(list[2].items == [.init(index: 7, value: hexBytes("810100"))])
        #expect(try objects("c0 81 00 00 00 fc 00 00 00 01 03 41 42 43")[0].texts == ["ABC"])
        #expect(try objects("c0 81 00 00 6e 03 00 01 01 41 42 43")[0].texts == ["ABC"])
    }

    @Test("Commands to relays and outputs, and times")
    func commands() throws {
        let relay = try objects("c3 04 0c 01 28 01 00 0a 00 41 01 64000000 c8000000 00 29 02 17 01 03 fe ff 09")
        #expect(
            relay[0].relayCommands == [
                .init(index: 10, code: 0x41, count: 1, onTime: 100, offTime: 200, status: .init(rawValue: 0))
            ])
        #expect(relay[0].relayCommands[0].operation == "CLOSE_PULSE_ON")
        #expect(relay[1].setPoints == [.init(index: 3, value: -2, status: .init(rawValue: 9))])
        #expect(relay[1].setPoints[0].status.description == "NOT_AUTHORIZED")
        #expect(try objects("c0 05 29 03 17 01 00 0000c03f 00")[0].setPoints[0].value == 1.5)
        #expect(try objects("c0 02 32 01 07 01 0068e5cf8b01")[0].times == [1_700_000_000_000])
    }

    @Test("Files and their logins")
    func files() throws {
        let login = "0c00 0300 0f00 0200 00000000 626f62 7077"
        #expect(try objects("c0 1d 46 02 5b 01 1100 \(login)")[0].files == [.login(user: "bob", password: "pw")])
        let open = "1a00 0400 000000000000 0000 00000000 10000000 0100 0004 0000 612e7478"
        #expect(try objects("c0 19 46 03 5b 01 1e00 \(open)")[0].files == [.command(name: "a.tx", size: 16, mode: 1)])
        #expect(
            try objects("c0 81 0000 46 05 5b 01 0a00 01000000 02000080 4142")[0].files
                == [.block(handle: 1, number: 2, isLast: true, hexBytes("4142"))])
        let status = try objects("c0 81 0000 46 04 5b 01 0d00 00000000 00000000 0004 0000 03")[0].files
        #expect(status == [.status(handle: 0, size: 0, code: 3)])
        #expect([3, 16].map { DNP3FileStatus(rawValue: $0).description } == ["FILE_NOT_FOUND", "FILE_STATUS_16"])
        // A name that begins behind the object.
        #expect(try objects("c0 1d 46 02 5b 01 1100 ff00 0300 0f00 0200 00000000 626f62 7077")[0].files.isEmpty)
    }

    @Test("Errors of the secure authentication")
    func security() throws {
        let error = "c0 83 0000 78 07 5b 01"
        #expect(try objects("\(error) 0f00 01000000 0100 0000 0b 000000000000")[0].securityErrors.map(\.description) == ["UNKNOWN_USER"])
        #expect(try objects("\(error) 0800 01000000 0100 0000")[0].securityErrors.isEmpty)
    }

    @Test("Counts that the bytes do not have, and unknown objects, end the list")
    func hostile() throws {
        for hex in [
            "c0 81 0000 1e 02 09 ffffffff 01", "c0 01 1e 02 39 ffffffff", "c0 81 0000 01 01 02 00000000 ffffffff",
            "c0 81 0000 63 01 07 01 00", "c0 81 0000 1e 02 00 05 04", "c0 81 0000 1e 02 0a", "c0 81 0000 1e 02 77 01",
            "c0 81 0000 1e", "c0 81 0000 00 fc 00 00 00 01 09 41", "c0 02 46 05 6b 01 ffffffff 00",
        ] {
            let (list, isComplete) = try message(hex).objects
            #expect(list.isEmpty && !isComplete, "\(hex)")
        }
        // A large count without data costs nothing.
        #expect(try objects("c0 01 1e 02 09 ffffffff")[0].points == .count(.max))
        #expect(DNP3Message(hexBytes("c0 81 00"), source: 1, destination: 2) == nil)
        #expect(DNP3Message(hexBytes("c0"), source: 1, destination: 2) == nil)
        var state: UInt64 = 7
        for length in 0..<3000 {
            let bytes = Data((0..<length % 90).map { _ in
                state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                return UInt8(truncatingIfNeeded: state >> 56) & (length % 2 == 0 ? 0x7f : 0xff)
            })
            _ = DNP3Frame.parse(Data([5, 0x64]) + bytes)
            for function in [1, 2, 11, 32, 129] as [UInt8] {
                for object in DNP3Message(Data([0xc0, function]) + bytes, source: 1, destination: 2)?.objects.list ?? [] {
                    _ = (object.relayCommands, object.setPoints, object.times, object.files, object.texts)
                }
            }
        }
    }
}
