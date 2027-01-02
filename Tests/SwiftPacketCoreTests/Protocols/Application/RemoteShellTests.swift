import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("Telnet, rlogin and rsh")
struct RemoteShellTests {
    /// A server that asks for the type of the terminal, and a client that tells it.
    private let bytes: Data = {
        var data = Data([255, 253, 24, 255, 251, 1])
        data += Data("log".utf8)
        data += Data([255, 255])
        data += Data("in".utf8)
        data += Data([255, 250, 24, 0])
        data += Data("XTERM".utf8)
        data += Data([255, 240, 255, 244])
        data += Data("x".utf8)
        return data
    }()
    private let prompt: Data = Data("log".utf8) + Data([255])

    @Test("Commands and text, also when they arrive one byte at a time")
    func items() {
        let expected: [TelnetItem] = [
            .negotiation(.do, .terminalType), .negotiation(.will, TelnetOption(rawValue: 1)),
            .text(prompt + Data("in".utf8)), .values(.terminalType, Data("\0XTERM".utf8)),
            .command(244), .text(Data("x".utf8)),
        ]
        var reader = TelnetReader()
        #expect(reader.read(bytes) == expected)
        var slow = TelnetReader()
        var (text, others): (Data, [TelnetItem]) = (Data(), [])
        for byte in bytes {
            for item in slow.read(Data([byte])) {
                if case .text(let part) = item { text += part } else { others.append(item) }
            }
        }
        #expect(text == prompt + Data("inx".utf8))
        #expect(others == expected.filter { if case .text = $0 { false } else { true } })
        #expect(TelnetReader.looksLikeTelnet(bytes))
        #expect(!TelnetReader.looksLikeTelnet(bytes.prefix(5)))
        #expect(!TelnetReader.looksLikeTelnet(Data([255, 253, 24, 0x41, 251, 1])))
    }

    @Test("An endless option does not grow")
    func endless() {
        var reader = TelnetReader()
        _ = reader.read(Data([255, 250, 24]))
        for _ in 0..<100 { #expect(reader.read(Data(repeating: 65, count: 1000)).isEmpty) }
        #expect(reader.read(Data([255, 240])) == [.values(.terminalType, Data(repeating: 65, count: TelnetReader.maximumValues))])
        _ = reader.read(Data([255, 250, 24, 1]))
        reader.reset()
        #expect(reader.read(Data("a".utf8)) == [.text(Data("a".utf8))])
    }

    @Test("The values of options")
    func values() {
        func values(_ option: TelnetOption, _ bytes: [UInt8]) -> TelnetValues { TelnetValues(option, Data(bytes)) }
        #expect(values(.terminalType, [0] + Array("vt100".utf8)) == .text("vt100"))
        #expect(values(.terminalType, [1]) == .request)
        #expect(values(.windowSize, [0, 80, 0, 24]) == .windowSize(columns: 80, rows: 24))
        #expect(values(.windowSize, [0, 80, 0]) == .other(Data([0, 80, 0])))
        #expect(
            values(.environment, Array("\0\0USER\u{1}ro\u{2}\u{1}\u{3}X".utf8))
                == .environment([.init(name: "USER", value: "ro\u{1}"), .init(name: "X", value: nil)]))
        #expect(values(.environment, [0]) == .environment([]))
        #expect(values(.authentication, [0, 2, 0, 9, 9]) == .authentication(method: 2, Data([9, 9])))
        #expect(values(.authentication, [2, 2, 0, 2]) == .authenticationReply(method: 2, .accepted))
        #expect(values(.authentication, [2, 15, 0, 3]) == .authenticationReply(method: 15, .accepted))
        #expect(values(.authentication, [2, 2, 0, 1]) == .authenticationReply(method: 2, .rejected))
        #expect(values(.authentication, [2, 15, 0, 4]) == .authenticationReply(method: 15, .rejected))
        #expect(values(.authentication, [3] + Array("root".utf8)) == .authenticationName("root"))
        #expect(values(.encryption, [3, 0]) == .encryptionStart)
        for option in UInt8.min...UInt8.max {
            for count in 0..<5 { _ = values(TelnetOption(rawValue: option), [UInt8](repeating: option % 5, count: count)) }
        }
        #expect(TelnetOption.windowSize.description == "window size")
        #expect(TelnetOption(rawValue: 200).description == "option 200")
    }

    @Test("The start of rlogin")
    func rlogin() {
        let bytes = Data("\0alice\0root\0xterm/38400\0rest".utf8)
        guard case .request(let request) = RloginRequest.parse(bytes) else {
            Issue.record("no request")
            return
        }
        #expect((request.clientUser, request.serverUser) == ("alice", "root"))
        #expect((request.terminal, request.speed) == ("xterm", "38400"))
        #expect(bytes.dropFirst(request.bytesConsumed) == Data("rest".utf8))
        for count in 0..<request.bytesConsumed { #expect(RloginRequest.parse(bytes.prefix(count)) == .incomplete) }
        #expect(RloginRequest.parse(Data("alice".utf8)) == .malformed)
        #expect(RloginRequest.parse(Data([0]) + Data(repeating: 65, count: 2000)) == .malformed)
    }

    @Test("The window of rlogin")
    func rloginWindow() {
        let bytes = Data([9, 0xFF, 0xFF, 0x73, 0x73, 0, 24, 0, 80, 2, 128, 1, 224, 7]).dropFirst()
        let window = RloginWindow.parse(bytes)
        #expect((window?.rows, window?.columns) == (24, 80))
        #expect((window?.pixelWidth, window?.pixelHeight) == (640, 480))
        for count in 0..<RloginWindow.size { #expect(RloginWindow.parse(bytes.prefix(count)) == nil) }
        #expect(RloginWindow.parse(Data(repeating: 0xFF, count: 12)) == nil)
    }

    @Test("The start of rsh")
    func rsh() {
        let bytes = Data("1022\0alice\0root\0uname -a\0rest".utf8)
        guard case .request(let request) = RemoteShellRequest.parse(bytes) else {
            Issue.record("no request")
            return
        }
        #expect(request.errorPort == 1022)
        #expect((request.clientUser, request.serverUser, request.command) == ("alice", "root", "uname -a"))
        #expect(bytes.dropFirst(request.bytesConsumed) == Data("rest".utf8))
        for count in 0..<request.bytesConsumed { #expect(RemoteShellRequest.parse(bytes.prefix(count)) == .incomplete) }
        guard case .request(let plain) = RemoteShellRequest.parse(Data("0\0a\0b\0ls\0".utf8)),
            case .request(let bare) = RemoteShellRequest.parse(Data("\0a\0b\0ls\0".utf8))
        else {
            Issue.record("no request without a port")
            return
        }
        #expect(plain.errorPort == nil)
        #expect(bare.command == "ls")
        #expect(RemoteShellRequest.parse(Data("<34>Oct 11 su: failed".utf8)) == .malformed)
        #expect(RemoteShellRequest.parse(Data("99999\0a\0b\0ls\0".utf8)) == .malformed)
        #expect(RemoteShellRequest.parse(Data("1234567".utf8)) == .malformed)
    }
}
