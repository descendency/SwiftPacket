import Foundation
import Testing
@testable import SwiftPacketCore

@Suite("TACACS+")
struct TACACSPlusTests {
    private static func packet(
        type: UInt8, sequence: UInt8, flags: UInt8 = 1, version: UInt8 = 0xC0, _ body: [UInt8]
    ) throws -> TACACSPlusPacket {
        let head: [UInt8] = [version, type, sequence, flags, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, UInt8(body.count)]
        guard case let .packet(packet, consumed) = TACACSPlusPacket.parse(Data(head + body + [0xC0])) else {
            throw DecodingError.malformed("no packet")
        }
        #expect(consumed == 12 + body.count)
        return packet
    }
    private static func text(_ value: String) -> [UInt8] { Array(value.utf8) }

    @Test("an authentication from start to end")
    func authentication() throws {
        let start = try Self.packet(
            type: 1, sequence: 1, [1, 15, 2, 2, 5, 4, 8, 3] + Self.text("alicetty110.0.0.9pwd"))
        #expect(start.sessionID == 0x0102_0304)
        #expect(!start.isFromServer && start.isUnencrypted && !start.isSingleConnection)
        guard case let .authenticationStart(asked) = start.message() else { Issue.record("no start"); return }
        #expect(asked.action == .login)
        #expect(asked.origin.user == "alice" && asked.origin.port == "tty1")
        #expect(asked.origin.remoteAddress == "10.0.0.9" && asked.origin.privilegeLevel == 15)
        #expect(asked.origin.authenticationType == .pap && asked.origin.isEnable)
        #expect(asked.data == Data("pwd".utf8))

        let reply = try Self.packet(type: 1, sequence: 2, [5, 1, 0, 2, 0, 1] + Self.text("P:") + [9])
        guard case let .authenticationReply(answer) = reply.message() else { Issue.record("no reply"); return }
        #expect(reply.isFromServer)
        #expect(answer.status == .getPassword && answer.isNoEcho)
        #expect(answer.serverMessage == "P:" && answer.data == Data([9]))

        let more = try Self.packet(type: 1, sequence: 3, [0, 0, 0, 2, 1] + Self.text("no"))
        guard case let .authenticationContinue(end) = more.message() else { Issue.record("no continue"); return }
        #expect(end.isAbort && end.userMessage.isEmpty && end.data == Data("no".utf8))
    }

    @Test("authorization and accounting carry arguments")
    func arguments() throws {
        let ask = try Self.packet(
            type: 2, sequence: 1,
            [6, 1, 1, 1, 1, 0, 0, 3, 13, 8, 15] + Self.text("aservice=shellcmd=showcmd-arg=version"))
        guard case let .authorizationRequest(request) = ask.message() else { Issue.record("no request"); return }
        #expect(request.arguments == ["service=shell", "cmd=show", "cmd-arg=version"])
        #expect(request.command == "show version")

        let answer = try Self.packet(type: 2, sequence: 2, [1, 1, 0, 1, 0, 0, 3] + Self.text("!a=b"))
        guard case let .authorizationReply(reply) = answer.message() else { Issue.record("no reply"); return }
        #expect(reply.status == .passAdd && reply.serverMessage == "!" && reply.arguments == ["a=b"])

        let count = try Self.packet(type: 3, sequence: 1, [4, 6, 1, 1, 1, 0, 0, 0, 2, 4, 9] + Self.text("cmd=task_id*7"))
        guard case let .accountingRequest(task) = count.message() else { Issue.record("no accounting"); return }
        #expect(task.isStop && !task.isStart && !task.isWatchdog)
        #expect(task.command == nil && task.arguments == ["cmd=", "task_id*7"])

        let done = try Self.packet(type: 3, sequence: 2, [0, 0, 0, 0, 2])
        guard case let .accountingReply(result) = done.message() else { Issue.record("no result"); return }
        #expect(result.status == .error)
    }

    @Test("the secret reveals a body and a wrong one does not")
    func obfuscation() throws {
        // The pad was computed with Python's hashlib from RFC 8907 section 4.5.
        let packet = try Self.packet(type: 1, sequence: 2, flags: 4, Self.hidden)
        #expect(packet.isSingleConnection && !packet.isUnencrypted)
        guard case let .authenticationReply(reply) = packet.message(secret: Data("bench-secret".utf8)) else {
            Issue.record("no reply")
            return
        }
        #expect(reply.status == .getPassword && reply.serverMessage == "Password for alice: ")
        #expect(packet.message() == nil)
        #expect(packet.message(secret: Data("other".utf8)) == nil)
    }
    private static let hidden: [UInt8] = [
        0xB1, 0x6B, 0xD5, 0x78, 0xC4, 0xF7, 0x0C, 0xA3, 0x10, 0x23, 0x34, 0x77, 0xA9, 0x6A,
        0x77, 0xC6, 0x8D, 0xB7, 0x26, 0x50, 0x86, 0x7E, 0x28, 0x91, 0x2B, 0x2E,
    ]

    @Test("a stream that is short or something else")
    func framing() {
        let head: [UInt8] = [0xC1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 4]
        for count in 0...12 {
            guard case .incomplete = TACACSPlusPacket.parse(Data(head.prefix(count))) else {
                Issue.record("\(count) bytes")
                continue
            }
        }
        for bytes in [[0x16, 3, 1], [0xC0, 4], [0xC0, 1, 0], [0xC0, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0]] as [[UInt8]] {
            #expect(TACACSPlusPacket.parse(Data(bytes)) == .malformed)
        }
    }

    @Test("a body whose lengths do not add up has no message")
    func lengths() throws {
        #expect(try Self.packet(type: 3, sequence: 2, [0, 1, 0, 0, 1]).message() == nil)
        #expect(try Self.packet(type: 3, sequence: 2, [0, 0, 0, 0, 1, 9]).message() == nil)
    }
}
