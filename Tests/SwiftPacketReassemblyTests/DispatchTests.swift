import Foundation
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport
import Testing

@Suite("Stream dispatch and HTTP request tracking")
struct DispatchTests {
    private struct Conversation {
        var engine = StreamAssembler.Engine(configuration: .init(tls: nil, ssh: nil))
        var client: UInt32 = 1
        var server: UInt32 = 1

        mutating func send(_ text: String, reply: Bool = false) -> [Data] {
            let bytes = Array(text.utf8)
            let packet = TCPFixtures.packet(seq: reply ? server : client, flags: 0x18, payload: bytes, reverse: reply)
            if reply { server += UInt32(bytes.count) } else { client += UInt32(bytes.count) }
            return engine.process(packet).map { event in
                guard case .http(let http) = event else {
                    Issue.record("Unexpected non-HTTP event")
                    return Data()
                }
                return http.body
            }
        }
    }

    private let head = "HEAD / HTTP/1.1\r\n\r\n"
    private let get = "GET / HTTP/1.1\r\n\r\n"
    private let response = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"

    @Test("A split leading CRLF is accepted and binary continuation bytes are body data")
    func split() {
        var flow = Conversation()
        #expect(flow.send("\r").isEmpty)
        #expect(flow.send("\n" + get) == [Data()])
        #expect(flow.send(response, reply: true).isEmpty)
        #expect(flow.send("\0", reply: true) == [Data([0])])
    }

    @Test("The queue retains exactly 256 requests and loses tracking at 257")
    func limit() {
        for count in [1, 2, 255, 256, 257] {
            var flow = Conversation()
            #expect(flow.send(String(repeating: head, count: count)).count == count)
            let bodies = flow.send(response + "x", reply: true)
            #expect(bodies == [count > 256 ? Data([120]) : Data()])
        }
    }

    @Test("HEAD and GET stay ordered through tail compaction and interim responses")
    func pipeline() {
        var flow = Conversation()
        #expect(flow.send(head).count == 1)
        for index in 0..<520 {
            let isHead = index.isMultiple(of: 2)
            #expect(flow.send(isHead ? get : head).count == 1)
            let interim = index.isMultiple(of: 5) ? "HTTP/1.1 100 Continue\r\n\r\n" : ""
            let bodies = flow.send(interim + response + (isHead ? "" : "x"), reply: true)
            #expect(bodies.count == (interim.isEmpty ? 1 : 2))
            #expect(bodies.last == (isHead ? Data() : Data([120])))
        }
        #expect(flow.send(response, reply: true) == [Data()])
    }

    @Test("An ACK with no payload can evict an open body and its slot can be reused")
    func ackEviction() {
        var engine = StreamAssembler.Engine(
            configuration: .init(tls: nil, ssh: nil), reassemblerConfiguration: .init(maximumStreams: 1))
        let open = Array("HTTP/1.1 200 OK\r\n\r\nbody".utf8)
        #expect(engine.process(TCPFixtures.packet(seq: 10, flags: 0x18, payload: open, reverse: true)).isEmpty)
        let events = engine.process(TCPFixtures.packet(seq: 1, flags: 0x10))
        guard case .http(let event)? = events.first else {
            Issue.record("Missing eviction event")
            return
        }
        #expect(events.count == 1)
        #expect(event.body == Data("body".utf8))
        #expect(event.bodyTruncated)
        let next = TCPFixtures.packet(seq: 800, flags: 0x18, payload: Array(get.utf8), reverse: true)
        #expect(engine.process(next).count == 1)
        #expect(engine.streamCount == 1)
        #expect(engine.close().isEmpty)
    }

    @Test("Every first byte agrees with the standalone parser across a segment boundary")
    func firstByte() {
        for byte in UInt8.min...UInt8.max {
            var single = HTTPStreamAssembler.Engine()
            var composite = StreamAssembler.Engine(configuration: .init(tls: nil, ssh: nil))
            let start = TCPFixtures.packet(seq: 1, flags: 0x18, payload: [byte])
            let rest = TCPFixtures.packet(seq: 2, flags: 0x18, payload: Array("ET / HTTP/1.1\r\n\r\n".utf8))
            for packet in [start, rest] {
                let expected = single.process(packet).map(StreamEvent.http)
                let actual = composite.process(packet)
                #expect(StreamAssemblerTests.lines(actual) == StreamAssemblerTests.lines(expected), "byte \(byte)")
            }
        }
    }

    @Test("A new SYN without data still delivers the prior connection's close-delimited body")
    func reuse() {
        var engine = StreamAssembler.Engine(configuration: .init(tls: nil, ssh: nil))
        let open = Array("HTTP/1.1 200 OK\r\n\r\nbody".utf8)
        _ = engine.process(TCPFixtures.packet(seq: 1, flags: 0x02))
        _ = engine.process(TCPFixtures.packet(seq: 90, flags: 0x18, payload: open, reverse: true))
        let events = engine.process(TCPFixtures.packet(seq: 5000, flags: 0x02))
        guard case .http(let event)? = events.first else {
            Issue.record("Missing prior connection body")
            return
        }
        #expect(events.count == 1)
        #expect(event.body == Data("body".utf8))
        #expect(engine.close().isEmpty)
    }
}
