import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketReassembly
import SwiftPacketTestSupport

/// Where streams and connections begin and end: closes, retransmits, port
/// reuse, eviction at the cap, and bogus timestamps.
@Suite("Stream lifecycle")
struct StreamLifecycleTests {
    static let fin: UInt16 = 0x01
    static let syn: UInt16 = 0x02
    static let rst: UInt16 = 0x04
    static let ack: UInt16 = 0x10
    static let second: Int64 = 1_000_000_000

    static func segment(
        _ seq: UInt32, _ flags: UInt16, _ text: String = "", fromServer: Bool = false
    ) -> Packet {
        TCPFixtures.packet(seq: seq, flags: flags, payload: Array(text.utf8), reverse: fromServer)
    }

    /// One data segment of a flow of its own (distinct client port).
    static func otherFlow(_ port: UInt16, _ text: String = "x") throws -> Packet {
        let wire = try serializeLayers([
            IPv4(
                proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, 9),
                destinationAddress: IPv4Address(10, 0, 0, 2)),
            TCP(sourcePort: port, destinationPort: 80, sequenceNumber: 1, flags: [.ack]),
            Payload(Data(text.utf8)),
        ])
        return Packet.decode(wire, startingAt: .ipv4, using: .standard)
    }

    /// `text` of each delivery, with `~n` for a gap of n and `.` for an end.
    static func summary(_ deliveries: [TCPSegmentDelivery]) -> [String] {
        deliveries.map { delivery in
            let gap = delivery.hasGap ? "~\(delivery.gapLength)" : ""
            let text = String(decoding: delivery.data, as: UTF8.self)
            let end = delivery.isEnd ? "." : ""
            return "\(gap)\(text)\(end)"
        }
    }

    static func deliveries(_ packets: [Packet]) -> [String] {
        var engine = TCPReassembler.Engine()
        var out: [TCPSegmentDelivery] = []
        for (index, packet) in packets.enumerated() {
            engine.process(packet, nowNanoseconds: Int64(index + 1) * second, into: &out)
        }
        return summary(out)
    }

    // MARK: After the end

    @Test("a FIN segment retransmitted after the close is delivered once")
    func retransmittedFIN() {
        let last = Self.segment(101, Self.fin | Self.ack, "PAY")
        let result = Self.deliveries([Self.segment(100, Self.syn), last, last, last])
        #expect(result == ["PAY", "."])
    }

    @Test("a repeated RST and data delivered before it are ignored")
    func stragglersAfterReset() {
        let data = Self.segment(101, Self.ack, "data")
        let reset = Self.segment(105, Self.rst)
        let result = Self.deliveries([Self.segment(100, Self.syn), data, reset, reset, data])
        #expect(result == ["data", "."])
    }

    @Test("data past a RST is still delivered: the RST may have been injected")
    func dataAfterReset() {
        let result = Self.deliveries([
            Self.segment(101, Self.ack, "one"), Self.segment(104, Self.rst),
            Self.segment(104, Self.ack, "two"),
        ])
        #expect(result == ["one", ".", "two"])
    }

    @Test("a RST for a stream never seen does not hide the data around it")
    func resetWithoutStream() {
        let result = Self.deliveries([
            Self.segment(500, Self.rst), Self.segment(400, Self.ack, "data"),
        ])
        #expect(result == [".", "data"])
    }

    @Test("closed streams are forgotten after the timeout and beyond the stream cap")
    func closedStreamsAreForgotten() throws {
        let last = Self.segment(101, Self.fin | Self.ack, "x")
        var engine = TCPReassembler.Engine(configuration: .init(streamTimeout: 10, maximumStreams: 1))
        #expect(engine.process(last, nowNanoseconds: Self.second).count == 2)
        #expect(engine.process(last, nowNanoseconds: 2 * Self.second).isEmpty)
        // Idle for longer than the timeout: a new stream, picked up mid-way.
        #expect(engine.process(last, nowNanoseconds: 60 * Self.second).count == 2)
        // Pushed out by another closed stream: likewise.
        var wire = Data(try Self.otherFlow(7).data)
        wire[33] = UInt8(Self.fin)  // the TCP flags byte
        let other = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        #expect(engine.process(other, nowNanoseconds: 61 * Self.second).count == 2)
        #expect(engine.process(last, nowNanoseconds: 62 * Self.second).count == 2)
        #expect(engine.streamCount == 0)
    }

    // MARK: Port reuse

    @Test("a SYN with a new initial sequence number starts a new stream", arguments: [50, 5_000_000] as [UInt32])
    func portReuse(isn: UInt32) {
        let result = Self.deliveries([
            Self.segment(1000, Self.syn), Self.segment(1001, Self.ack, "old"),
            Self.segment(1010, Self.ack, "held"),
            Self.segment(isn, Self.syn), Self.segment(isn &+ 1, Self.ack, "new"),
        ])
        #expect(result == ["old", "~6held", ".", "new"])
    }

    @Test("a SYN repeated, or captured after its data, does not restart the stream")
    func ownSYNIsNotReuse() {
        let repeated = Self.deliveries([
            Self.segment(1000, Self.syn), Self.segment(1001, Self.ack, "a"),
            Self.segment(1000, Self.syn), Self.segment(1002, Self.ack, "b"),
        ])
        #expect(repeated == ["a", "b"])
        let late = Self.deliveries([
            Self.segment(1001, Self.ack, "a"), Self.segment(1000, Self.syn),
            Self.segment(1002, Self.ack, "b"),
        ])
        #expect(late == ["a", "b"])
    }

    @Test("a new connection may follow a close on the same ports at once")
    func reuseAfterClose() {
        let result = Self.deliveries([
            Self.segment(100, Self.syn), Self.segment(101, Self.fin | Self.ack, "a"),
            Self.segment(900, Self.syn), Self.segment(901, Self.fin | Self.ack, "b"),
        ])
        #expect(result == ["a", ".", "b", "."])
    }

    // MARK: Connections

    static func handshake(client: UInt32, server: UInt32) -> [Packet] {
        [
            segment(client, syn), segment(server, syn | ack, fromServer: true),
            segment(client &+ 1, ack),
        ]
    }

    @Test("a normal close leaves nothing behind and closes the connection once")
    func normalClose() {
        var engine = TCPConnectionAssembler.Engine()
        var events: [TCPConnectionEvent] = []
        var packets = Self.handshake(client: 100, server: 500)
        packets += [
            Self.segment(101, Self.ack, "hi"), Self.segment(501, Self.ack, "yo", fromServer: true),
            Self.segment(103, Self.fin | Self.ack), Self.segment(503, Self.fin | Self.ack, fromServer: true),
            Self.segment(104, Self.ack),  // the final ACK
        ]
        for packet in packets { engine.process(packet, nowNanoseconds: Self.second, into: &events) }
        #expect(engine.connectionCount == 0)
        #expect(engine.streamCount == 0)
        engine.flush(nowNanoseconds: 10_000 * Self.second, into: &events)
        #expect(events.filter(\.isEnd).count == 2)
        #expect(events.filter(\.isConnectionClosed).count == 1)
        #expect(events.last?.isConnectionClosed == true)
    }

    @Test("a reset delivers what the other direction had buffered, then closes")
    func resetDrainsBothDirections() {
        var engine = TCPConnectionAssembler.Engine()
        var events: [TCPConnectionEvent] = []
        var packets = Self.handshake(client: 100, server: 500)
        packets += [
            Self.segment(105, Self.ack, "late"), Self.segment(501, Self.rst, fromServer: true),
        ]
        for packet in packets { engine.process(packet, nowNanoseconds: Self.second, into: &events) }
        #expect(events.map { String(decoding: $0.data, as: UTF8.self) } == ["late", ""])
        #expect(events.first?.gapLength == 4)
        #expect(events.map(\.isConnectionClosed) == [false, true])
        #expect(engine.connectionCount == 0)
        #expect(engine.streamCount == 0)
        #expect(engine.flush(force: true, nowNanoseconds: Self.second).isEmpty)
    }

    @Test("reusing the ports of an open connection closes it and starts another")
    func connectionPortReuse() throws {
        var engine = TCPConnectionAssembler.Engine()
        var events: [TCPConnectionEvent] = []
        var packets = Self.handshake(client: 100, server: 500)
        packets.append(Self.segment(101, Self.ack, "old"))
        packets += Self.handshake(client: 9000, server: 7000)
        packets.append(Self.segment(9001, Self.ack, "new"))
        packets.append(Self.segment(7001, Self.ack, "reply", fromServer: true))
        for packet in packets { engine.process(packet, nowNanoseconds: Self.second, into: &events) }
        let texts = events.map { String(decoding: $0.data, as: UTF8.self) }
        try #require(texts == ["old", "", "", "new", "reply"])
        // The old connection's two ends, delivered as it is closed.
        #expect(events.map(\.isConnectionClosed) == [false, true, true, false, false])
        #expect(events[3].direction == .clientToServer)
        #expect(events[4].direction == .serverToClient)
        #expect(engine.connectionCount == 1)
        #expect(engine.streamCount == 2)
    }

    // MARK: The stream cap

    @Test("HTTP, TLS and SSH state stays within the TCP stream cap")
    func streamEnginesRespectCap() throws {
        let configuration = TCPReassembler.Configuration(maximumStreams: 10)
        var http = HTTPStreamAssembler.Engine(reassemblerConfiguration: configuration)
        var tls = TLSStreamAssembler.Engine(reassemblerConfiguration: configuration)
        var ssh = SSHStreamAssembler.Engine(reassemblerConfiguration: configuration)
        for port in 1...UInt16(200) {
            let packet = try Self.otherFlow(port, "GET /")
            _ = http.process(packet, nowNanoseconds: Self.second)
            _ = tls.process(packet, nowNanoseconds: Self.second)
            _ = ssh.process(packet, nowNanoseconds: Self.second)
        }
        #expect(http.trackedStreamCount == 10)
        #expect(tls.trackedStreamCount == 10)
        #expect(ssh.trackedStreamCount == 10)
    }

    @Test("a stream evicted at the cap is not spliced together when it resumes")
    func evictionDoesNotSplice() throws {
        var http = HTTPStreamAssembler.Engine(reassemblerConfiguration: .init(maximumStreams: 1))
        var events: [HTTPStreamEvent] = []
        let head = "POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nAAAAA"
        http.process(Self.segment(1, Self.ack, head), nowNanoseconds: Self.second, into: &events)
        http.process(try Self.otherFlow(9), nowNanoseconds: Self.second, into: &events)
        http.process(Self.segment(9001, Self.ack, "ZZZZZ"), nowNanoseconds: Self.second, into: &events)
        http.close(nowNanoseconds: Self.second, into: &events)
        #expect(events.isEmpty)
    }

    @Test("an evicted read-until-close body is reported as truncated")
    func evictionReportsPartialBody() throws {
        var http = HTTPStreamAssembler.Engine(reassemblerConfiguration: .init(maximumStreams: 1))
        var events: [HTTPStreamEvent] = []
        let response = "HTTP/1.1 200 OK\r\n\r\npartial"
        http.process(
            Self.segment(1, Self.ack, response, fromServer: true), nowNanoseconds: Self.second, into: &events)
        #expect(events.isEmpty)
        http.process(try Self.otherFlow(9), nowNanoseconds: Self.second, into: &events)
        #expect(events.count == 1)
        #expect(events.first.map { String(decoding: $0.body, as: UTF8.self) } == "partial")
        #expect(events.first?.bodyTruncated == true)
    }

    // MARK: HEAD

    /// Runs `requests` then `responses`, one segment each, and returns the
    /// responses as "status body".
    static func responses(to requests: [String], _ responses: [String]) -> [String] {
        var http = HTTPStreamAssembler.Engine()
        var events: [HTTPStreamEvent] = []
        for (texts, fromServer) in [(requests, false), (responses, true)] {
            var sequence: UInt32 = 1
            for text in texts {
                http.process(
                    segment(sequence, ack, text, fromServer: fromServer), nowNanoseconds: second, into: &events)
                sequence += UInt32(text.utf8.count)
            }
        }
        return events.compactMap { event in
            guard case let .response(_, status, _) = event.message.kind else { return nil }
            return "\(status) " + String(decoding: event.body, as: UTF8.self)
        }
    }

    @Test("a response to HEAD has no body, whatever its Content-Length")
    func headResponse() {
        let result = Self.responses(
            to: ["HEAD /a HTTP/1.1\r\n\r\n", "GET /b HTTP/1.1\r\n\r\n"],
            [
                "HTTP/1.1 100 Continue\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n",
                "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno",
            ])
        #expect(result == ["100 ", "200 ", "404 no"])
    }

    @Test("pipelined GET and HEAD responses are matched in order")
    func pipelinedHead() {
        let get = "GET / HTTP/1.1\r\n\r\n"
        let head = "HEAD / HTTP/1.1\r\n\r\n"
        let full = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        let bodiless = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
        let result = Self.responses(to: [get, head, get, head], [full, bodiless, full, bodiless])
        #expect(result == ["200 ok", "200 ", "200 ok", "200 "])
    }

    @Test("a response whose request was not captured is framed by its headers")
    func responseWithoutRequest() {
        let result = Self.responses(to: [], ["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"])
        #expect(result == ["200 ok"])
    }

    // MARK: Time

    @Test("one far-future timestamp does not switch off idle eviction")
    func futureTimestamp() throws {
        var engine = TCPReassembler.Engine()
        let hour = 3_600 * Self.second
        _ = engine.process(try Self.otherFlow(1), nowNanoseconds: Self.second)
        _ = engine.process(try Self.otherFlow(2), nowNanoseconds: 1_000_000 * hour)
        for index in 1...UInt16(40) {
            let time = Int64(index) * hour
            _ = engine.process(try Self.otherFlow(100 + index), nowNanoseconds: time)
            _ = engine.flush(nowNanoseconds: time)
        }
        // Only the last flow is recent.
        #expect(engine.streamCount == 1)
    }

    @Test("a few late packets do not move the clock back")
    func lateTimestamps() throws {
        var engine = TCPReassembler.Engine(configuration: .init(streamTimeout: 10))
        for index in 1...UInt16(100) {
            // Every eighth packet is an hour late.
            let time: Int64 = index % 8 == 0 ? 1 : 3_600
            _ = engine.process(try Self.otherFlow(index), nowNanoseconds: time * Self.second)
        }
        #expect(engine.streamCount == 100)
        // The clock still reads 3,600 s: 9 s later nothing has expired.
        _ = engine.flush(nowNanoseconds: 3_609 * Self.second)
        #expect(engine.streamCount == 100)
        _ = engine.flush(nowNanoseconds: 3_611 * Self.second)
        #expect(engine.streamCount == 0)
    }
}
