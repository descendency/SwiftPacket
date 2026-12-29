import Foundation
import SwiftPacket

/// Compare protocol rejection, request tracking and continuation on predecoded stacks.
func dispatchProfile(_ harness: inout Harness) {
    let decoder = StackDecoder()
    let config = StreamAssembler.Configuration(tls: nil, ssh: nil)
    func frame(_ port: Int, _ bytes: [UInt8], reply: Bool = false, offset: Int = 0) -> DecodedStack {
        let tcp = Wire.tcp(reply ? 80 : port, reply ? port : 80, seq: UInt32(offset + 1), flags: 0x18, bytes)
        let ip = Wire.ip(reply ? .server : .client, reply ? .client : .server, 6, tcp)
        var stack = DecodedStack()
        decoder.decode(Data(ip), startingAt: .ethernet, into: &stack)
        return stack
    }
    func measure(_ name: String, _ frames: [DecodedStack], expected: Int) {
        harness.measure("Dispatch", name, operations: frames.count) {
            var engine = StreamAssembler.Engine(configuration: config)
            var events: [StreamEvent] = []
            var total = 0
            for stack in frames {
                events.removeAll(keepingCapacity: true)
                engine.process(stack, into: &events)
                total += events.count
            }
            precondition(total == expected)
            return total
        }
    }
    let ports = 40000..<41024
    let request = Array("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
    let response = Array("HTTP/1.1 204 No Content\r\n\r\n".utf8)
    measure("HTTP rejected", ports.map { frame($0, [23, 3, 3, 0, 1, 42]) }, expected: 0)
    measure("HTTP queue", ports.map { frame($0, request) }, expected: ports.count)
    measure("HTTP paired", ports.flatMap { [frame($0, request), frame($0, response, reply: true)] },
        expected: 2 * ports.count)
    measure("HTTP partial", ports.flatMap {
        [frame($0, Array(request.prefix(5))), frame($0, Array(request.dropFirst(5)), offset: 5)]
    }, expected: ports.count)
    measure("HTTP pipeline", ports.flatMap {
        [frame($0, request + request), frame($0, response + response, reply: true)]
    }, expected: 4 * ports.count)
}
