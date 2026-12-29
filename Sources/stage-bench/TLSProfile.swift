import Foundation
import SwiftPacket

// Compare the stream's owned-buffer path with the public packet parser.
// Inputs and the decoded TCP stacks are prepared outside the timed loop.
func tlsProfile(_ harness: inout Harness) throws {
    var random = Random(state: 42)
    let hello = Wire.clientHello(&random, "assets.example.com")
    let first = Wire.record(22, hello)
    let decoder = StackDecoder()
    let cases = [
        ("ClientHello", first),
        ("Hello + data", first + Wire.record(23, random.bytes(600))),
        ("Split handshake", Wire.record(22, Array(hello.prefix(80))) + Wire.record(22, Array(hello.dropFirst(80)))),
        ("Server flight", Wire.serverFlight(&random)),
        ("Four records", first + Wire.record(20, [1]) + Wire.record(23, [1]) + Wire.record(23, [2])),
    ]
    for (name, bytes) in cases {
        let data = Data(bytes)
        let packet = Wire.ip(.client, .server, 6, Wire.tcp(40_000, 443, flags: 0x18, bytes))
        var stack = DecodedStack()
        decoder.decode(Data(packet), startingAt: .ethernet, into: &stack)
        let tls = try TLSDecoder.parse(data)
        precondition(!tls.isTruncated && (tls.clientHello != nil || tls.serverHello != nil))
        try harness.measure("TLS packet", name) {
            (try TLSDecoder.parse(data)).records.count
        }
        let config = StreamAssembler.Configuration(http: nil, ssh: nil)
        var check = StreamAssembler.Engine(configuration: config)
        precondition(!check.process(stack).isEmpty)
        harness.measure("TLS stream", name) {
            var engine = StreamAssembler.Engine(configuration: config)
            return engine.process(stack).count
        }
    }

    func measure(_ name: String, body: Data) {
        precondition(TLSClientHello.parse(body) != nil)
        harness.measure("ClientHello body", name) {
            let parsed = TLSClientHello.parse(body)!
            return parsed.cipherSuites.count + parsed.alpnProtocols.count + parsed.extensionTypes.count
        }
    }
    measure("Mixed fixture", body: Data(hello.dropFirst(4)))
    measure("Short SNI", body: Data(Wire.clientHello(&random, "example.com").dropFirst(4)))
    let prefix = [3, 3] + [UInt8](repeating: 0, count: 32) + [0]
    func body(_ extensions: [UInt8], ciphers: Int = 1) -> Data {
        let suites = (0..<ciphers).flatMap { _ in Wire.be16(0x1301) }
        return Data(Wire.join(prefix, Wire.be16(suites.count), suites, [1, 0], Wire.be16(extensions.count), extensions))
    }
    for count in [1, 16, 64] {
        measure("Ciphers \(count)", body: body([], ciphers: count))
    }
    for count in [1, 2, 3, 4, 8] {
        let names: [UInt8] = (0..<count).flatMap { [UInt8(2), 104, UInt8(48 + $0)] }
        let list = Wire.be16(names.count) + names
        measure("ALPN \(count)", body: body([0, 16] + Wire.be16(list.count) + list))
    }
    for count in [24, 25, 48] {
        let entries: [UInt8] = (0..<count).flatMap { Wire.be16(1000 + $0) + [0, 0] }
        measure("Extensions \(count)", body: body(entries))
    }
}
