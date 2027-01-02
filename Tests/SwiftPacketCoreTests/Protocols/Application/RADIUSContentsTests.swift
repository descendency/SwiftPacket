import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("RADIUS attributes")
struct RADIUSContentsTests {
    private func value(_ type: UInt8, _ hex: String) -> RADIUSValue {
        RADIUSAttribute(type: type, value: hexBytes(hex)).contents
    }

    @Test("Texts, addresses, numbers and vendors")
    func values() {
        #expect(value(1, "616c696365") == .text("alice"))
        #expect(value(8, "0a000001") == .address(IPv4Address(10, 0, 0, 1)))
        #expect(value(95, "00000000000000000000000000000001") == .addressV6(.loopback))
        #expect(value(6, "00000002") == .number(2, name: "Framed"))
        #expect(value(6, "000000ff") == .number(255, name: nil))
        #expect(value(40, "00000003") == .number(3, name: "Interim-Update"))
        // With and without the number of the tunnel.
        #expect(value(66, "01 312e322e332e34") == .text("1.2.3.4") && value(66, "312e322e332e34") == .text("1.2.3.4"))
        #expect(value(26, "00000137 0b04 aabb 19") == .vendor(311, [RADIUSAttribute(type: 11, value: hexBytes("aabb"))]))
        // A password is not text, and neither is what has the wrong size.
        #expect(value(2, "616263") == .bytes(Data("abc".utf8)))
        #expect(value(8, "0a0000") == .bytes(hexBytes("0a0000")) && value(6, "") == .bytes(Data()))
        #expect(value(26, "000001") == .bytes(hexBytes("000001")) && value(250, "01") == .bytes(Data([1])))
        for type in 0...255 as ClosedRange<UInt8> {
            for size in 0..<20 { _ = RADIUSAttribute(type: type, value: Data(repeating: 1, count: size)).contents }
        }
    }

    @Test("Codes and the older ports")
    func codes() throws {
        let bytes = hexBytes("2b 07 0014") + Data(count: 16)
        let radius = try #require(try RADIUSDecoder().decode(bytes).layer as? RADIUS)
        #expect(radius.codeName == "CoA-Request" && radius.isRequest == true && radius.attribute(1) == nil)
        for port in [1645, 1646, 1812, 1813] as [UInt16] {
            #expect(UDPDecoder.nextLayerType(source: 40_000, destination: port) == .radius)
            #expect(UDPDecoder.nextLayerType(source: port, destination: 40_000) == .radius)
        }
    }
}
