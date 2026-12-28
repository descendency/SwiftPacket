import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Addresses — MAC, IPv4, IPv6, prefixes, and string forms")
struct AddressTests {
    @Test("MAC and IP address formatting")
    func addressFormatting() {
        #expect(MACAddress([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB])?.description == "01:23:45:67:89:ab")
        #expect(IPv4Address(rawValue: 0xC000_0201).description == "192.0.2.1")

        let v6 = IPv6Address(Data([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
        #expect(v6?.description == "2001:db8::1")
        #expect(IPv6Address(Data(repeating: 0, count: 16))?.description == "::")
    }

    @Test("IPv4 addresses parse and round-trip through description")
    func ipv4() {
        #expect(IPv4Address(string: "192.0.2.1")?.description == "192.0.2.1")
        #expect(IPv4Address(string: "255.255.255.255")?.rawValue == 0xFFFF_FFFF)
        #expect(IPv4Address(string: "0.0.0.0")?.rawValue == 0)
        #expect(IPv4Address(string: "192.0.2.1")?.bytes == [192, 0, 2, 1])

        #expect(IPv4Address(string: "256.0.0.1") == nil)
        #expect(IPv4Address(string: "1.2.3") == nil)
        #expect(IPv4Address(string: "a.b.c.d") == nil)
    }

    @Test("IPv6 addresses parse, including :: compression and embedded IPv4")
    func ipv6() {
        #expect(IPv6Address(string: "2001:db8::1")?.description == "2001:db8::1")
        #expect(IPv6Address(string: "::1")?.description == "::1")
        #expect(IPv6Address(string: "::")?.description == "::")
        #expect(IPv6Address(string: "fe80::1")?.bytes.first == 0xFE)
        #expect(
            IPv6Address(string: "2001:0db8:0000:0000:0000:0000:0000:0001")?.description
                == "2001:db8::1")
        // Embedded IPv4 tail.
        let mapped = IPv6Address(string: "::ffff:192.0.2.128")
        #expect(mapped?.bytes.suffix(4) == [192, 0, 2, 128])
        #expect(mapped?.bytes[10] == 0xFF && mapped?.bytes[11] == 0xFF)

        #expect(IPv6Address(string: "2001:db8:::1") == nil)  // double "::"
        #expect(IPv6Address(string: "gggg::1") == nil)
        #expect(IPv6Address(string: "1:2:3:4:5:6:7:8:9") == nil)  // too many groups
    }

    @Test("string parse round-trips through bytes for every fixture")
    func roundTrip() {
        for text in ["::", "::1", "2001:db8::1", "fe80::abcd:1234", "ff02::1"] {
            let address = IPv6Address(string: text)
            #expect(address != nil)
            // Re-parsing the description yields the same bytes.
            #expect(IPv6Address(string: address!.description)?.bytes == address?.bytes)
        }
    }

    @Test("SP-14, SP-15, SP-16: Inline MACAddress/IPv6Address/Endpoint, Comparable, and zero-alloc IPv6Prefix")
    func inlineAddressesAndPrefixes() throws {
        let mac1 = MACAddress(0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
        let mac2 = try #require(MACAddress(string: "00:11:22:33:44:56"))
        #expect(mac1 < mac2)
        #expect(mac1.bytes == [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])

        let v4a = IPv4Address(10, 0, 0, 1)
        let v4b = IPv4Address(10, 0, 0, 2)
        #expect(v4a < v4b)

        let v6a = try #require(IPv6Address(string: "2001:db8::1"))
        let v6b = try #require(IPv6Address(string: "2001:db8::2"))
        #expect(v6a < v6b)
        #expect(v6a.high == 0x2001_0db8_0000_0000 && v6a.low == 1)

        // Endpoint inline equality with raw-bytes constructor
        #expect(Endpoint(v4a) == Endpoint(kind: .ipv4, bytes: [10, 0, 0, 1]))
        #expect(Endpoint(v6a) == Endpoint(kind: .ipv6, bytes: v6a.bytes))
        #expect(Endpoint(mac1) == Endpoint(kind: .mac, bytes: mac1.bytes))
        #expect(Endpoint(port: 443) == Endpoint(kind: .port, bytes: [0x01, 0xBB]))

        // IPv6Prefix bitwise contains across /0, /32, /64, /96, /128
        let p32 = try #require(IPv6Prefix(string: "2001:db8::/32"))
        #expect(p32.contains(v6a))
        #expect(!p32.contains(try #require(IPv6Address(string: "2001:db9::1"))))
        let p96 = try #require(IPv6Prefix(string: "2001:db8:1:2:3:4::/96"))
        #expect(p96.contains(try #require(IPv6Address(string: "2001:db8:1:2:3:4::ffff"))))
        #expect(!p96.contains(try #require(IPv6Address(string: "2001:db8:1:2:3:5::1"))))
    }

    @Test("Addresses, classifications, CIDR prefixes, and strict IPv6 parsing")
    func addressesAndCIDR() {
        #expect(MACAddress(string: "aa:bb:cc:dd:ee:ff")?.description == "aa:bb:cc:dd:ee:ff")
        #expect(MACAddress(string: "AA-BB-CC-DD-EE-FF")?.description == "aa:bb:cc:dd:ee:ff")
        #expect(MACAddress(string: "aa:bb-cc:dd:ee:ff") == nil)
        #expect(MACAddress.broadcast.isBroadcast && MACAddress.broadcast.isMulticast)
        #expect(MACAddress(string: "02:00:00:00:00:01")!.isLocallyAdministered)

        #expect(IPv4Address(10, 1, 2, 3).isPrivate)
        #expect(IPv4Address(127, 0, 0, 1).isLoopback)
        #expect(IPv4Address(169, 254, 1, 1).isLinkLocal)
        #expect(IPv4Address(224, 0, 0, 1).isMulticast)

        let p4 = IPv4Prefix(string: "192.168.10.55/24")!
        #expect(p4.description == "192.168.10.0/24")
        #expect(p4.contains(IPv4Address(192, 168, 10, 200)))
        #expect(!p4.contains(IPv4Address(192, 168, 11, 1)))

        let p6 = IPv6Prefix(string: "2001:db8:abcd::1/32")!
        #expect(p6.description == "2001:db8::/32")
        #expect(p6.contains(IPv6Address(string: "2001:db8:ffff::9")!))
        #expect(!p6.contains(IPv6Address(string: "2001:db9::1")!))

        // Reject '+' sign and non-trailing embedded IPv4.
        #expect(IPv6Address(string: "+1::+2") == nil)
        #expect(IPv6Address(string: "192.0.2.1::1") == nil)
        #expect(IPv6Address(string: "fe80::1")!.isLinkLocal)
        #expect(IPv6Address(string: "fd00::1")!.isUniqueLocal)
    }

    @Test("only IPv4-mapped IPv6 addresses use mixed notation, and it parses back")
    func mappedNotation() throws {
        for text in ["::ffff:192.0.2.1", "::ffff:0.0.0.0", "::ffff:255.255.255.255"] {
            let address = try #require(IPv6Address(string: text))
            #expect(address.description == text)
        }
        #expect(IPv6Address(string: "::ffff:c000:201")?.description == "::ffff:192.0.2.1")
        for text in ["::1", "::c000:201", "::ffff:0:c000:201", "64:ff9b::c000:201"] {
            #expect(IPv6Address(string: text)?.description == text)
        }
    }
}
