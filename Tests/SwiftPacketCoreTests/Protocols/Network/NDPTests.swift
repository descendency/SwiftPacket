import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("NDP (ICMPv6 neighbor discovery)")
struct NDPTests: ICMPv6Building {
    @Test("Router Advertisement decodes flags, timers, prefix, and MTU")
    func routerAdvertisement() throws {
        var body: [UInt8] = [64, 0x80, 0x07, 0x08]  // hop limit 64, managed flag, lifetime 1800
        body += [0x00, 0x00, 0xEA, 0x60]  // reachable time
        body += [0x00, 0x00, 0x03, 0xE8]  // retrans timer
        // Prefix-information option (type 3, length 4×8=32): /64, on-link+auto.
        body += [3, 4, 64, 0xC0, 0x00, 0x27, 0x8D, 0x00, 0x00, 0x09, 0x3A, 0x80, 0, 0, 0, 0]
        body += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        // MTU option (type 5, length 1×8=8): reserved(2) + mtu(4).
        body += [5, 1, 0, 0, 0x00, 0x00, 0x05, 0xDC]

        let icmp = try Self.icmpv6(type: 134, body: body)
        let ra = try #require(icmp.routerAdvertisement)
        #expect(ra.hopLimit == 64)
        #expect(ra.managedAddressConfig)
        #expect(ra.routerLifetime == 1800)
        #expect(ra.mtu == 1500)
        let prefix = try #require(ra.prefixes.first)
        #expect(prefix.prefixLength == 64)
        #expect(prefix.onLink && prefix.autonomous)
        #expect(prefix.prefix.description == "2001:db8::")
    }

    @Test("Neighbor Advertisement decodes flags, target, and link address")
    func neighborAdvertisement() throws {
        var body: [UInt8] = [0x60, 0x00, 0x00, 0x00]  // solicited + override flags
        body += [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]  // target
        body += [2, 1, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]  // target link-layer addr option

        let icmp = try Self.icmpv6(type: 136, body: body)
        let na = try #require(icmp.neighborAdvertisement)
        #expect(na.isAdvertisement)
        #expect(na.solicited && na.override && !na.router)
        #expect(na.targetAddress.description == "fe80::1")
        #expect(na.linkLayerAddress?.description == "aa:bb:cc:dd:ee:ff")
    }
}
