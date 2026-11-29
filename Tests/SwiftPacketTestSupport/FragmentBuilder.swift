import Foundation

// Shared by several test targets, so it lives here rather than in one suite.
// (Moved from `ReassemblyTests`; name kept so call sites are unchanged.)

// MARK: - IP fragment builders

package enum FragmentBuilder {
    /// The 37-byte UDP/DNS datagram used as fragmented payload: the UDP header
    /// (length 37) followed by the `example.com` A query.
    package static let innerUDP = ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery

    /// An IPv4 fragment: 20-byte header, proto UDP, given fragment offset (in
    /// bytes, a multiple of 8) and more-fragments flag.
    package static func ipv4Fragment(offset: Int, more: Bool, payload: [UInt8], id: UInt16 = 0x1234)
        -> Data
    {
        let total = 20 + payload.count
        let fragWord = UInt16(offset / 8) | (more ? 0x2000 : 0)
        let header: [UInt8] = [
            0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF),
            UInt8(id >> 8), UInt8(id & 0xFF), UInt8(fragWord >> 8), UInt8(fragWord & 0xFF),
            0x40, 0x11, 0x00, 0x00,
            0xC0, 0x00, 0x02, 0x01, 0xC0, 0x00, 0x02, 0x02,
        ]
        return Data(header + payload)
    }

    /// An IPv6 fragment: 40-byte base header (next-header 44) + 8-byte fragment
    /// header (inner proto UDP) + payload.
    package static func ipv6Fragment(offset: Int, more: Bool, payload: [UInt8], id: UInt32 = 0xABCD)
        -> Data
    {
        let payloadLength = 8 + payload.count
        let offsetAndFlags = UInt16(offset / 8) << 3 | (more ? 1 : 0)
        var bytes: [UInt8] = [
            0x60, 0x00, 0x00, 0x00,
            UInt8(payloadLength >> 8), UInt8(payloadLength & 0xFF), 44, 0x40,
        ]
        bytes += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]  // src
        bytes += [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]  // dst
        bytes += [
            17, 0, UInt8(offsetAndFlags >> 8), UInt8(offsetAndFlags & 0xFF),
            UInt8(id >> 24), UInt8((id >> 16) & 0xFF), UInt8((id >> 8) & 0xFF), UInt8(id & 0xFF),
        ]
        return Data(bytes + payload)
    }
}
