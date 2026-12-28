import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("VRRP")
struct VRRPTests: RawIPv4Building {
    @Test("VRRPv2 and v3 advertisements both decode")
    func vrrp() {
        let v2: [UInt8] = [0x21, 1, 100, 1, 0, 1, 0x00, 0x00, 192, 0, 2, 1]
        let packet2 = Self.decode(proto: 112, v2)
        #expect(packet2.summary == "IPv4 | VRRP")
        let layer2 = packet2.layer(VRRP.self)
        #expect(layer2?.version == 2)
        #expect(layer2?.virtualRouterID == 1)
        #expect(layer2?.priority == 100)
        #expect(layer2?.advertisementInterval == 1)
        #expect(layer2?.addresses.first?.description == "192.0.2.1")

        let v3: [UInt8] = [0x31, 7, 200, 1, 0x00, 0x64, 0x00, 0x00, 192, 0, 2, 9]
        let layer3 = Self.decode(proto: 112, v3).layer(VRRP.self)
        #expect(layer3?.version == 3)
        #expect(layer3?.advertisementInterval == 100)
        #expect(layer3?.addresses.first?.description == "192.0.2.9")
    }

    // MARK: - Version 3 over IPv6 and checksums (RFC 9568 §5.2.8)

    static let source6 = IPv6Address(string: "fe80::1")!
    static let group6 = IPv6Address(string: "ff02::12")!
    static let virtual6: [IPv6Address] = [
        IPv6Address(string: "fe80::100")!, IPv6Address(string: "2001:db8::1")!,
    ]
    static let source4 = IPv4Address(192, 0, 2, 2)
    static let group4 = IPv4Address(224, 0, 0, 18)

    /// Plain RFC 1071 checksum, independent of the library's accumulator.
    static func referenceChecksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt64 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt64(bytes[index]) << 8 | UInt64(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt64(bytes[index]) << 8 }
        while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// The IPv6 pseudo-header (RFC 8200 §8.1) for a VRRP message of `length`.
    static func pseudoHeader6(length: Int) -> [UInt8] {
        var bytes: [UInt8] = source6.bytes
        bytes += group6.bytes
        bytes += [0, 0, UInt8(length >> 8), UInt8(length & 0xFF)]
        bytes += [0, 0, 0, 112]
        return bytes
    }

    static func wireOverIPv6() throws -> Data {
        let layers: [any SerializableLayer] = [
            Ethernet(destination: .broadcast, source: .zero, etherType: .ipv6),
            IPv6(nextHeader: .vrrp, hopLimit: 255, sourceAddress: source6, destinationAddress: group6),
            VRRP(virtualRouterID: 7, priority: 200, advertisementInterval: 100, ipv6Addresses: virtual6),
        ]
        return try serializeLayers(layers)
    }

    @Test("version 3 over IPv6 decodes sixteen-byte addresses")
    func decodesOverIPv6() throws {
        let wire = try Self.wireOverIPv6()
        let packet = Packet.decode(wire, startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | IPv6 | VRRP")
        let vrrp = try #require(packet.layer(VRRP.self))
        #expect(vrrp.version == 3)
        #expect(vrrp.virtualRouterID == 7)
        #expect(vrrp.priority == 200)
        #expect(vrrp.advertisementInterval == 100)
        #expect(vrrp.addressFamily == .ipv6)
        #expect(vrrp.ipv6Addresses == Self.virtual6)
        #expect(vrrp.addresses.isEmpty)
        #expect(vrrp.layerContents.count == 8 + 32)

        // The fast path agrees.
        var stack = DecodedStack()
        StackDecoder().decode(wire, startingAt: .ethernet, into: &stack)
        #expect(stack.layer(VRRP.self)?.ipv6Addresses == Self.virtual6)
    }

    @Test("version 3 over IPv6 is checksummed with the IPv6 pseudo-header")
    func checksumOverIPv6() throws {
        let wire = try Self.wireOverIPv6()
        let packet = Packet.decode(wire, startingAt: .ethernet, using: .standard)
        let vrrp = try #require(packet.layer(VRRP.self))

        // The serialized checksum equals an independently computed one.
        var message = [UInt8](vrrp.layerContents)
        message[6] = 0
        message[7] = 0
        let expected = Self.referenceChecksum(Self.pseudoHeader6(length: message.count) + message)
        #expect(vrrp.checksum == expected)

        #expect(vrrp.isChecksumValid(source: Self.source6, destination: Self.group6))
        // Without the pseudo-header it does not verify, and a different
        // address pair does not verify either.
        #expect(!vrrp.isChecksumValid)
        #expect(!vrrp.isChecksumValid(source: Self.source6, destination: Self.virtual6[1]))
        #expect(packet.isTransportChecksumValid == true)

        var stack = DecodedStack()
        StackDecoder().decode(wire, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == true)

        // One flipped bit in an address is caught.
        var corrupt = wire
        corrupt[corrupt.count - 1] ^= 0x01
        let bad = Packet.decode(corrupt, startingAt: .ethernet, using: .standard)
        #expect(bad.isTransportChecksumValid == false)
    }

    @Test("version 3 over IPv6 round-trips through serialization")
    func roundTripOverIPv6() throws {
        let wire = try Self.wireOverIPv6()
        let packet = Packet.decode(wire, startingAt: .ethernet, using: .standard)
        // Replaying the decoded bytes, and recomputing the checksum, both
        // reproduce the original.
        #expect(try packet.serializedData(options: .init(fixLengths: false, computeChecksums: false)) == wire)
        #expect(try packet.serializedData() == wire)
    }

    @Test("crafting IPv6 addresses with no IPv6 layer cannot compute a checksum")
    func ipv6NeedsEnclosingLayer() {
        let vrrp = VRRP(virtualRouterID: 1, ipv6Addresses: Self.virtual6)
        #expect(throws: SerializationError.missingNetworkLayerForChecksum) {
            try serializeLayers([vrrp])
        }
        // With checksums off it serializes the stored value.
        let raw = try? serializeLayers([vrrp], options: .init(fixLengths: true, computeChecksums: false))
        #expect(raw?.count == 8 + 32)
    }

    @Test("version 3 over IPv4 uses no pseudo-header (RFC 9568)")
    func checksumOverIPv4() throws {
        let layers: [any SerializableLayer] = [
            IPv4(ttl: 255, proto: .vrrp, sourceAddress: Self.source4, destinationAddress: Self.group4),
            VRRP(version: 3, virtualRouterID: 9, advertisementInterval: 100,
                 addresses: [IPv4Address(192, 0, 2, 9), IPv4Address(192, 0, 2, 10)]),
        ]
        let wire = try serializeLayers(layers)
        let packet = Packet.decode(wire, startingAt: .ipv4, using: .standard)
        let vrrp = try #require(packet.layer(VRRP.self))
        #expect(vrrp.addressFamily == .ipv4)
        #expect(vrrp.addresses.count == 2)
        #expect(vrrp.ipv6Addresses.isEmpty)

        // Summing the message alone gives zero.
        #expect(Self.referenceChecksum([UInt8](vrrp.layerContents)) == 0)
        #expect(vrrp.isChecksumValid)
        #expect(!vrrp.isChecksumValidWithIPv4PseudoHeader(source: Self.source4, destination: Self.group4))
        #expect(packet.isTransportChecksumValid == true)
    }

    @Test("the pre-RFC 9568 IPv4 pseudo-header checksum is recognized, not standard")
    func legacyIPv4PseudoHeader() throws {
        // A version 3 message whose checksum includes an IPv4 pseudo-header
        // (source, destination, zero, protocol 112, length), as some
        // implementations send.
        var message: [UInt8] = [0x31, 9, 100, 1, 0x00, 0x64, 0x00, 0x00, 192, 0, 2, 9]
        var pseudo: [UInt8] = Self.source4.octets
        pseudo += Self.group4.octets
        pseudo += [0, 112, 0, UInt8(message.count)]
        let checksum = Self.referenceChecksum(pseudo + message)
        message[6] = UInt8(checksum >> 8)
        message[7] = UInt8(checksum & 0xFF)

        var ip = Self.ipv4(proto: 112, payloadLength: message.count)
        ip.replaceSubrange(12..<16, with: Self.source4.octets)
        ip.replaceSubrange(16..<20, with: Self.group4.octets)
        let packet = Packet.decode(Data(ip + message), startingAt: .ipv4, using: .standard)
        let vrrp = try #require(packet.layer(VRRP.self))

        #expect(!vrrp.isChecksumValid)
        #expect(vrrp.isChecksumValidWithIPv4PseudoHeader(source: Self.source4, destination: Self.group4))
        // The packet-level convenience accepts either reading for version 3.
        #expect(packet.isTransportChecksumValid == true)

        var stack = DecodedStack()
        StackDecoder().decode(Data(ip + message), startingAt: .ipv4, into: &stack)
        #expect(stack.isTransportChecksumValid == true)

        // Version 2 never had a pseudo-header, so it gets no such leniency.
        var v2: [UInt8] = [0x21, 9, 100, 1, 0, 1, 0x00, 0x00, 192, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0]
        var pseudo2: [UInt8] = Self.source4.octets
        pseudo2 += Self.group4.octets
        pseudo2 += [0, 112, 0, UInt8(v2.count)]
        let checksum2 = Self.referenceChecksum(pseudo2 + v2)
        v2[6] = UInt8(checksum2 >> 8)
        v2[7] = UInt8(checksum2 & 0xFF)
        var ip2 = Self.ipv4(proto: 112, payloadLength: v2.count)
        ip2.replaceSubrange(12..<16, with: Self.source4.octets)
        ip2.replaceSubrange(16..<20, with: Self.group4.octets)
        #expect(Packet.decode(Data(ip2 + v2), startingAt: .ipv4, using: .standard).isTransportChecksumValid == false)
    }

    @Test("the address family is inferred from the length, or forced")
    func addressFamilyInference() throws {
        func decode(_ bytes: [UInt8], _ decoder: VRRPDecoder = VRRPDecoder()) throws -> VRRP {
            try #require(try decoder.decode(Data(bytes)).layer as? VRRP)
        }
        let header: [UInt8] = [0x31, 1, 100, 0, 0x00, 0x64, 0x00, 0x00]
        func message(count: UInt8, addressBytes: Int) -> [UInt8] {
            var bytes = header
            bytes[3] = count
            bytes += [UInt8](repeating: 0x20, count: addressBytes)
            return bytes
        }

        // Four IPv4 addresses are sixteen bytes, but the count says four.
        let four = try decode(message(count: 4, addressBytes: 16))
        #expect(four.addressFamily == .ipv4)
        #expect(four.addresses.count == 4)

        // One address in sixteen bytes is IPv6.
        let one = try decode(message(count: 1, addressBytes: 16))
        #expect(one.addressFamily == .ipv6)
        #expect(one.ipv6Addresses.count == 1)

        // No addresses: nothing to tell them apart, so IPv4.
        #expect(try decode(message(count: 0, addressBytes: 0)).addressFamily == .ipv4)

        // A length that matches neither falls back to IPv4.
        let odd = try decode(message(count: 1, addressBytes: 20))
        #expect(odd.addressFamily == .ipv4)
        #expect(odd.addresses.count == 1)

        // The caller can force the family when it knows the carrier.
        let forced = try decode(message(count: 1, addressBytes: 16), VRRPDecoder(addressFamily: .ipv4))
        #expect(forced.addressFamily == .ipv4)
        #expect(forced.addresses.count == 1)
        #expect(throws: DecodingError.self) {
            _ = try VRRPDecoder(addressFamily: .ipv6).decode(Data(message(count: 1, addressBytes: 4)))
        }

        // Version 2 is always IPv4, whatever the length looks like.
        var v2 = message(count: 1, addressBytes: 16)
        v2[0] = 0x21
        #expect(try decode(v2).addressFamily == .ipv4)
    }

    @Test("a crafted layer has no bytes to verify")
    func craftedHasNoChecksumToVerify() {
        let crafted = VRRP(virtualRouterID: 1, addresses: [IPv4Address(192, 0, 2, 1)])
        #expect(!crafted.isChecksumValid)
        #expect(!crafted.isChecksumValid(source: Self.source6, destination: Self.group6))
    }

    @Test("messages with more than 64 addresses decode whole")
    func manyAddresses() throws {
        let addresses = (0..<255).map { IPv4Address(10, 0, 0, UInt8($0)) }
        let wire = try serializeLayers([VRRP(version: 3, virtualRouterID: 1, addresses: addresses)])
        let decoded = try #require(try VRRPDecoder().decode(wire).layer as? VRRP)
        #expect(decoded.addresses == addresses)
        #expect(decoded.isChecksumValid)
        #expect(try serializeLayers([decoded]) == wire)
    }
}
