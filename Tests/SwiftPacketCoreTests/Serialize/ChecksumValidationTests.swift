import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Checksum validation")
struct ChecksumValidationTests: PrivateAddresses {
    /// Builds an Ethernet/IPv4/UDP/DNS packet with correct checksums via the
    /// serializer, so validation has something real to check.
    static func validPacket() throws -> Packet {
        let dns = Packet.decode(
            Data(ProtocolFixtures.ethernetHeader + ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader
                + ProtocolFixtures.dnsQuery), startingAt: .ethernet, using: .standard)
        let bytes = try dns.serializedData()  // recomputes IPv4 + UDP checksums
        return Packet.decode(bytes, startingAt: .ethernet, using: .standard)
    }

    @Test("correct IPv4 and UDP checksums validate")
    func valid() throws {
        let packet = try Self.validPacket()
        #expect(packet.isNetworkChecksumValid == true)
        #expect(packet.isTransportChecksumValid == true)
    }

    @Test("a corrupted IPv4 header fails validation")
    func corruptIPv4() throws {
        var bytes = [UInt8](try Self.validPacket().data)
        bytes[14 + 8] ^= 0xFF  // flip the IPv4 TTL byte (offset 8 in the IP header)
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)
        #expect(packet.isNetworkChecksumValid == false)
    }

    @Test("a corrupted UDP payload fails transport validation")
    func corruptTransport() throws {
        var bytes = [UInt8](try Self.validPacket().data)
        bytes[bytes.count - 1] ^= 0xFF  // flip a payload byte
        let packet = Packet.decode(Data(bytes), startingAt: .ethernet, using: .standard)
        #expect(packet.isTransportChecksumValid == false)
    }

    @Test("a zero UDP checksum is treated as valid over IPv4")
    func zeroUDPChecksum() {
        // ProtocolTests fixtures have a zero UDP checksum.
        let packet = Packet.decode(
            Data(ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery),
            startingAt: .ipv4, using: .standard)
        #expect(packet.isTransportChecksumValid == true)
    }

    @Test("TCP checksum validates against a real segment")
    func tcpChecksum() throws {
        // Build IPv4/TCP, serialize (computes the TCP checksum), then verify.
        let payload: [UInt8] = Array("hello".utf8)
        var ip = ProtocolFixtures.ipv4Header
        ip[9] = 6  // TCP
        var tcp: [UInt8] = [
            0x04, 0xD2, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0,
        ]
        tcp += payload
        let decoded = Packet.decode(Data(ip + tcp), startingAt: .ipv4, using: .standard)
        let bytes = try decoded.serializedData()
        let packet = Packet.decode(bytes, startingAt: .ipv4, using: .standard)
        #expect(packet.isTransportChecksumValid == true)
    }

    @Test("DecodedStack and Packet both validate SCTP and UDPLite checksums and ports")
    func stackAndPacketSCTPAndUDPLite() throws {
        // SCTP
        let sctpWire = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .sctp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                SCTP(
                    sourcePort: 5000, destinationPort: 6000, verificationTag: 0x1122_3344,
                    chunks: [SCTPChunk(type: 0, value: Data([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x41]))]),
            ],
            options: .init(fixLengths: true, computeChecksums: true))

        let decoder = StackDecoder()
        var stack = DecodedStack()
        decoder.decode(sctpWire, startingAt: .ethernet, into: &stack)
        #expect(stack.transportFlow?.source.port == 5000)
        #expect(stack.transportFlow?.destination.port == 6000)
        #expect(stack.isTransportChecksumValid == true)
        #expect(Packet.decode(sctpWire, startingAt: .ethernet, using: .standard).isTransportChecksumValid == true)

        var badSCTP = sctpWire
        badSCTP[badSCTP.count - 1] ^= 0xFF
        decoder.decode(badSCTP, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == false)
        #expect(Packet.decode(badSCTP, startingAt: .ethernet, using: .standard).isTransportChecksumValid == false)

        // UDPLite with partial coverage = 8 bytes (header only)
        let udpLiteWire = try serializeLayers(
            [
                Ethernet(destination: Self.macA, source: Self.macB, etherType: .ipv4),
                IPv4(proto: .udpLite, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                UDPLite(sourcePort: 4000, destinationPort: 5000, checksumCoverage: 8),
                Payload(Data("uncovered-payload".utf8)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))

        decoder.decode(udpLiteWire, startingAt: .ethernet, into: &stack)
        #expect(stack.transportFlow?.source.port == 4000)
        #expect(stack.transportFlow?.destination.port == 5000)
        #expect(stack.isTransportChecksumValid == true)
        #expect(Packet.decode(udpLiteWire, startingAt: .ethernet, using: .standard).isTransportChecksumValid == true)

        // Flipping a byte outside coverage (in the payload) must still validate!
        var mutatedUncovered = udpLiteWire
        mutatedUncovered[mutatedUncovered.count - 1] ^= 0xFF
        decoder.decode(mutatedUncovered, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == true)

        // Flipping a byte inside coverage (source port) must fail validation!
        var mutatedCovered = udpLiteWire
        mutatedCovered[14 + 20] ^= 0x01
        decoder.decode(mutatedCovered, startingAt: .ethernet, into: &stack)
        #expect(stack.isTransportChecksumValid == false)
    }

    @Test("Zero-allocation checksum validation matches on odd-length TCP/UDP/ICMPv4/ICMPv6 payloads")
    func zeroAllocOddLengthChecksums() throws {
        let v6A = try #require(IPv6Address(string: "2001:db8::1"))
        let v6B = try #require(IPv6Address(string: "2001:db8::2"))

        for length in [0, 1, 3, 5, 17, 101] {
            let payload = Data((0..<length).map { UInt8($0 & 0xFF) })

            let tcpV4 = try serializeLayers(
                [IPv4(proto: .tcp, sourceAddress: Self.ipA, destinationAddress: Self.ipB),
                 TCP(sourcePort: 1234, destinationPort: 80, flags: [.psh, .ack]),
                 Payload(payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(tcpV4, startingAt: .ipv4, using: .standard).isTransportChecksumValid == true)

            let udpV6 = try serializeLayers(
                [IPv6(nextHeader: .udp, sourceAddress: v6A, destinationAddress: v6B),
                 UDP(sourcePort: 5000, destinationPort: 53),
                 Payload(payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(udpV6, startingAt: .ipv6, using: .standard).isTransportChecksumValid == true)

            let icmpV6 = try serializeLayers(
                [IPv6(nextHeader: .icmpv6, sourceAddress: v6A, destinationAddress: v6B),
                 ICMPv6(type: 128, code: 0),
                 Payload(Data([0x00, 0x01, 0x00, 0x01]) + payload)],
                options: .init(fixLengths: true, computeChecksums: true))
            #expect(Packet.decode(icmpV6, startingAt: .ipv6, using: .standard).isTransportChecksumValid == true)
        }
    }

    private static func stack(_ wire: Data, startingAt first: LayerType) -> DecodedStack {
        var stack = DecodedStack()
        StackDecoder().decode(wire, startingAt: first, into: &stack)
        return stack
    }

    @Test("with segments left, IPv6 transport checksums cover the final destination")
    func routingHeader() throws {
        let source = try #require(IPv6Address(string: "2001:db8::1"))
        let nextStop = try #require(IPv6Address(string: "2001:db8::2"))
        let final = try #require(IPv6Address(string: "2001:db8::3"))
        // The checksum as the sender computes it, for the final destination.
        let udp = try serializeLayers([
            IPv6(nextHeader: .udp, sourceAddress: source, destinationAddress: final),
            UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data("abcd".utf8)),
        ]).dropFirst(40)
        let addressList = Data(count: 4) + Data(final.bytes)
        let segmentList = Data([1, 0, 0, 0]) + Data(final.bytes) + Data(nextStop.bytes)
        for (type, routingData) in [(UInt8(0), addressList), (2, addressList), (4, segmentList)] {
            let routing = IPv6Routing(nextHeader: .udp, routingType: type, segmentsLeft: 1, routingData: routingData)
            let ipv6 = IPv6(nextHeader: .routing, sourceAddress: source, destinationAddress: nextStop)
            let wire = try serializeLayers([ipv6, routing, Payload(Data(udp))])
            let packet = Packet.decode(wire, startingAt: .ipv6, using: .standard)
            #expect(packet.summary == "IPv6 | IPv6Routing | UDP | Payload")
            #expect(packet.isTransportChecksumValid == true, "type \(type)")
            #expect(Self.stack(wire, startingAt: .ipv6).isTransportChecksumValid == true, "type \(type)")
            #expect(try packet.serializedData() == wire, "type \(type)")

            // Only the innermost IPv6 header's own routing header counts.
            let plain = try serializeLayers([
                ipv6, IPv6Routing(nextHeader: .ipv6, routingType: type, segmentsLeft: 1, routingData: routingData),
                IPv6(nextHeader: .udp, sourceAddress: source, destinationAddress: nextStop),
                UDP(sourcePort: 1000, destinationPort: 2000),
            ])
            let tunneled = Packet.decode(plain, startingAt: .ipv6, using: .standard)
            #expect(tunneled.isTransportChecksumValid == true, "type \(type)")
            #expect(Self.stack(plain, startingAt: .ipv6).isTransportChecksumValid == true, "type \(type)")
        }
    }

    @Test("an IPv4 fragment has no transport checksum to validate")
    func fragment() throws {
        let source = IPv4Address(10, 0, 0, 1)
        let destination = IPv4Address(10, 0, 0, 2)
        let datagram = try serializeLayers([
            IPv4(proto: .udp, sourceAddress: source, destinationAddress: destination),
            UDP(sourcePort: 1000, destinationPort: 2000), Payload(Data(repeating: 0x41, count: 64)),
        ]).dropFirst(20)
        let first = try serializeLayers([
            IPv4(dontFragment: false, moreFragments: true, proto: .udp, sourceAddress: source,
                 destinationAddress: destination),
            Payload(Data(datagram.prefix(32))),
        ])
        let packet = Packet.decode(first, startingAt: .ipv4, using: .standard)
        #expect(packet.contains(.udp))
        #expect(packet.isTransportChecksumValid == nil)
        #expect(Self.stack(first, startingAt: .ipv4).isTransportChecksumValid == nil)
    }

    @Test("StackDecoder validates ICMPv4 carried by IPv6, like Packet")
    func icmpv4OverIPv6() throws {
        let wire = try serializeLayers([
            IPv6(nextHeader: .icmp, sourceAddress: .loopback, destinationAddress: .loopback),
            ICMPv4(echoRequest: true, identifier: 1, sequenceNumber: 1),
        ])
        #expect(Packet.decode(wire, startingAt: .ipv6, using: .standard).isTransportChecksumValid == true)
        #expect(Self.stack(wire, startingAt: .ipv6).isTransportChecksumValid == true)
    }
}
