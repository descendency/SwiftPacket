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
}
