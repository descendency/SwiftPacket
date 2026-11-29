import Foundation
import SwiftPacketCore

// Fixture mix-ins shared by suites in several test files and targets.
//
// A suite adopts one of these protocols to get the helpers as `Self.…`
// (static) or plain (instance) members, so tests that moved between files
// keep calling them exactly as before while the implementation lives once,
// here.

/// Raw link-layer frame builders.
package protocol LinkFrameBuilding {}

extension LinkFrameBuilding {
    /// An Ethernet header with the given EtherType (or 802.3 length).
    package static func ethernet(type: UInt16) -> [UInt8] {
        [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
         UInt8(type >> 8), UInt8(type & 0xFF)]
    }

    /// The familiar IPv4/UDP/DNS stack from `ProtocolFixtures` (57 bytes).
    package static var ipStack: [UInt8] {
        ProtocolFixtures.ipv4Header + ProtocolFixtures.udpHeader + ProtocolFixtures.dnsQuery
    }
}

/// Builders that wrap a transport payload in a bare IPv4 header and decode it.
package protocol RawIPv4Building {}

extension RawIPv4Building {
    /// An IPv4 header carrying `proto` with `payload` bytes after it.
    package static func ipv4(proto: UInt8, payloadLength: Int) -> [UInt8] {
        var header = ProtocolFixtures.ipv4Header
        let total = 20 + payloadLength
        header[2] = UInt8(total >> 8)
        header[3] = UInt8(total & 0xFF)
        header[9] = proto
        return header
    }

    package static func decode(proto: UInt8, _ payload: [UInt8]) -> Packet {
        Packet.decode(
            Data(Self.ipv4(proto: proto, payloadLength: payload.count) + payload),
            startingAt: .ipv4, using: .standard)
    }

    /// A DHCPv4 REQUEST with a few options (hostname, requested address, lease).
    package static func dhcpMessage() -> [UInt8] {
        var dhcp: [UInt8] = [1, 1, 6, 0]  // BOOTREQUEST, ethernet, hlen 6, hops 0
        dhcp += [0xDE, 0xAD, 0xBE, 0xEF]  // xid
        dhcp += [0x00, 0x00, 0x80, 0x00]  // secs, broadcast flag
        dhcp += [0, 0, 0, 0]  // ciaddr
        dhcp += [192, 0, 2, 50]  // yiaddr
        dhcp += [0, 0, 0, 0, 0, 0, 0, 0]  // siaddr, giaddr
        dhcp += [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF] + Array(repeating: 0, count: 10)  // chaddr
        dhcp += Array(repeating: 0, count: 64 + 128)  // sname, file
        dhcp += [0x63, 0x82, 0x53, 0x63]  // magic cookie
        dhcp += [53, 1, 3]  // message type: REQUEST
        dhcp += [12, 4] + Array("mac1".utf8)  // hostname
        dhcp += [50, 4, 192, 0, 2, 50]  // requested address
        dhcp += [51, 4, 0x00, 0x01, 0x51, 0x80]  // lease time 86400
        dhcp += [0, 0]  // padding
        dhcp += [255]  // end
        return dhcp
    }
}

/// Decodes bare ICMPv6 messages (NDP / MLD bodies).
package protocol ICMPv6Building {}

extension ICMPv6Building {
    /// Wraps an ICMPv6 body (message type + code + body) as a bare ICMPv6
    /// message and decodes it.
    package static func icmpv6(type: UInt8, body: [UInt8]) throws -> ICMPv6 {
        let bytes = [type, 0, 0, 0] + body  // type, code, checksum(2), body
        let result = try ICMPv6Decoder().decode(Data(bytes))
        return result.layer as! ICMPv6
    }
}

/// Two MAC addresses and two RFC 5737 documentation IPv4 addresses
/// (192.0.2.10 / 192.0.2.20).
package protocol DocumentationAddresses {}

extension DocumentationAddresses {
    package static var macA: MACAddress { MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])! }
    package static var macB: MACAddress { MACAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])! }
    package static var ipA: IPv4Address { IPv4Address(192, 0, 2, 10) }
    package static var ipB: IPv4Address { IPv4Address(192, 0, 2, 20) }
}

/// Two MAC addresses and two RFC 1918 IPv4 addresses (10.0.0.1 / 10.0.0.2).
package protocol PrivateAddresses {}

extension PrivateAddresses {
    package static var macA: MACAddress { MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])! }
    package static var macB: MACAddress { MACAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])! }
    package static var ipA: IPv4Address { IPv4Address(10, 0, 0, 1) }
    package static var ipB: IPv4Address { IPv4Address(10, 0, 0, 2) }
}

/// Crafts a checksummed IPv4/TCP packet from public initializers.
package protocol TCPPacketBuilding {}

extension TCPPacketBuilding {
    package func tcpPacket(
        srcIP: IPv4Address, dstIP: IPv4Address,
        srcPort: UInt16, dstPort: UInt16,
        seq: UInt32,
        syn: Bool = false, ack: Bool = false, psh: Bool = false, fin: Bool = false, rst: Bool = false,
        payload: Data = Data()
    ) throws -> Packet {
        let ip = IPv4(proto: .tcp, sourceAddress: srcIP, destinationAddress: dstIP)
        let tcp = TCP(
            sourcePort: srcPort, destinationPort: dstPort,
            sequenceNumber: seq, ack: ack, psh: psh, rst: rst, syn: syn, fin: fin)
        let wire = try serializeLayers(
            [ip, tcp, Payload(payload)],
            options: .init(fixLengths: true, computeChecksums: true))
        return Packet.decode(wire, startingAt: .ipv4, using: .standard)
    }
}

/// TLS / DTLS ClientHello and ServerHello handshake bodies.
package protocol TLSHelloBuilding {}

extension TLSHelloBuilding {
    package static func buildTLSClientHelloBody(
        sni: String = "example.com",
        alpn: String = "h3",
        quicTransportParams: Data? = nil,
        isDTLS: Bool = false
    ) -> Data {
        var exts = Data()
        // SNI (0x0000)
        let hostBytes = Data(sni.utf8)
        let sniListLen = 3 + hostBytes.count
        var sniBody = Data([
            UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF),
            0x00,
            UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF),
        ])
        sniBody.append(hostBytes)
        exts.append(contentsOf: [0x00, 0x00, UInt8(sniBody.count >> 8), UInt8(sniBody.count & 0xFF)])
        exts.append(sniBody)

        // ALPN (0x0010)
        let alpnBytes = Data(alpn.utf8)
        let alpnListLen = 1 + alpnBytes.count
        var alpnBody = Data([UInt8(alpnListLen >> 8), UInt8(alpnListLen & 0xFF), UInt8(alpnBytes.count)])
        alpnBody.append(alpnBytes)
        exts.append(contentsOf: [0x00, 0x10, UInt8(alpnBody.count >> 8), UInt8(alpnBody.count & 0xFF)])
        exts.append(alpnBody)

        // supported_versions (0x002B): TLS 1.3 (0x0304) or DTLS 1.3 (0xFEFC)
        let verBytes: [UInt8] = isDTLS ? [0x02, 0xFE, 0xFC] : [0x02, 0x03, 0x04]
        exts.append(contentsOf: [0x00, 0x2B, 0x00, UInt8(verBytes.count)] + verBytes)

        // quic_transport_parameters (0x0039)
        if let qtp = quicTransportParams {
            exts.append(contentsOf: [0x00, 0x39, UInt8(qtp.count >> 8), UInt8(qtp.count & 0xFF)])
            exts.append(qtp)
        }

        var body = Data()
        if isDTLS {
            body.append(contentsOf: [0xFE, 0xFD])  // DTLS 1.2 legacy version
        } else {
            body.append(contentsOf: [0x03, 0x03])  // TLS 1.2 legacy version
        }
        body.append(Data(repeating: 0x11, count: 32))  // random
        body.append(0x00)  // session_id len
        if isDTLS {
            body.append(0x00)  // DTLS cookie len
        }
        body.append(contentsOf: [0x00, 0x04, 0x13, 0x01, 0x13, 0x02])  // cipher suites
        body.append(contentsOf: [0x01, 0x00])  // compression methods
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(exts)
        return body
    }

    package static func buildTLSServerHelloBody(cipher: UInt16 = 0x1301, isTLS13: Bool = true) -> Data {
        var body = Data([0x03, 0x03])
        body.append(Data(repeating: 0x22, count: 32))  // random
        body.append(0x00)  // session id
        body.append(contentsOf: [UInt8(cipher >> 8), UInt8(cipher & 0xFF)])
        body.append(0x00)  // compression
        var exts = Data()
        if isTLS13 {
            // supported_versions (0x002B): 0x0304
            exts.append(contentsOf: [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04])
        }
        body.append(contentsOf: [UInt8(exts.count >> 8), UInt8(exts.count & 0xFF)])
        body.append(exts)
        return body
    }
}
