import Foundation

import SwiftPacketCore
import SwiftPacketTestSupport

/// A deterministic corpus of packets that exercises every next-layer routing
/// decision the standard registry makes: EtherTypes (Ethernet, VLAN, SLL,
/// LLC/SNAP, GRE, Geneve), IP protocol numbers (IPv4, IPv6 and its extension
/// headers, AH), UDP ports and payload sniffing (QUIC, DTLS), and TCP payload
/// sniffing (TLS), including tunnels that recurse back into Ethernet and IP.
///
/// The golden in `RoutingGolden.swift` was recorded from this generator with
/// the routing code as it was before routing tables existed (commit 988d54c),
/// so `RoutingDifferentialTests` proves `DecoderRegistry.standard` still
/// decodes every packet here to the same layer-type sequence.
///
/// **Do not change this generator** without re-recording the golden against
/// the pre-change code: every line of the golden carries an FNV-1a hash of its
/// input bytes, so drift in the generator is reported as such.
enum RoutingCorpus {
    struct Item {
        let data: Data
        let link: LinkType
    }

    static let randomCount = 1500
    static let structuredCount = 3000

    static func items() -> [Item] {
        var result: [Item] = []
        result.reserveCapacity(randomCount + structuredCount)

        var rng = SplitMix64(seed: 0x5157_4654_5041_434B)
        let links: [LinkType] = [
            .ethernet, .raw, .null, .loop, .linuxSLL, .linuxSLL2, .pflog, .ieee80211, .ieee80211Radio,
        ]
        for _ in 0..<randomCount {
            let length = Int(rng.next() % 200)
            var bytes = [UInt8](repeating: 0, count: length)
            for index in 0..<length { bytes[index] = UInt8(truncatingIfNeeded: rng.next()) }
            let link = links[Int(rng.next() % UInt64(links.count))]
            result.append(Item(data: Data(bytes), link: link))
        }

        var gen = Generator(rng: SplitMix64(seed: 0x0052_4F55_5445_5321))
        for _ in 0..<structuredCount {
            result.append(gen.item())
        }

        // Port matrix: every (source, destination) pair of interesting ports,
        // over UDP with a rotating payload template, and over TCP for every
        // third pair, so each port rule and its precedence is exercised.
        var matrix = Generator(rng: SplitMix64(seed: 0x504F_5254_5321))
        var pairIndex = 0
        for source in Generator.ports {
            for destination in Generator.ports {
                let template = pairIndex % 8
                let udpPayload = matrix.template(template, depth: 1)
                result.append(Item(data: Data(matrix.ipv4(17, matrix.udpHeader(source, destination, udpPayload))),
                                   link: .raw))
                if pairIndex % 3 == 0 {
                    let tcpPayload = matrix.template(pairIndex % 5, depth: 2)
                    result.append(Item(data: Data(matrix.ipv4(6, matrix.tcpHeader(source, destination, tcpPayload))),
                                       link: .raw))
                }
                pairIndex += 1
            }
        }
        return result
    }

    /// FNV-1a 64 of `data`, used to tie each golden line to its input.
    static func fingerprint(_ data: Data) -> String {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in data {
            hash ^= UInt64(byte)
            hash = hash &* 0x0000_0100_0000_01B3
        }
        let hex = String(hash, radix: 16)
        return String(repeating: "0", count: 16 - hex.count) + hex
    }

    /// One golden line: fingerprint, link type, and the layer-type sequence
    /// from `Packet.decode`; the `StackDecoder` sequence is appended after
    /// ` ~ ` only when it differs.
    static func line(for item: Item, registry: DecoderRegistry) -> String {
        let captured = CapturedPacket(
            data: item.data,
            info: CaptureInfo(timestamp: Date(timeIntervalSince1970: 0), captureLength: item.data.count,
                              originalLength: item.data.count),
            linkType: item.link)
        let packet = captured.decoded(using: registry)
        let packetNames = packet.layers.map(\.layerType.name).joined(separator: "|")
        var stack = DecodedStack()
        StackDecoder(registry: registry).decode(captured, into: &stack)
        let stackNames = stack.layerTypes.map(\.name).joined(separator: "|")
        var text = "\(fingerprint(item.data)) \(item.link.rawValue) \(packetNames)"
        if stackNames != packetNames { text += " ~ \(stackNames)" }
        if packet.layers.contains(where: { $0 is DecodeFailure }) {
            // A DecodeFailure hides which decoder the router picked; decode
            // again with every decoder wrapped so the failure names it.
            let probe = captured.decoded(using: attemptRegistry(registry))
            let attempted = probe.layers.map { layer -> String in
                if let failure = layer as? DecodeFailure { return "!" + failure.reason }
                return layer.layerType.name
            }
            text += " @ " + attempted.joined(separator: "|")
        }
        return text
    }

    /// Every layer type the standard registry had a decoder for before routing
    /// tables existed (listed by hand so the list cannot silently follow later
    /// changes).
    static let standardTypes: [LayerType] = [
        .ethernet, .loopback, .rawIP, .ipv4, .ipv6, .arp, .tcp, .udp, .icmpv4, .icmpv6, .dns, .tls,
        .vlan, .mpls, .llc, .stp, .lldp, .eapol, .linuxSLL, .linuxSLL2, .pflog,
        .gre, .vxlan, .etherIP, .erspan, .pppoe, .ppp,
        .igmp, .ipv6HopByHop, .ipv6Routing, .ipv6Fragment, .ipv6DestinationOptions, .ospf,
        .cdp, .eap, .radiotap, .dot11, .esp, .ah, .sctp, .udpLite, .vrrp,
        .dhcpv4, .dhcpv6, .ntp, .quic, .wireGuard, .radius, .sip, .gtpv1, .bfd, .syslog,
        .netflow, .sflow, .geneve, .l2tp, .rudp, .dtls,
    ]

    struct AttemptError: Error, CustomStringConvertible {
        let type: LayerType
        var description: String { type.name }
    }

    /// Wraps a decoder so that a throw reports the layer type it was asked
    /// to decode; its result (including how it routes onward) is unchanged.
    struct AttemptDecoder: LayerDecoder {
        let type: LayerType
        let inner: any LayerDecoder
        func decode(_ data: Data) throws -> DecodeResult {
            do { return try inner.decode(data) } catch { throw AttemptError(type: type) }
        }
    }

    static func attemptRegistry(_ base: DecoderRegistry) -> DecoderRegistry {
        var registry = base
        for type in standardTypes {
            if let inner = base.decoder(for: type) {
                registry.register(type, decoder: AttemptDecoder(type: type, inner: inner))
            }
        }
        return registry
    }

    struct Generator {
        var rng: SplitMix64

        mutating func int(_ bound: Int) -> Int { Int(rng.next() % UInt64(bound)) }
        mutating func byte() -> UInt8 { UInt8(truncatingIfNeeded: rng.next()) }
        mutating func bytes(_ count: Int) -> [UInt8] { (0..<count).map { _ in byte() } }
        mutating func pick<T>(_ values: [T]) -> T { values[int(values.count)] }

        static let etherTypes: [UInt16] = [
            0x0800, 0x0800, 0x0800, 0x86DD, 0x86DD, 0x0806, 0x8100, 0x88A8, 0x8847, 0x8848,
            0x8863, 0x8864, 0x88CC, 0x888E, 0x6558, 0x88BE, 0x22EB, 0x88B5, 0x9000, 0x0042,
        ]

        static let ipProtocols: [UInt8] = [
            6, 6, 6, 17, 17, 17, 17, 1, 58, 0, 2, 4, 41, 43, 44, 47, 50, 51, 59, 60, 89, 97,
            112, 115, 132, 136, 253, 254,
        ]

        static let ports: [UInt16] = [
            53, 5353, 5355, 67, 68, 546, 547, 123, 4789, 6081, 1701, 443, 443, 51820, 1812, 1813,
            5060, 2152, 3784, 4784, 514, 2055, 6343, 80, 502, 8080, 9999, 40000, 51000, 61000,
        ]

        mutating func port() -> UInt16 {
            int(4) == 0 ? UInt16(truncatingIfNeeded: rng.next()) : pick(Self.ports)
        }

        mutating func item() -> Item {
            switch int(10) {
            case 0: return Item(data: Data(linuxSLL()), link: .linuxSLL)
            case 1: return Item(data: Data(ipPacket(depth: 0)), link: .raw)
            case 2: return Item(data: Data(truncate(ethernet(depth: 0))), link: .ethernet)
            default: return Item(data: Data(ethernet(depth: 0)), link: .ethernet)
            }
        }

        mutating func truncate(_ bytes: [UInt8]) -> [UInt8] {
            Array(bytes.prefix(int(bytes.count + 1)))
        }

        mutating func ethernet(depth: Int) -> [UInt8] {
            let etherType = pick(Self.etherTypes)
            var frame: [UInt8] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]
            if etherType < 0x0600 {
                // 802.3 length + LLC/SNAP carrying an EtherType (or STP/CDP).
                let body = llcBody(depth: depth)
                frame += [UInt8(body.count >> 8), UInt8(body.count & 0xFF)]
                return frame + body
            }
            frame += [UInt8(etherType >> 8), UInt8(etherType & 0xFF)]
            return frame + etherPayload(etherType, depth: depth)
        }

        mutating func linuxSLL() -> [UInt8] {
            let etherType = pick(Self.etherTypes)
            var header: [UInt8] = [0, 0, 0, 1, 0, 6, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0, 0]
            header += [UInt8(etherType >> 8), UInt8(etherType & 0xFF)]
            return header + etherPayload(etherType, depth: 0)
        }

        mutating func llcBody(depth: Int) -> [UInt8] {
            switch int(4) {
            case 0: return [0x42, 0x42, 0x03] + bytes(35)  // STP
            case 1: return [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00] + bytes(20)  // CDP
            default:
                let etherType = pick(Self.etherTypes.filter { $0 >= 0x0600 })
                return [0xAA, 0xAA, 0x03, 0, 0, 0, UInt8(etherType >> 8), UInt8(etherType & 0xFF)]
                    + etherPayload(etherType, depth: depth)
            }
        }

        mutating func etherPayload(_ etherType: UInt16, depth: Int) -> [UInt8] {
            switch etherType {
            case 0x0800, 0x86DD: return ipPacket(depth: depth, version: etherType == 0x0800 ? 4 : 6)
            case 0x8100, 0x88A8:
                let inner = pick(Self.etherTypes)
                let tag: [UInt8] = [0x00, UInt8(int(256)), UInt8(inner >> 8), UInt8(inner & 0xFF)]
                let rest: [UInt8] = depth < 2 ? etherPayload(inner, depth: depth + 1) : bytes(20)
                return tag + rest
            case 0x6558: return depth < 2 ? ethernet(depth: depth + 1) : bytes(30)
            case 0x0806:
                return [0, 1, 8, 0, 6, 4, 0, 1] + bytes(20)
            default: return bytes(int(60))
            }
        }

        mutating func ipPacket(depth: Int, version: Int? = nil) -> [UInt8] {
            let v = version ?? (int(2) == 0 ? 4 : 6)
            let proto = pick(Self.ipProtocols)
            let body = ipBody(proto, depth: depth)
            if v == 4 {
                let total = 20 + body.count
                var header: [UInt8] = [0x45, 0, UInt8((total >> 8) & 0xFF), UInt8(total & 0xFF), 0, 1]
                header += int(12) == 0 ? [0x00, 0x10] : [0x40, 0x00]
                header += [64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
                return header + body
            }
            var header: [UInt8] = [0x60, 0, 0, 0, UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
            header += [proto, 64]
            header += [UInt8](repeating: 0x20, count: 16)
            header += [UInt8](repeating: 0x30, count: 16)
            return header + body
        }

        mutating func ipBody(_ proto: UInt8, depth: Int) -> [UInt8] {
            switch proto {
            case 6: return tcp()
            case 17: return udp(depth: depth)
            case 0, 43, 60:
                // IPv6 extension header chaining to another protocol.
                let next = pick(Self.ipProtocols)
                return [next, 0] + bytes(6) + nested(next, depth: depth)
            case 44:
                let next = pick(Self.ipProtocols)
                return [next, 0, 0, 0] + bytes(4) + nested(next, depth: depth)
            case 51:
                let next = pick(Self.ipProtocols)
                return [next, 4, 0, 0] + bytes(20) + nested(next, depth: depth)
            case 4, 41: return depth < 2 ? ipPacket(depth: depth + 1, version: proto == 4 ? 4 : 6) : bytes(20)
            case 47:
                let inner = pick(Self.etherTypes.filter { $0 >= 0x0600 })
                let header: [UInt8] = [0, 0, UInt8(inner >> 8), UInt8(inner & 0xFF)]
                let rest: [UInt8] = depth < 2 ? etherPayload(inner, depth: depth + 1) : bytes(16)
                return header + rest
            case 97:
                let rest: [UInt8] = depth < 2 ? ethernet(depth: depth + 1) : bytes(16)
                return [0x30, 0] + rest
            default: return bytes(4 + int(40))
            }
        }

        mutating func nested(_ proto: UInt8, depth: Int) -> [UInt8] {
            depth < 2 ? ipBody(proto, depth: depth + 1) : []
        }

        mutating func appPayload(depth: Int) -> [UInt8] {
            template(int(8), depth: depth)
        }

        mutating func template(_ kind: Int, depth: Int) -> [UInt8] {
            switch kind {
            case 0:  // QUIC v1 long header
                return [0xC3, 0, 0, 0, 1, 8] + bytes(40)
            case 1:  // QUIC version negotiation
                return [0x80, 0, 0, 0, 0] + bytes(20)
            case 2:  // DTLS 1.2 handshake record
                let body = bytes(12 + int(20))
                let header: [UInt8] = [0x16, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, UInt8(body.count)]
                return header + body
            case 3:  // TLS 1.2 record
                let body = bytes(4 + int(30))
                let header: [UInt8] = [0x16, 0x03, 0x03, 0, UInt8(body.count)]
                return header + body
            case 4:  // DNS query
                var query: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7]
                query += Array("example".utf8)
                query += [3]
                query += Array("com".utf8)
                query += [0, 0, 1, 0, 1]
                return query
            case 5:  // An inner Ethernet frame (VXLAN/Geneve style framing is added by the caller)
                return depth < 2 ? ethernet(depth: depth + 1) : bytes(20)
            default:
                return bytes(int(48))
            }
        }

        mutating func udp(depth: Int) -> [UInt8] {
            let source = port()
            let destination = int(3) == 0 ? pick([4789, 6081, 443, 53, 2152, 1701]) : port()
            var payload: [UInt8]
            switch destination {
            case 4789:
                payload = [0x08, 0, 0, 0, 0, 0, 1, 0]
                payload += depth < 2 ? ethernet(depth: depth + 1) : bytes(10)
            case 6081:
                let inner = pick(Self.etherTypes.filter { $0 >= 0x0600 })
                payload = [0x00, 0x00, UInt8(inner >> 8), UInt8(inner & 0xFF), 0, 0, 1, 0]
                payload += depth < 2 ? etherPayload(inner, depth: depth + 1) : bytes(10)
            case 2152:
                payload = [0x30, 0xFF, 0, 20, 0, 0, 0, 1]
                payload += depth < 2 ? ipPacket(depth: depth + 1) : bytes(10)
            default:
                payload = appPayload(depth: depth)
            }
            return udpHeader(source, destination, payload)
        }

        func udpHeader(_ source: UInt16, _ destination: UInt16, _ payload: [UInt8]) -> [UInt8] {
            let length = 8 + payload.count
            var header: [UInt8] = [UInt8(source >> 8), UInt8(source & 0xFF)]
            header += [UInt8(destination >> 8), UInt8(destination & 0xFF)]
            header += [UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF), 0, 0]
            return header + payload
        }

        func tcpHeader(_ source: UInt16, _ destination: UInt16, _ payload: [UInt8]) -> [UInt8] {
            var header: [UInt8] = [UInt8(source >> 8), UInt8(source & 0xFF)]
            header += [UInt8(destination >> 8), UInt8(destination & 0xFF)]
            header += [0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
            return header + payload
        }

        func ipv4(_ proto: UInt8, _ body: [UInt8]) -> [UInt8] {
            let total = 20 + body.count
            var header: [UInt8] = [0x45, 0, UInt8((total >> 8) & 0xFF), UInt8(total & 0xFF), 0, 1, 0x40, 0]
            header += [64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
            return header + body
        }

        mutating func tcp() -> [UInt8] {
            let source = port()
            let destination = port()
            let payload: [UInt8] = int(4) == 0 ? [] : appPayload(depth: 2)
            return tcpHeader(source, destination, payload)
        }
    }
}
