import Foundation
import Testing

@testable import SwiftPacketCore
import SwiftPacketTestSupport

/// Configurable routing: EtherType, IP protocol, UDP/TCP port routes and
/// payload sniffers on `DecoderRegistry`, honoured by both decode drivers.
@Suite("Routing — configurable tables")
struct RoutingTableTests {

    // MARK: - Fixtures

    static let myProto = LayerType(identifier: "com.example.myproto", name: "MyProto", category: .application)
    static let modbus = LayerType(identifier: "com.example.modbus", name: "Modbus", category: .application)

    struct MyProto: Layer {
        static let layerType = RoutingTableTests.myProto
        let bytes: Data
        var layerContents: Data { bytes }
        var layerPayload: Data { Data() }
    }

    struct MyProtoDecoder: LayerDecoder {
        func decode(_ data: Data) throws -> DecodeResult {
            DecodeResult(layer: MyProto(bytes: data), next: .done)
        }
    }

    struct Modbus: Layer {
        static let layerType = RoutingTableTests.modbus
        let transactionID: UInt16
        let bytes: Data
        var layerContents: Data { bytes }
        var layerPayload: Data { Data() }
    }

    struct ModbusDecoder: LayerDecoder {
        func decode(_ data: Data) throws -> DecodeResult {
            var reader = ByteReader(data)
            let transactionID = try reader.readUInt16()
            return DecodeResult(layer: Modbus(transactionID: transactionID, bytes: data), next: .done)
        }
    }

    /// A third-party tunnel header (4 bytes: 2 reserved, then an EtherType)
    /// that reuses the registry's EtherType table for its payload.
    struct ShimLayer: Layer {
        static let layerType = LayerType(identifier: "com.example.shim", name: "Shim", category: .network)
        let etherType: EtherType
        let bytes: Data
        var layerContents: Data { bytes.prefix(4) }
        var layerPayload: Data { bytes.dropFirst(4) }
    }

    struct ShimDecoder: LayerDecoder {
        func decode(_ data: Data) throws -> DecodeResult {
            var reader = ByteReader(data)
            try reader.skip(2)
            let etherType = EtherType(rawValue: try reader.readUInt16())
            let rest = reader.readRemaining()
            let layer = ShimLayer(etherType: etherType, bytes: data)
            return DecodeResult(layer: layer, next: rest.isEmpty ? .done : .etherType(etherType, rest))
        }
    }

    static func withMyProto(_ registry: DecoderRegistry = .standard) -> DecoderRegistry {
        var registry = registry
        registry.register(myProto, decoder: MyProtoDecoder())
        return registry
    }

    static let ethernet: [UInt8] = [
        0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB,
    ]

    static func ethernetFrame(etherType: UInt16, _ payload: [UInt8]) -> Data {
        Data(ethernet + [UInt8(etherType >> 8), UInt8(etherType & 0xFF)] + payload)
    }

    static func ipv4(_ proto: UInt8, _ body: [UInt8]) -> [UInt8] {
        let total = 20 + body.count
        var header: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF), 0, 1, 0x40, 0]
        header += [64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
        return header + body
    }

    static func udp(_ source: UInt16, _ destination: UInt16, _ payload: [UInt8]) -> Data {
        let length = 8 + payload.count
        var header: [UInt8] = [UInt8(source >> 8), UInt8(source & 0xFF), UInt8(destination >> 8)]
        header += [UInt8(destination & 0xFF), UInt8(length >> 8), UInt8(length & 0xFF), 0, 0]
        return ethernetFrame(etherType: 0x0800, ipv4(17, header + payload))
    }

    static func tcp(_ source: UInt16, _ destination: UInt16, _ payload: [UInt8]) -> Data {
        var header: [UInt8] = [UInt8(source >> 8), UInt8(source & 0xFF), UInt8(destination >> 8)]
        header += [UInt8(destination & 0xFF), 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]
        return ethernetFrame(etherType: 0x0800, ipv4(6, header + payload))
    }

    static let opaque: [UInt8] = Array("not a known protocol".utf8)
    static let dnsQuery: [UInt8] = ProtocolFixtures.dnsQuery
    static let dtlsRecord: [UInt8] = [0x16, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0xAB, 0xCD]
    static let quicLongHeader: [UInt8] = [0xC3, 0, 0, 0, 1, 8] + [UInt8](repeating: 0x11, count: 30)

    /// Decodes `data` with both drivers, checks they agree, and returns the
    /// layer-type names.
    static func names(
        _ data: Data, startingAt first: LayerType = .ethernet, using registry: DecoderRegistry
    ) -> [String] {
        let packet = Packet.decode(data, startingAt: first, using: registry)
        var stack = DecodedStack()
        StackDecoder(registry: registry).decode(data, startingAt: first, into: &stack)
        let packetNames = packet.layers.map(\.layerType.name)
        let stackNames = stack.layerTypes.map(\.name)
        #expect(packetNames == stackNames, "drivers disagree on \(Array(data))")
        return packetNames
    }

    // MARK: - Port routes

    @Test("a custom UDP port route takes effect in both drivers")
    func customUDPPort() throws {
        var registry = Self.withMyProto()
        registry.route(udpPort: 9999, to: Self.myProto)
        #expect(Self.names(Self.udp(40000, 9999, Self.opaque), using: registry) == ["Ethernet", "IPv4", "UDP", "MyProto"])
        #expect(Self.names(Self.udp(9999, 40000, Self.opaque), using: registry) == ["Ethernet", "IPv4", "UDP", "MyProto"])
        #expect(Self.names(Self.udp(40000, 9998, Self.opaque), using: registry) == ["Ethernet", "IPv4", "UDP", "Payload"])
        // Standard traffic is unchanged.
        #expect(Self.names(Self.udp(40000, 53, Self.dnsQuery), using: registry) == ["Ethernet", "IPv4", "UDP", "DNS"])

        let packet = Packet.decode(Self.udp(40000, 9999, Self.opaque), startingAt: .ethernet, using: registry)
        #expect(packet.layer(MyProto.self)?.bytes == Data(Self.opaque))
        var stack = DecodedStack()
        StackDecoder(registry: registry).decode(Self.udp(40000, 9999, Self.opaque), startingAt: .ethernet, into: &stack)
        #expect(stack.layer(MyProto.self)?.bytes == Data(Self.opaque))
        #expect(stack.udp?.destinationPort == 9999)
    }

    @Test("a custom TCP port route takes effect in both drivers")
    func customTCPPort() throws {
        var registry = DecoderRegistry.standard
        registry.register(Self.modbus, decoder: ModbusDecoder())
        registry.route(tcpPort: 502, to: Self.modbus)
        let request: [UInt8] = [0x12, 0x34, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1]
        #expect(Self.names(Self.tcp(40000, 502, request), using: registry) == ["Ethernet", "IPv4", "TCP", "Modbus"])
        #expect(Self.names(Self.tcp(502, 40000, request), using: registry) == ["Ethernet", "IPv4", "TCP", "Modbus"])
        let packet = Packet.decode(Self.tcp(40000, 502, request), startingAt: .ethernet, using: registry)
        #expect(packet.layer(Modbus.self)?.transactionID == 0x1234)
        // Other ports keep the standard TLS sniffing.
        let tls = TLSFixtures.record(type: 23, [0xDE, 0xAD])
        #expect(Self.names(Self.tcp(40000, 8443, tls), using: registry) == ["Ethernet", "IPv4", "TCP", "TLS"])
        // A route only on the destination side does not match the reply.
        var directional = registry
        directional.tcpPortRoutes = [PortRoute(port: 502, match: .destination, layerType: Self.modbus)]
        #expect(Self.names(Self.tcp(40000, 502, request), using: directional).last == "Modbus")
        #expect(Self.names(Self.tcp(502, 40000, request), using: directional).last == "Payload")
    }

    // MARK: - EtherType and IP protocol

    @Test("a custom EtherType route applies to every EtherType carrier")
    func customEtherType() throws {
        var registry = Self.withMyProto()
        registry.route(etherType: EtherType(rawValue: 0x88B5), to: Self.myProto)
        #expect(registry.layerType(forEtherType: EtherType(rawValue: 0x88B5)) == Self.myProto)
        #expect(DecoderRegistry.standard.layerType(forEtherType: EtherType(rawValue: 0x88B5)) == .payload)

        let frame = Self.ethernetFrame(etherType: 0x88B5, Self.opaque)
        #expect(Self.names(frame, using: registry) == ["Ethernet", "MyProto"])
        #expect(Self.names(frame, using: .standard) == ["Ethernet", "Payload"])
        // Behind an 802.1Q tag (the Dot1Q fast path) …
        let tagged = Self.ethernetFrame(etherType: 0x8100, [0x00, 0x05, 0x88, 0xB5] + Self.opaque)
        #expect(Self.names(tagged, using: registry) == ["Ethernet", "802.1Q", "MyProto"])
        // … and inside GRE (a registry-path decoder).
        let gre = Self.ethernetFrame(etherType: 0x0800, Self.ipv4(47, [0, 0, 0x88, 0xB5] + Self.opaque))
        #expect(Self.names(gre, using: registry) == ["Ethernet", "IPv4", "GRE", "MyProto"])
    }

    @Test("a custom IP protocol route applies to IPv4, IPv6, and extension headers")
    func customIPProtocol() throws {
        var registry = Self.withMyProto()
        registry.route(ipProtocol: IPProtocol(rawValue: 253), to: Self.myProto)
        let v4 = Self.ethernetFrame(etherType: 0x0800, Self.ipv4(253, Self.opaque))
        #expect(Self.names(v4, using: registry) == ["Ethernet", "IPv4", "MyProto"])
        #expect(Self.names(v4, using: .standard) == ["Ethernet", "IPv4", "Payload"])

        var v6: [UInt8] = [0x60, 0, 0, 0, 0, UInt8(8 + Self.opaque.count), 0, 64]
        v6 += [UInt8](repeating: 0x20, count: 32)
        v6 += [253, 0, 0, 0, 0, 0, 0, 0] + Self.opaque  // hop-by-hop → 253
        #expect(Self.names(Self.ethernetFrame(etherType: 0x86DD, v6), using: registry)
                == ["Ethernet", "IPv6", "IPv6HopByHop", "MyProto"])

        // Replacing a standard IP route: UDP becomes MyProto.
        var hijacked = Self.withMyProto()
        hijacked.route(ipProtocol: .udp, to: Self.myProto)
        #expect(Self.names(Self.udp(1, 53, Self.dnsQuery), using: hijacked) == ["Ethernet", "IPv4", "MyProto"])
        hijacked.removeRoute(ipProtocol: .udp)
        #expect(Self.names(Self.udp(1, 53, Self.dnsQuery), using: hijacked) == ["Ethernet", "IPv4", "Payload"])
    }

    @Test("third-party decoders can route through the tables")
    func thirdPartyDecoderUsesTables() throws {
        var registry = Self.withMyProto()
        registry.register(ShimLayer.layerType, decoder: ShimDecoder())
        registry.route(etherType: EtherType(rawValue: 0x9999), to: ShimLayer.layerType)
        registry.route(etherType: EtherType(rawValue: 0x88B5), to: Self.myProto)
        // Ethernet → Shim (0x9999) → IPv4 via the standard table.
        let inner = Self.ipv4(17, [0x9C, 0x40, 0x00, 0x35, 0, UInt8(8 + Self.dnsQuery.count), 0, 0] + Self.dnsQuery)
        let frame = Self.ethernetFrame(etherType: 0x9999, [0, 0, 0x08, 0x00] + inner)
        #expect(Self.names(frame, using: registry) == ["Ethernet", "Shim", "IPv4", "UDP", "DNS"])
        // … and to a custom route.
        let custom = Self.ethernetFrame(etherType: 0x9999, [0, 0, 0x88, 0xB5] + Self.opaque)
        #expect(Self.names(custom, using: registry) == ["Ethernet", "Shim", "MyProto"])

        // Called directly, the decoder's result is a routing request that
        // `resolved(using:)` turns into a concrete type.
        let result = try ShimDecoder().decode(Data([0, 0, 0x88, 0xB5, 1]))
        guard case let .next(raw, _) = result.next else { Issue.record("expected next"); return }
        #expect(raw.isRoutingRequest)
        guard case let .next(resolved, rest) = result.next.resolved(using: registry) else {
            Issue.record("expected next"); return
        }
        #expect(resolved == Self.myProto)
        #expect(rest == Data([1]))
        guard case let .next(standard, _) = result.next.resolved() else { Issue.record("expected next"); return }
        #expect(standard == .payload)
    }

    // MARK: - Sniffers

    @Test("a custom UDP sniffer claims payloads on any port")
    func customSniffer() throws {
        var registry = Self.withMyProto()
        let magic: [UInt8] = Array("MYP1".utf8)
        registry.addUDPSniffer(PayloadSniffer(name: "myproto", layerType: Self.myProto) { payload, _, _ in
            payload.starts(with: magic)
        })
        #expect(registry.udpSniffers.map(\.name) == ["myproto", "quic", "dtls"])
        #expect(Self.names(Self.udp(40000, 40001, magic + [1, 2]), using: registry).last == "MyProto")
        // After-port-routes sniffers do not override a matching port route …
        #expect(registry.layerType(forUDPSource: 40000, destination: 53, payload: Data(magic + Self.dnsQuery)) == .dns)
        // … but they do refine a route to `.payload` (UDP 443).
        #expect(Self.names(Self.udp(40000, 443, magic + [1, 2]), using: registry).last == "MyProto")

        // A before-port-routes sniffer wins even over DNS.
        var eager = Self.withMyProto()
        eager.addUDPSniffer(PayloadSniffer(name: "myproto", layerType: Self.myProto, phase: .beforePortRoutes) {
            payload, _, _ in payload.starts(with: magic)
        })
        #expect(Self.names(Self.udp(40000, 53, magic + Self.dnsQuery), using: eager).last == "MyProto")
        #expect(Self.names(Self.udp(40000, 53, Self.dnsQuery), using: eager).last == "DNS")

        // A TCP sniffer that sees ports.
        var tcp = Self.withMyProto()
        tcp.addTCPSniffer(PayloadSniffer(name: "port-7000", layerType: Self.myProto) { _, source, destination in
            source == 7000 || destination == 7000
        })
        #expect(Self.names(Self.tcp(7000, 40000, Self.opaque), using: tcp).last == "MyProto")
        #expect(Self.names(Self.tcp(7001, 40000, Self.opaque), using: tcp).last == "Payload")
    }

    @Test("standard sniffers can be removed and replaced by name")
    func removeAndReplaceSniffers() throws {
        var registry = DecoderRegistry.standard
        #expect(Self.names(Self.udp(40000, 40001, Self.dtlsRecord), using: registry).last == "DTLS")
        registry.removeUDPSniffer(named: "dtls")
        #expect(Self.names(Self.udp(40000, 40001, Self.dtlsRecord), using: registry).last == "Payload")
        #expect(Self.names(Self.udp(40000, 443, Self.quicLongHeader), using: registry).last != "Payload")

        registry.removeTCPSniffer(named: "tls")
        let tls = TLSFixtures.record(type: 23, [0xDE, 0xAD])
        #expect(Self.names(Self.tcp(40000, 443, tls), using: registry).last == "Payload")

        // Replacing a sniffer by name keeps its position.
        var replaced = Self.withMyProto()
        replaced.addUDPSniffer(PayloadSniffer(name: "quic", layerType: Self.myProto) { _, _, destination in
            destination == 443
        })
        #expect(replaced.udpSniffers.map(\.name) == ["quic", "dtls"])
        #expect(Self.names(Self.udp(40000, 443, Self.opaque), using: replaced).last == "MyProto")
    }

    // MARK: - Replacing, removing, precedence

    @Test("replacing and removing a standard UDP route")
    func replaceAndRemoveStandardRoute() throws {
        let query = Self.udp(40000, 53, Self.dnsQuery)
        #expect(Self.names(query, using: .standard).last == "DNS")

        var replaced = Self.withMyProto()
        replaced.route(udpPort: 53, to: Self.myProto)
        #expect(Self.names(query, using: replaced).last == "MyProto")
        // Replaced in place: same position, same count.
        #expect(replaced.udpPortRoutes.count == DecoderRegistry.standard.udpPortRoutes.count)
        #expect(replaced.udpPortRoutes.first == PortRoute(port: 53, layerType: Self.myProto))

        var removed = DecoderRegistry.standard
        removed.removeRoutes(udpPort: 53)
        #expect(Self.names(query, using: removed).last == "Payload")
        #expect(Self.names(Self.udp(53, 40000, Self.dnsQuery), using: removed).last == "Payload")
        // mDNS is a separate route and still works.
        #expect(Self.names(Self.udp(40000, 5353, Self.dnsQuery), using: removed).last == "DNS")
    }

    @Test("route precedence: first match wins, new routes go first, .payload defers to sniffers")
    func precedence() throws {
        // Standard: DNS (53) is listed before DHCPv4 (67).
        let mixed: [UInt8] = [UInt8](repeating: 0, count: 300)
        #expect(Self.names(Self.udp(53, 67, mixed), using: .standard).last != "DHCPv4")
        var withoutDNS = DecoderRegistry.standard
        withoutDNS.removeRoutes(udpPort: 53)
        #expect(Self.names(Self.udp(53, 67, mixed), using: withoutDNS).last == "DHCPv4" ||
                Self.names(Self.udp(53, 67, mixed), using: withoutDNS).last == "DecodeFailure")
        #expect(withoutDNS.layerType(forUDPSource: 53, destination: 67, payload: Data(mixed)) == .dhcpv4)

        // A newly added route takes precedence over the standard ones.
        var registry = Self.withMyProto()
        registry.route(udpPort: 9999, to: Self.myProto)
        #expect(registry.udpPortRoutes.first == PortRoute(port: 9999, layerType: Self.myProto))
        #expect(registry.layerType(forUDPSource: 53, destination: 9999, payload: Data(Self.dnsQuery)) == Self.myProto)

        // Appending instead (by editing the list) gives standard routes priority.
        var appended = Self.withMyProto()
        appended.udpPortRoutes.append(PortRoute(port: 9999, layerType: Self.myProto))
        #expect(appended.layerType(forUDPSource: 53, destination: 9999, payload: Data(Self.dnsQuery)) == .dns)
        #expect(appended.layerType(forUDPSource: 40000, destination: 9999, payload: Data(Self.opaque)) == Self.myProto)

        // Standard UDP 443 claims the port (so WireGuard's 51820 route loses)
        // and lets the QUIC/DTLS sniffers decide.
        let standard = DecoderRegistry.standard
        #expect(standard.layerType(forUDPSource: 443, destination: 51820, payload: Data(Self.opaque)) == .payload)
        #expect(standard.layerType(forUDPSource: 443, destination: 51820, payload: Data(Self.quicLongHeader)) == .quic)
        #expect(standard.layerType(forUDPSource: 51820, destination: 443, payload: Data(Self.dtlsRecord)) == .dtls)
        #expect(standard.layerType(forUDPSource: 40000, destination: 51820, payload: Data(Self.opaque)) == .wireGuard)
        // QUIC is only sniffed on 443; DTLS anywhere.
        #expect(standard.layerType(forUDPSource: 40000, destination: 40001, payload: Data(Self.quicLongHeader)) == .payload)
        #expect(standard.layerType(forUDPSource: 40000, destination: 40001, payload: Data(Self.dtlsRecord)) == .dtls)
        // A real route beats the DTLS sniffer.
        #expect(standard.layerType(forUDPSource: 40000, destination: 123, payload: Data(Self.dtlsRecord)) == .ntp)
    }

    // MARK: - Value semantics and fast paths

    @Test("customizing a copy never leaks into .standard")
    func valueSemantics() throws {
        var copy = DecoderRegistry.standard
        copy.route(udpPort: 9999, to: Self.myProto)
        copy.route(tcpPort: 502, to: Self.modbus)
        copy.route(etherType: EtherType(rawValue: 0x88B5), to: Self.myProto)
        copy.route(ipProtocol: IPProtocol(rawValue: 253), to: Self.myProto)
        copy.removeUDPSniffer(named: "dtls")
        let snapshot = copy
        copy.removeRoutes(udpPort: 9999)

        let standard = DecoderRegistry.standard
        #expect(standard.customizedRoutes.isEmpty)
        #expect(standard.udpPortRoutes == standardUDPPortRoutes)
        #expect(standard.tcpPortRoutes.isEmpty)
        #expect(standard.udpSniffers.map(\.name) == ["quic", "dtls"])
        #expect(standard.layerType(forUDPSource: 1, destination: 9999, payload: Data(Self.opaque)) == .payload)
        #expect(standard.layerType(forEtherType: EtherType(rawValue: 0x88B5)) == .payload)
        #expect(standard.layerType(forIPProtocol: IPProtocol(rawValue: 253)) == .payload)
        // Copies are independent of each other too.
        #expect(snapshot.layerType(forUDPSource: 1, destination: 9999, payload: Data(Self.opaque)) == Self.myProto)
        #expect(copy.layerType(forUDPSource: 1, destination: 9999, payload: Data(Self.opaque)) == .payload)
        // An empty registry starts with the standard routes.
        #expect(DecoderRegistry().layerType(forEtherType: .ipv4) == .ipv4)
        #expect(DecoderRegistry().customizedRoutes.isEmpty)
    }

    @Test("only the customized table leaves the static fast path; restoring brings it back")
    func customizationFlags() throws {
        var registry = DecoderRegistry.standard
        registry.route(udpPort: 9999, to: Self.myProto)
        #expect(registry.customizedRoutes == .udp)
        registry.removeRoutes(udpPort: 9999)
        #expect(registry.customizedRoutes.isEmpty)

        registry.route(etherType: .ipv4, to: .ipv4)  // the standard value: no override
        #expect(registry.customizedRoutes.isEmpty)
        registry.route(etherType: .ipv4, to: Self.myProto)
        #expect(registry.customizedRoutes == .etherType)
        registry.route(etherType: .ipv4, to: .ipv4)
        #expect(registry.customizedRoutes.isEmpty)

        let dtls = registry.udpSniffers[1]
        registry.removeUDPSniffer(named: "dtls")
        #expect(registry.customizedRoutes == .udp)
        registry.udpSniffers.append(dtls)
        #expect(registry.customizedRoutes.isEmpty)
    }

    @Test("registering a new layer type keeps StackDecoder's decoder fast path")
    func decoderFastPath() throws {
        var registry = DecoderRegistry.standard
        #expect(registry.usesStandardFastPath)
        registry.register(Self.myProto, decoder: MyProtoDecoder())
        registry.register(.dns, decoder: DNSDecoder())
        registry.route(udpPort: 9999, to: Self.myProto)
        #expect(registry.usesStandardFastPath)
        registry.register(.tcp, decoder: TCPDecoder())
        #expect(!registry.usesStandardFastPath)
        // Still decodes the same, just through the registry.
        #expect(Self.names(Self.tcp(1, 2, Self.opaque), using: registry) == ["Ethernet", "IPv4", "TCP", "Payload"])
    }

    @Test("the standard registry holds no reference")
    func standardHoldsNoReference() {
        // `Packet.decode(…, using: .standard)` copies the registry for every
        // packet. A reference in it would be one that all threads count.
        for child in Mirror(reflecting: DecoderRegistry.standard).children {
            let mirror = Mirror(reflecting: child.value)
            #expect(mirror.displayStyle != .class && mirror.displayStyle != .dictionary, "\(child)")
            if mirror.displayStyle == .optional { #expect(mirror.children.isEmpty, "\(child)") }
        }
    }

    @Test("customizing a registry leaves the rest of it, and other copies, alone")
    func customizationsAccumulate() {
        var registry = DecoderRegistry.standard
        registry.register(Self.myProto, decoder: MyProtoDecoder())
        let before = registry
        registry.route(udpPort: 9999, to: Self.myProto)
        registry.mapLink(LinkType(rawValue: 147), to: Self.myProto)
        registry.mapLink(.raw, to: .ipv4)
        registry.register(.dns, decoder: MyProtoDecoder())

        #expect(registry.decoder(for: Self.myProto) is MyProtoDecoder)
        #expect(registry.decoder(for: .dns) is MyProtoDecoder)
        #expect(registry.decoder(for: .tls) is TLSDecoder)
        #expect(registry.initialLayerType(for: LinkType(rawValue: 147)) == Self.myProto)
        #expect(registry.initialLayerType(for: .raw) == .ipv4)
        #expect(registry.initialLayerType(for: .ethernet) == .ethernet)
        #expect(registry.customizedRoutes == .udp)
        #expect(registry.registeredLayerTypes.count == DecoderRegistry.standard.registeredLayerTypes.count + 1)

        #expect(before.decoder(for: .dns) is DNSDecoder)
        #expect(before.initialLayerType(for: .raw) == .rawIP)
        #expect(before.customizedRoutes.isEmpty)

        var empty = DecoderRegistry()
        #expect(empty.decoder(for: .tcp) == nil)
        #expect(empty.initialLayerType(for: .ethernet) == nil)
        empty.register(.tcp, decoder: TCPDecoder())
        #expect(empty.registeredLayerTypes == [.tcp])
    }

    // MARK: - Tables reproduce the static switches

    @Test("the table path reproduces the standard static routing for every port")
    func tablesMatchStaticSwitches() throws {
        let standard = DecoderRegistry.standard
        let tables = standard.forcingTableRouting()
        let payloads = [Data(Self.opaque), Data(Self.dtlsRecord), Data(Self.quicLongHeader)]
        let partners: [UInt16] = [40000, 443, 53, 4789, 51820, 514]
        for port in 0...UInt16.max {
            for partner in partners {
                for payload in payloads {
                    let forward = standard.layerType(forUDPSource: port, destination: partner, payload: payload)
                    let backward = standard.layerType(forUDPSource: partner, destination: port, payload: payload)
                    if forward != tables.layerType(forUDPSource: port, destination: partner, payload: payload)
                        || backward != tables.layerType(forUDPSource: partner, destination: port, payload: payload)
                    {
                        Issue.record("UDP \(port)/\(partner) differs for payload \(Array(payload.prefix(3)))")
                        return
                    }
                }
            }
        }
        let tls = Data(TLSFixtures.record(type: 23, [0xDE, 0xAD]))
        for payload in [Data(Self.opaque), tls] {
            #expect(standard.layerType(forTCPSource: 1, destination: 2, payload: payload)
                    == tables.layerType(forTCPSource: 1, destination: 2, payload: payload))
        }
    }

    @Test("both drivers agree with the table path on the routing corpus golden")
    func tablePathMatchesGolden() throws {
        let tables = DecoderRegistry.standard.forcingTableRouting()
        let golden = RoutingGolden.text.split(separator: "\n").map(String.init)
        let items = RoutingCorpus.items()
        try #require(items.count == golden.count)
        var mismatches = 0
        for (item, expected) in zip(items, golden) where RoutingCorpus.line(for: item, registry: tables) != expected {
            mismatches += 1
        }
        #expect(mismatches == 0)
    }

    @Test("both drivers agree on the routing corpus with a heavily customized registry")
    func driversAgreeWhenCustomized() throws {
        var registry = Self.withMyProto()
        registry.route(udpPort: 9999, to: Self.myProto)
        registry.route(udpPort: 4789, matching: .either, to: .vxlan)
        registry.removeRoutes(udpPort: 53)
        registry.route(tcpPort: 80, to: Self.myProto)
        registry.route(etherType: .arp, to: Self.myProto)
        registry.route(ipProtocol: .icmp, to: Self.myProto)
        registry.removeUDPSniffer(named: "dtls")
        registry.addTCPSniffer(PayloadSniffer(name: "zero", layerType: Self.myProto, phase: .beforePortRoutes) {
            payload, _, _ in payload.first == 0
        })
        for item in RoutingCorpus.items() {
            // `line` appends the StackDecoder sequence after " ~ " only when
            // the drivers disagree.
            let line = RoutingCorpus.line(for: item, registry: registry)
            if line.contains(" ~ ") {
                Issue.record("drivers disagree: \(line)")
                return
            }
        }
    }
}
