import Foundation

/// Lightweight routing before a worker owns the decoded stack. The hash
/// deliberately excludes ports so later fragments follow the first packet.
public enum MonitorRoute {
    /// Direction-independent worker routing for a captured packet. Reuse one
    /// empty scratch stack per producer. Hash values are local routing hints
    /// and may change between releases. Packets between the same two addresses
    /// have the same value, and so have all packets of DHCP.
    /// Supply a fallback decoder for custom tunnel registries.
    public static func hash(
        _ packet: CapturedPacket, scratch: inout DecodedStack, fallback: StackDecoder? = nil
    ) -> UInt64 {
        packet.withBorrowedView { hash($0, scratch: &scratch, fallback: fallback) }
    }

    @inline(__always)
    static func mix(_ a: UInt64, _ b: UInt64) -> UInt64 {
        let low = min(a, b), high = max(a, b)
        let x = low &* 0x9e3779b97f4a7c15 &+ high &* 0xd6e8feb86659fd93
        let mixed = (x ^ (x >> 29)) &* 0xbf58476d1ce4e5b9
        return mixed ^ (mixed >> 32)
    }

    @inline(__always)
    static func address(_ high: UInt64, _ low: UInt64) -> UInt64 {
        high &* 0x94d049bb133111eb ^ low
    }

    // Read the addresses of common packets in place, since this runs on the one
    // reading thread. Use the standard decoder for tunnels, unusual link types,
    // extensions and short frames instead of guessing where an inner header is.
    package static func hash(_ view: borrowing BorrowedPacketView, scratch: inout DecodedStack, fallback: StackDecoder? = nil) -> UInt64 {
        if view.linkType == .ethernet,
           let hash = view.withUnsafeBytes({ ethernet($0, isStandard: fallback == nil) }) { return hash }
        defer { scratch.reset() }
        (fallback ?? decoder).decode(view, into: &scratch)
        // A first fragment can expose a tunneled inner packet while later
        // fragments only expose the outer IP header. Follow the fragment key.
        if let ip = scratch.outerIPv4, ip.isFragment {
            return mix(UInt64(ip.sourceAddress.rawValue), UInt64(ip.destinationAddress.rawValue))
        }
        if let ip = scratch.outerIPv6, let fragment = scratch.layerTypes.firstIndex(of: .ipv6Fragment),
           scratch.layerTypes[..<fragment].filter({ $0 == .ipv6 || $0 == .ipv4 }).count == 1 {
            return mix(address(ip.sourceAddress.high, ip.sourceAddress.low),
                       address(ip.destinationAddress.high, ip.destinationAddress.low))
        }
        if let udp = scratch.udp, isDHCP(udp.sourcePort, udp.destinationPort) { return dhcp }
        return scratch.connectionKey?.monitorHash ?? 0
    }

    /// A DHCP client has no address yet and asks everybody, so the two
    /// directions of one exchange can share no address. All go to one worker.
    private static let dhcp = mix(67, 68)
    @inline(__always)
    private static func isDHCP(_ source: UInt16, _ destination: UInt16) -> Bool {
        source == 67 && (destination == 67 || destination == 68) || source == 68 && destination == 67
    }

    private static let decoder = StackDecoder(registry: .standard.selectingApplications(.none))

    private static func ethernet(_ raw: UnsafeRawBufferPointer, isStandard: Bool) -> UInt64? {
        func number(_ offset: Int) -> UInt16 {
            UInt16(bigEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
        }
        guard raw.count >= 34 else { return nil }
        // Where the network header starts, after at most two VLAN tags.
        var network = 14
        var type = number(12)
        while type == 0x8100 || type == 0x88a8 {
            guard isStandard, network < 22, raw.count >= network + 24 else { return nil }
            type = number(network + 2)
            network += 4
        }
        let transport: Int
        let proto: UInt8
        let hash: UInt64
        switch type {
        case 0x0800:
            guard raw[network] == 0x45 else { return nil }
            proto = raw[network + 9]
            transport = network + 20
            hash = mix(UInt64(UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: network + 12, as: UInt32.self))),
                       UInt64(UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: network + 16, as: UInt32.self))))
        case 0x86dd:
            guard raw.count >= network + 40, raw[network] >> 4 == 6 else { return nil }
            proto = raw[network + 6]
            transport = network + 40
            func word(_ offset: Int) -> UInt64 {
                UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: network + offset, as: UInt64.self))
            }
            hash = mix(address(word(8), word(16)), address(word(24), word(32)))
        case 0x0806 where isStandard: return 0  // ARP belongs to no connection.
        default: return nil
        }
        // The decoder never looks for a packet inside ICMP.
        if proto == 6 { return hash }
        if isStandard, proto == (type == 0x0800 ? 1 : 58) { return hash }
        guard proto == 17, raw.count >= transport + 8 else { return nil }
        let ports = (number(transport), number(transport + 2))
        switch ports {
        case (67, _) where isDHCP(ports.0, ports.1), (68, _) where isDHCP(ports.0, ports.1): return dhcp
        case (53, _), (_, 53), (443, _), (_, 443): return hash
        // L2TP, GTP, VXLAN and Geneve carry packets that decide the route.
        case (1701, _), (_, 1701), (2152, _), (_, 2152), (_, 4789), (_, 6081): return nil
        // A decoder of the caller may unwrap other ports, and may read tags and ICMP its own way.
        default: return isStandard ? hash : nil
        }
    }
}
