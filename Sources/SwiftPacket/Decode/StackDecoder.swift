import Foundation

/// Reusable, typed storage for a decoded packet's layers — the destination for
/// ``StackDecoder``.
///
/// Unlike ``Packet`` (which holds a freshly allocated `[any Layer]` per
/// packet), a `DecodedStack` is meant to be created once and refilled for each
/// packet with ``reset()``, so a tight decode loop makes no per-packet
/// allocation for the common Ethernet/IP/transport stack. The hot layers land
/// in concrete optional slots; anything without a fast slot is decoded through
/// the registry and collected in ``overflow`` (the boxed slow path).
public struct DecodedStack: Sendable {
    public var ethernet: Ethernet?
    public var loopback: Loopback?
    public var ipv4: IPv4?
    public var ipv6: IPv6?
    public var arp: ARP?
    public var tcp: TCP?
    public var udp: UDP?
    public var icmpv4: ICMPv4?
    public var icmpv6: ICMPv6?
    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    public var payload: Payload?
    /// A decode failure, if one stopped the chain.
    public var decodeFailure: DecodeFailure?
    /// Layers decoded via the registry fallback (any type without a fast slot),
    /// in order — the only part of a decode that boxes.
    public var overflow: [any Layer] = []
    /// The layer types decoded, outermost first. The backing array's capacity
    /// is reused across ``reset()`` calls.
    public private(set) var layerTypes: [LayerType] = []

    /// Tracks which IP version was decoded most recently (4 or 6), so
    /// tunneled packets (e.g. 6in4) pair their transport layer with the
    /// innermost IP header.
    private var lastIPVersion: UInt8 = 0
    /// Final L4 protocol after walking any IPv6 extension headers.
    private var resolvedIPv6Protocol: IPProtocol?

    public init() {}

    /// Clears every slot for reuse, keeping array capacity.
    public mutating func reset() {
        ethernet = nil
        loopback = nil
        ipv4 = nil
        ipv6 = nil
        arp = nil
        tcp = nil
        udp = nil
        icmpv4 = nil
        icmpv6 = nil
        payload = nil
        decodeFailure = nil
        overflow.removeAll(keepingCapacity: true)
        layerTypes.removeAll(keepingCapacity: true)
        lastIPVersion = 0
        resolvedIPv6Protocol = nil
    }

    mutating func record(_ type: LayerType) {
        layerTypes.append(type)
    }

    mutating func noteIPv4() {
        lastIPVersion = 4
    }

    mutating func noteIPv6(_ nextHeader: IPProtocol) {
        lastIPVersion = 6
        resolvedIPv6Protocol = nextHeader
    }

    mutating func noteExtensionNextHeader(_ nextHeader: IPProtocol) {
        if lastIPVersion == 6 {
            resolvedIPv6Protocol = nextHeader
        }
    }

    /// A compact one-line summary, e.g. `"Ethernet | IPv4 | TCP"`.
    public var summary: String {
        layerTypes.map(\.name).joined(separator: " | ")
    }

    /// Whether a layer of the given type was decoded.
    public func contains(_ type: LayerType) -> Bool {
        layerTypes.contains(type)
    }

    /// The IP protocol number from whichever IP layer is present (preferring
    /// the innermost IP layer in tunnels and walking past IPv6 extension headers).
    public var ipProtocol: IPProtocol? {
        if lastIPVersion == 6 {
            return resolvedIPv6Protocol ?? ipv6?.nextHeader
        }
        if lastIPVersion == 4 {
            return ipv4?.proto
        }
        return ipv4?.proto ?? resolvedIPv6Protocol ?? ipv6?.nextHeader
    }

    // MARK: - Flows (parity with `Packet`, without re-boxing)

    /// The link-layer flow (source → destination MAC), if an Ethernet layer
    /// was decoded.
    public var linkFlow: Flow? {
        guard let ethernet else { return nil }
        return Flow(source: Endpoint(ethernet.source), destination: Endpoint(ethernet.destination))
    }

    /// The network-layer flow (source → destination IP), preferring the
    /// innermost IP layer when tunneled.
    public var networkFlow: Flow? {
        if lastIPVersion == 6, let ipv6 {
            return Flow(source: Endpoint(ipv6.sourceAddress), destination: Endpoint(ipv6.destinationAddress))
        }
        if let ipv4 {
            return Flow(source: Endpoint(ipv4.sourceAddress), destination: Endpoint(ipv4.destinationAddress))
        }
        if let ipv6 {
            return Flow(source: Endpoint(ipv6.sourceAddress), destination: Endpoint(ipv6.destinationAddress))
        }
        return nil
    }

    /// The transport-layer flow (source → destination port), for TCP or UDP.
    public var transportFlow: Flow? {
        if let tcp {
            return Flow(source: Endpoint(port: tcp.sourcePort), destination: Endpoint(port: tcp.destinationPort))
        }
        if let udp {
            return Flow(source: Endpoint(port: udp.sourcePort), destination: Endpoint(port: udp.destinationPort))
        }
        return nil
    }

    /// A canonical bidirectional connection key (5-tuple), or `nil` without a
    /// network layer.
    public var connectionKey: ConnectionKey? {
        guard let networkFlow else { return nil }
        return ConnectionKey(network: networkFlow, transport: transportFlow, proto: ipProtocol)
    }

    /// Whether the TCP/UDP/ICMP checksum is correct, pairing the decoded
    /// transport with its enclosing IP addresses; `nil` if there is no
    /// checksummed transport.
    public var isTransportChecksumValid: Bool? {
        if lastIPVersion == 6, let ipv6 {
            if let tcp { return tcp.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
            if let udp { return udp.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
            if let icmpv6 { return icmpv6.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
        }
        if let ipv4 {
            if let tcp { return tcp.isChecksumValid(source: ipv4.sourceAddress, destination: ipv4.destinationAddress) }
            if let udp { return udp.isChecksumValid(source: ipv4.sourceAddress, destination: ipv4.destinationAddress) }
            if let icmpv4 { return icmpv4.isChecksumValid }
        }
        if let ipv6 {
            if let tcp { return tcp.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
            if let udp { return udp.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
            if let icmpv6 { return icmpv6.isChecksumValid(source: ipv6.sourceAddress, destination: ipv6.destinationAddress) }
        }
        if let icmpv4 { return icmpv4.isChecksumValid }
        return nil
    }

    /// Whether the IPv4 header checksum is correct, or `nil` without an IPv4
    /// layer.
    public var isNetworkChecksumValid: Bool? { ipv4?.isChecksumValid }
}

/// A low-allocation decoder for the common protocol stack.
///
/// `StackDecoder` is the counterpart to GoPacket's `DecodingLayerParser`: it
/// decodes the hot layers (Ethernet, loopback, IPv4/IPv6, ARP, TCP, UDP,
/// ICMPv4/v6) into concrete value slots on a reusable ``DecodedStack``, with
/// no `any Layer` boxing and no per-packet array allocation. Layers outside
/// that set fall back to the registry and are collected (boxed) in
/// ``DecodedStack/overflow``, so correctness never depends on a layer being
/// "fast".
///
/// ```swift
/// let decoder = StackDecoder()
/// var stack = DecodedStack()
/// for try await captured in reader.packets() {
///     decoder.decode(captured, into: &stack)
///     if let tcp = stack.tcp { count(tcp.destinationPort) }
/// }
/// ```
///
/// For one-off decoding, ``Packet/decode(_:startingAt:using:layerLimit:)``
/// remains the simplest choice; reach for `StackDecoder` in throughput-bound
/// loops.
public struct StackDecoder: Sendable {
    private let registry: DecoderRegistry
    private let layerLimit: Int

    public init(registry: DecoderRegistry = .standard, layerLimit: Int = 32) {
        self.registry = registry
        self.layerLimit = layerLimit
    }

    /// Decodes `captured` into `stack`, choosing the starting layer from the
    /// packet's link type (falling back to raw payload if unmapped).
    public func decode(_ captured: CapturedPacket, into stack: inout DecodedStack) {
        guard let first = registry.initialLayerType(for: captured.linkType) else {
            stack.reset()
            if !captured.data.isEmpty {
                stack.payload = Payload(captured.data)
                stack.record(.payload)
            }
            return
        }
        decode(captured.data, startingAt: first, into: &stack)
    }

    /// Decodes `data` starting from `first` into `stack`. Clears `stack` first.
    public func decode(_ data: Data, startingAt first: LayerType, into stack: inout DecodedStack) {
        stack.reset()
        var type = first
        var current = data
        var produced = 0

        while produced < layerLimit {
            let next: NextDecode
            do {
                next = try step(type, current, into: &stack)
            } catch {
                let failure = DecodeFailure(unconsumed: current, reason: String(describing: error))
                stack.decodeFailure = failure
                stack.record(.decodeFailure)
                return
            }
            produced += 1

            switch next {
            case .done:
                return
            case let .next(nextType, rest):
                if rest.isEmpty { return }
                type = nextType
                current = rest
            }
        }

        // Layer budget exhausted: keep the remainder as opaque bytes.
        if !current.isEmpty {
            stack.payload = Payload(current)
            stack.record(.payload)
        }
    }

    /// Decodes exactly one layer, writing it into the right slot and returning
    /// what to decode next. For the unmodified standard registry, hot layers
    /// bypass dictionary lookup and boxing; custom registries always consult
    /// `registry.decoder(for:)` so overrides are respected.
    private func step(_ type: LayerType, _ data: Data, into stack: inout DecodedStack) throws
        -> NextDecode
    {
        if registry.usesStandardFastPath {
            switch type.id {
            case LayerType.ethernet.id:
                let (layer, next) = try Ethernet.decodeValue(data)
                stack.ethernet = layer
                stack.record(.ethernet)
                return next
            case LayerType.loopback.id:
                let (layer, next) = try Loopback.decodeValue(data)
                stack.loopback = layer
                stack.record(.loopback)
                return next
            case LayerType.ipv4.id:
                let (layer, next) = try IPv4.decodeValue(data)
                stack.ipv4 = layer
                stack.noteIPv4()
                stack.record(.ipv4)
                return next
            case LayerType.ipv6.id:
                let (layer, next) = try IPv6.decodeValue(data)
                stack.ipv6 = layer
                stack.noteIPv6(layer.nextHeader)
                stack.record(.ipv6)
                return next
            case LayerType.arp.id:
                let (layer, next) = try ARP.decodeValue(data)
                stack.arp = layer
                stack.record(.arp)
                return next
            case LayerType.tcp.id:
                let (layer, next) = try TCP.decodeValue(data)
                stack.tcp = layer
                stack.record(.tcp)
                return next
            case LayerType.udp.id:
                let (layer, next) = try UDP.decodeValue(data)
                stack.udp = layer
                stack.record(.udp)
                return next
            case LayerType.icmpv4.id:
                let (layer, next) = try ICMPv4.decodeValue(data)
                stack.icmpv4 = layer
                stack.record(.icmpv4)
                return next
            case LayerType.icmpv6.id:
                let (layer, next) = try ICMPv6.decodeValue(data)
                stack.icmpv6 = layer
                stack.record(.icmpv6)
                return next
            case LayerType.payload.id:
                stack.payload = Payload(data)
                stack.record(.payload)
                return .done
            default:
                break
            }
        }

        // Slow path (or custom registry): decode through the registry.
        guard let decoder = registry.decoder(for: type) else {
            stack.payload = Payload(data)
            stack.record(.payload)
            return .done
        }
        let result = try decoder.decode(data)
        place(result.layer, type: type, into: &stack)
        return result.next
    }

    /// Routes a boxed fallback layer into a typed slot when we recognize it,
    /// otherwise into `overflow`.
    private func place(_ layer: any Layer, type: LayerType, into stack: inout DecodedStack) {
        switch layer {
        // The IP transports can arrive here — not just via the fast switch —
        // when a fallback decoder yields them: `.rawIP` (a defragmented,
        // link-type `.raw` packet) decodes straight to IPv4/IPv6, and tunnels
        // hand back an inner IP layer. Route them to their typed slots so
        // consumers don't have to dig through `overflow`.
        case let value as Ethernet:
            stack.ethernet = value
        case let value as IPv4:
            stack.ipv4 = value
            stack.noteIPv4()
        case let value as IPv6:
            stack.ipv6 = value
            stack.noteIPv6(value.nextHeader)
        case let value as IPv6HopByHop:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.append(value)
        case let value as IPv6Routing:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.append(value)
        case let value as IPv6DestinationOptions:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.append(value)
        case let value as IPv6Fragment:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.append(value)
        case let value as AH:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.append(value)
        case let value as TCP: stack.tcp = value
        case let value as UDP: stack.udp = value
        case let value as Loopback: stack.loopback = value
        case let value as ARP: stack.arp = value
        case let value as ICMPv4: stack.icmpv4 = value
        case let value as ICMPv6: stack.icmpv6 = value
        case let value as Payload: stack.payload = value
        case let value as DecodeFailure: stack.decodeFailure = value
        default: stack.overflow.append(layer)
        }
        // Record the concrete layer's type, not the requested one — e.g. a
        // `.rawIP` decode is really an IPv4/IPv6 layer, matching `Packet.decode`.
        stack.record(layer.layerType)
    }
}
