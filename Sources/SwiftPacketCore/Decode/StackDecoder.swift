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
    /// Outermost 802.1Q / 802.1ad VLAN tag (non-boxing fast slot).
    public var vlan: Dot1Q?
    /// Inner 802.1Q VLAN tag for Q-in-Q frames (non-boxing fast slot).
    /// Any third or deeper stacked VLAN tag is preserved in ``overflow``.
    public var innerVLAN: Dot1Q?
    /// Linux cooked capture v1 (`DLT_LINUX_SLL`) fast slot.
    public var linuxSLL: LinuxSLL?
    /// Linux cooked capture v2 (`DLT_LINUX_SLL2`) fast slot.
    public var linuxSLL2: LinuxSLL2?
    /// Innermost IPv4 header (or the only IPv4 header for non-tunneled traffic).
    public var ipv4: IPv4?
    /// Innermost IPv6 header (or the only IPv6 header for non-tunneled traffic).
    public var ipv6: IPv6?
    /// Outermost tunnel IPv4 header when an encapsulated inner IP packet was
    /// decoded (GRE, VXLAN, Geneve, L2TP, GTPv1, IP-in-IP, 6in4, etc.).
    public var outerIPv4: IPv4?
    /// Outermost tunnel IPv6 header when an encapsulated inner IP packet was
    /// decoded.
    public var outerIPv6: IPv6?
    public var arp: ARP?
    public var tcp: TCP?
    public var udp: UDP?
    public var icmpv4: ICMPv4?
    public var icmpv6: ICMPv6?
    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    public var payload: Payload?
    /// A decode failure, if one stopped the chain.
    public var decodeFailure: DecodeFailure?
    /// The layer type whose decoder failed, if a failure stopped the chain
    /// (``DecodeFailure/failedLayerType``).
    public var failedLayerType: LayerType? { decodeFailure?.failedLayerType }
    /// Layers decoded via the registry fallback (any type without a fast slot),
    /// in order — the only part of a decode that boxes.
    public var overflow: [any Layer] = []
    /// The layer types decoded, outermost first. The backing array's capacity
    /// is reused across ``reset()`` calls.
    public private(set) var layerTypes: [LayerType] = []

    /// Capture metadata of the packet last decoded into this stack, when it
    /// was decoded from a ``CapturedPacket`` or ``BorrowedPacketView``;
    /// `nil` after ``reset()`` or a raw-bytes decode
    /// (``StackDecoder/decode(_:startingAt:into:)``).
    public internal(set) var captureInfo: CaptureInfo?
    /// Link-layer type of the packet last decoded into this stack; `nil`
    /// under the same conditions as ``captureInfo``.
    public internal(set) var linkType: LinkType?

    /// The capture time as exact nanoseconds since the Unix epoch, or `nil`
    /// without capture metadata.
    public var timestampNanoseconds: Int64? { captureInfo?.timestampNanoseconds }
    /// The capture time as a (lossy) `Date`, or `nil` without capture metadata.
    public var timestamp: Date? { captureInfo?.timestamp }

    /// Tracks which IP version was decoded most recently (4 or 6), so
    /// tunneled packets (e.g. 6in4) pair their transport layer with the
    /// innermost IP header.
    private var lastIPVersion: UInt8 = 0
    /// Final L4 protocol after walking any IPv6 extension headers.
    private var resolvedIPv6Protocol: IPProtocol?

    public init() {}

    /// Clears every slot for reuse, keeping array capacity, and the capture
    /// metadata (``captureInfo``, ``linkType``).
    public mutating func reset() {
        resetLayers()
        clearCaptureMetadata()
    }

    @inline(__always)
    mutating func clearCaptureMetadata() {
        if captureInfo != nil { captureInfo = nil }
        linkType = nil
    }

    /// Sets the capture metadata, overwriting what was there (one store
    /// instead of a clear in ``reset()`` followed by a set).
    @inline(__always)
    mutating func setCaptureMetadata(_ info: CaptureInfo, linkType: LinkType) {
        captureInfo = info
        self.linkType = linkType
    }

    /// Clears every layer slot for reuse, keeping array capacity; leaves the
    /// capture metadata for the caller to overwrite.
    mutating func resetLayers() {
        // Only clear slots that hold a value. A typical packet fills two or
        // three of these, and assigning `nil` to an occupied-or-not slot runs
        // a generic, metadata-driven destroy of the old value every time.
        if ethernet != nil { ethernet = nil }
        if loopback != nil { loopback = nil }
        if vlan != nil { vlan = nil }
        if innerVLAN != nil { innerVLAN = nil }
        if linuxSLL != nil { linuxSLL = nil }
        if linuxSLL2 != nil { linuxSLL2 = nil }
        if ipv4 != nil { ipv4 = nil }
        if ipv6 != nil { ipv6 = nil }
        if outerIPv4 != nil { outerIPv4 = nil }
        if outerIPv6 != nil { outerIPv6 = nil }
        if arp != nil { arp = nil }
        if tcp != nil { tcp = nil }
        if udp != nil { udp = nil }
        if icmpv4 != nil { icmpv4 = nil }
        if icmpv6 != nil { icmpv6 = nil }
        if payload != nil { payload = nil }
        if decodeFailure != nil { decodeFailure = nil }
        // Keep their capacity, like `removeAll(keepingCapacity:)`, in less time.
        if !overflow.isEmpty { overflow.removeLast(overflow.count) }
        if !layerTypes.isEmpty { layerTypes.removeLast(layerTypes.count) }
        lastIPVersion = 0
        resolvedIPv6Protocol = nil
    }

    mutating func record(_ type: LayerType) {
        layerTypes.append(type)
    }

    mutating func noteVLAN(_ tag: consuming Dot1Q) {
        if vlan == nil {
            vlan = tag
        } else if innerVLAN == nil {
            innerVLAN = tag
        } else {
            overflow.appendLayer(tag)
        }
    }

    mutating func noteIPv4(_ layer: consuming IPv4) {
        if lastIPVersion != 0 {
            // Entering an encapsulated inner IP packet (VXLAN, Geneve, GRE,
            // L2TP, GTPv1, IP-in-IP, 4in6): preserve the outermost tunnel IP
            // header, clear outer tunnel L4 slots so transportFlow /
            // isTransportChecksumValid never pair an outer tunnel header
            // (e.g. VXLAN UDP 4789) with inner IP addresses, and clear any
            // outer IPv6 slot.
            if outerIPv4 == nil && outerIPv6 == nil {
                if lastIPVersion == 4 {
                    outerIPv4 = ipv4
                } else if lastIPVersion == 6 {
                    outerIPv6 = ipv6
                }
            }
            if lastIPVersion == 6 {
                ipv6 = nil
            }
            tcp = nil
            udp = nil
            icmpv4 = nil
            icmpv6 = nil
        }
        ipv4 = layer
        lastIPVersion = 4
    }

    mutating func noteIPv6(_ layer: consuming IPv6) {
        if lastIPVersion != 0 {
            if outerIPv4 == nil && outerIPv6 == nil {
                if lastIPVersion == 4 {
                    outerIPv4 = ipv4
                } else if lastIPVersion == 6 {
                    outerIPv6 = ipv6
                }
            }
            if lastIPVersion == 4 {
                ipv4 = nil
            }
            tcp = nil
            udp = nil
            icmpv4 = nil
            icmpv6 = nil
        }
        lastIPVersion = 6
        resolvedIPv6Protocol = layer.nextHeader
        ipv6 = layer
    }

    mutating func noteExtensionNextHeader(_ nextHeader: IPProtocol) {
        if lastIPVersion == 6 {
            resolvedIPv6Protocol = nextHeader
        }
    }

    /// All decoded 802.1Q / 802.1ad VLAN tags in outermost-to-innermost order.
    public var vlans: [Dot1Q] {
        var result: [Dot1Q] = []
        if let vlan { result.append(vlan) }
        if let innerVLAN { result.append(innerVLAN) }
        for candidate in overflow {
            if let extra = cast(candidate, to: Dot1Q.self) { result.append(extra) }
        }
        return result
    }

    /// Whether an outer tunnel IP header was retained alongside an inner IP packet.
    public var isTunneled: Bool { outerIPv4 != nil || outerIPv6 != nil }

    /// The outer tunnel network flow (source → destination IP), if tunneled.
    public var outerNetworkFlow: Flow? {
        if let outerIPv4 {
            return Flow(
                source: Endpoint(outerIPv4.sourceAddress),
                destination: Endpoint(outerIPv4.destinationAddress))
        }
        if let outerIPv6 {
            return Flow(
                source: Endpoint(outerIPv6.sourceAddress),
                destination: Endpoint(outerIPv6.destinationAddress))
        }
        return nil
    }

    /// IPv4 TTL or IPv6 hop limit of the outer tunnel IP header, if tunneled.
    public var outerIPTTL: UInt8? {
        outerIPv4?.ttl ?? outerIPv6?.hopLimit
    }

    /// Whether the outer tunnel IPv4 header checksum is valid, or `nil` if not
    /// tunneled over IPv4.
    public var isOuterNetworkChecksumValid: Bool? {
        outerIPv4?.isChecksumValid
    }

    /// A compact one-line summary, e.g. `"Ethernet | IPv4 | TCP"`.
    public var summary: String {
        layerTypes.map(\.name).joined(separator: " | ")
    }

    /// The innermost (highest) decoded layer type, if any.
    public var topLayerType: LayerType? { layerTypes.last }

    /// Whether a layer of the given type was decoded.
    public func contains(_ type: LayerType) -> Bool {
        layerTypes.contains(type)
    }

    /// Returns the decoded layer of the requested type, checking concrete fast
    /// slots first and ``overflow`` second (matching ``Packet/layer(_:)``).
    public func layer<L: Layer>(_ type: L.Type) -> L? {
        switch L.layerType.id {
        case LayerType.ethernet.id:
            if let match = ethernet as? L { return match }
        case LayerType.loopback.id:
            if let match = loopback as? L { return match }
        case LayerType.vlan.id:
            if let match = vlan as? L { return match }
        case LayerType.linuxSLL.id:
            if let match = linuxSLL as? L { return match }
        case LayerType.linuxSLL2.id:
            if let match = linuxSLL2 as? L { return match }
        case LayerType.ipv4.id:
            if let match = ipv4 as? L { return match }
            if let match = outerIPv4 as? L { return match }
        case LayerType.ipv6.id:
            if let match = ipv6 as? L { return match }
            if let match = outerIPv6 as? L { return match }
        case LayerType.arp.id:
            if let match = arp as? L { return match }
        case LayerType.tcp.id:
            if let match = tcp as? L { return match }
        case LayerType.udp.id:
            if let match = udp as? L { return match }
        case LayerType.icmpv4.id:
            if let match = icmpv4 as? L { return match }
        case LayerType.icmpv6.id:
            if let match = icmpv6 as? L { return match }
        case LayerType.payload.id:
            if let match = payload as? L { return match }
        case LayerType.decodeFailure.id:
            if let match = decodeFailure as? L { return match }
        default:
            break
        }
        for candidate in overflow {
            if let match = cast(candidate, to: L.self) { return match }
        }
        return nil
    }

    /// IPv4 TTL or IPv6 hop limit from the innermost IP layer.
    public var ipTTL: UInt8? {
        if lastIPVersion == 6 { return ipv6?.hopLimit }
        if lastIPVersion == 4 { return ipv4?.ttl }
        return ipv4?.ttl ?? ipv6?.hopLimit
    }

    /// The L4 payload bytes (TCP, UDP, ICMPv4, ICMPv6, UDP-Lite, or SCTP).
    public var transportPayload: Data? {
        if let tcp { return tcp.payload }
        if let udp { return udp.payload }
        if let icmpv4 { return icmpv4.payload }
        if let icmpv6 { return icmpv6.payload }
        for candidate in overflow.reversed() {
            if let udpLite = cast(candidate, to: UDPLite.self) { return udpLite.payload }
            if let sctp = cast(candidate, to: SCTP.self) { return sctp.layerContents }
        }
        return nil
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

    /// The transport-layer flow (source → destination port), for TCP, UDP,
    /// SCTP, or UDP-Lite (matching ``Packet/transportFlow``).
    public var transportFlow: Flow? {
        if let tcp {
            return Flow(source: Endpoint(port: tcp.sourcePort), destination: Endpoint(port: tcp.destinationPort))
        }
        if let udp {
            return Flow(source: Endpoint(port: udp.sourcePort), destination: Endpoint(port: udp.destinationPort))
        }
        for candidate in overflow.reversed() {
            if let sctp = cast(candidate, to: SCTP.self) {
                return Flow(source: Endpoint(port: sctp.sourcePort), destination: Endpoint(port: sctp.destinationPort))
            }
            if let udpLite = cast(candidate, to: UDPLite.self) {
                return Flow(source: Endpoint(port: udpLite.sourcePort), destination: Endpoint(port: udpLite.destinationPort))
            }
        }
        return nil
    }

    /// A canonical bidirectional connection key (5-tuple), or `nil` without a
    /// network layer.
    public var connectionKey: ConnectionKey? {
        guard let networkFlow else { return nil }
        return ConnectionKey(network: networkFlow, transport: transportFlow, proto: ipProtocol)
    }

    /// The Community ID v1 flow hash for the innermost decoded connection,
    /// including Corelight ICMPv4/ICMPv6 type pairing; `nil` without an IP layer.
    public func communityID(seed: UInt16 = 0) -> String? {
        guard let networkFlow, let proto = ipProtocol else { return nil }
        let icmp = icmpv4.map { ($0.type, $0.code) } ?? icmpv6.map { ($0.type, $0.code) }
        return CommunityID.compute(
            proto: proto, network: networkFlow, transport: transportFlow, icmp: icmp, seed: seed)
    }

    /// Whether the transport checksum (TCP, UDP, UDP-Lite, ICMPv4, ICMPv6,
    /// VRRP, or SCTP CRC-32C) is correct, pairing the decoded transport with
    /// its innermost enclosing IP addresses; `nil` if there is no checksummed
    /// transport. VRRP follows the same rules as
    /// ``Packet/isTransportChecksumValid``.
    public var isTransportChecksumValid: Bool? {
        if ipv4?.isFragment == true || outerIPv4?.isFragment == true { return nil }
        if lastIPVersion == 6, let ipv6 {
            let destination = finalDestination(of: ipv6)
            if let tcp { return tcp.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let udp { return udp.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let icmpv6 { return icmpv6.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let icmpv4 { return icmpv4.isChecksumValid }
            for candidate in overflow.reversed() {
                if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
                if let udpLite = cast(candidate, to: UDPLite.self) {
                    return udpLite.isChecksumValid(source: ipv6.sourceAddress, destination: destination)
                }
                if let vrrp = cast(candidate, to: VRRP.self) {
                    return vrrp.isChecksumValid(source: ipv6.sourceAddress, destination: destination)
                }
            }
            return nil
        }
        if let ipv4 {
            if let tcp { return tcp.isChecksumValid(source: ipv4.sourceAddress, destination: ipv4.destinationAddress) }
            if let udp { return udp.isChecksumValid(source: ipv4.sourceAddress, destination: ipv4.destinationAddress) }
            if let icmpv4 { return icmpv4.isChecksumValid }
            for candidate in overflow.reversed() {
                if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
                if let udpLite = cast(candidate, to: UDPLite.self) {
                    return udpLite.isChecksumValid(source: ipv4.sourceAddress, destination: ipv4.destinationAddress)
                }
                if let vrrp = cast(candidate, to: VRRP.self) {
                    return vrrp.isChecksumAcceptable(source: ipv4.sourceAddress, destination: ipv4.destinationAddress)
                }
            }
            return nil
        }
        if let ipv6 {
            let destination = finalDestination(of: ipv6)
            if let tcp { return tcp.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let udp { return udp.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let icmpv6 { return icmpv6.isChecksumValid(source: ipv6.sourceAddress, destination: destination) }
            if let icmpv4 { return icmpv4.isChecksumValid }
            for candidate in overflow.reversed() {
                if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
                if let udpLite = cast(candidate, to: UDPLite.self) {
                    return udpLite.isChecksumValid(source: ipv6.sourceAddress, destination: destination)
                }
                if let vrrp = cast(candidate, to: VRRP.self) {
                    return vrrp.isChecksumValid(source: ipv6.sourceAddress, destination: destination)
                }
            }
            return nil
        }
        if let icmpv4 { return icmpv4.isChecksumValid }
        for candidate in overflow.reversed() {
            if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
        }
        return nil
    }

    /// The destination that transport checksums inside `ipv6`, the innermost
    /// IPv6 header, cover (``IPv6Routing/finalDestination``).
    private func finalDestination(of ipv6: IPv6) -> IPv6Address {
        guard !overflow.isEmpty, let start = layerTypes.lastIndex(of: .ipv6) else {
            return ipv6.destinationAddress
        }
        // Routing headers of an outer IPv6 packet are in `overflow` too.
        var headers = layerTypes[start...].filter { $0 == .ipv6Routing }.count
        for candidate in overflow.reversed() where headers > 0 {
            guard let routing = cast(candidate, to: IPv6Routing.self) else { continue }
            if let final = routing.finalDestination { return final }
            headers -= 1
        }
        return ipv6.destinationAddress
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
    /// packet's link type (falling back to raw payload if unmapped). The
    /// stack's ``DecodedStack/captureInfo`` and ``DecodedStack/linkType`` are
    /// set from `captured`.
    public func decode(_ captured: CapturedPacket, into stack: inout DecodedStack) {
        if let first = registry.initialLayerType(for: captured.linkType) {
            decodeLayers(captured.data, startingAt: first, into: &stack)
        } else {
            stack.resetLayers()
            if !captured.data.isEmpty {
                stack.payload = Payload(captured.data)
                stack.record(.payload)
            }
        }
        stack.setCaptureMetadata(captured.info, linkType: captured.linkType)
    }

    /// Decodes a borrowed zero-copy ``BorrowedPacketView`` into `stack` without
    /// copying the packet buffer.
    ///
    /// - Important: Any `Data` slices retained inside `stack` (such as
    ///   `layerContents` or `payload`) alias the borrowed receive buffer and
    ///   are valid only while `view` remains borrowed. Extract scalar fields or
    ///   call `stack.reset()` before returning from the borrow callback.
    ///   (``DecodedStack/captureInfo`` and ``DecodedStack/linkType``, set from
    ///   `view`, are owned copies and stay valid.)
    public func decode(_ view: borrowing BorrowedPacketView, into stack: inout DecodedStack) {
        let linkType = view.linkType
        view.withNoCopyData { data in
            guard let first = registry.initialLayerType(for: linkType) else {
                stack.resetLayers()
                if !data.isEmpty {
                    stack.payload = Payload(data)
                    stack.record(.payload)
                }
                return
            }
            decodeLayers(data, startingAt: first, into: &stack)
        }
        stack.setCaptureMetadata(view.info, linkType: linkType)
    }

    /// Decodes `data` starting from `first` into `stack`. Clears `stack`
    /// first, including its capture metadata (bare bytes carry none).
    public func decode(_ data: Data, startingAt first: LayerType, into stack: inout DecodedStack) {
        stack.clearCaptureMetadata()
        decodeLayers(data, startingAt: first, into: &stack)
    }

    /// The decode loop: clears the layer slots (not the capture metadata)
    /// and decodes `data` from `first`.
    @inline(__always)
    private func decodeLayers(
        _ data: Data, startingAt first: LayerType, into stack: inout DecodedStack
    ) {
        stack.resetLayers()
        var type = first
        var current = data
        var produced = 0

        while produced < layerLimit {
            let next: NextDecode
            do {
                next = try step(type, current, into: &stack)
            } catch {
                let failure = DecodeFailure(unconsumed: current, error: error, failedLayerType: type)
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
                if nextType.id < 0 {
                    type = registry.layerType(forRoutingRequestID: nextType.id, payload: rest)
                } else {
                    type = nextType
                }
                current = rest
            }
        }

        // Layer budget exhausted: keep the remainder as opaque bytes.
        if !current.isEmpty {
            stack.payload = Payload(current)
            stack.record(.payload)
        }
    }

    /// Whether ``step(_:_:into:)`` decodes `type` inline (with the built-in
    /// decoder) when the registry's fast path is on. Registering a decoder
    /// for one of these types turns the fast path off.
    static func decodesInline(_ type: LayerType) -> Bool {
        switch type.id {
        case LayerType.ethernet.id, LayerType.loopback.id, LayerType.vlan.id, LayerType.linuxSLL.id,
            LayerType.linuxSLL2.id, LayerType.ipv4.id, LayerType.ipv6.id, LayerType.arp.id,
            LayerType.tcp.id, LayerType.udp.id, LayerType.icmpv4.id, LayerType.icmpv6.id,
            LayerType.payload.id:
            return true
        default:
            return false
        }
    }

    /// Decodes exactly one layer, writing it into the right slot and returning
    /// what to decode next. While the registry's decoders for the inline
    /// types are the built-in ones, those layers bypass dictionary lookup and
    /// boxing; otherwise every layer consults `registry.decoder(for:)` so
    /// overrides are respected. Routing (what comes next) is resolved by the
    /// caller through the registry's tables either way.
    private func step(_ type: LayerType, _ data: Data, into stack: inout DecodedStack) throws
        -> NextDecode
    {
        if registry.usesStandardFastPath {
            switch type.id {
            case LayerType.ethernet.id:
                let (layer, next) = try Ethernet.decodeValue(data, routing: registry)
                stack.ethernet = layer
                stack.record(.ethernet)
                return next
            case LayerType.loopback.id:
                let (layer, next) = try Loopback.decodeValue(data)
                stack.loopback = layer
                stack.record(.loopback)
                return next
            case LayerType.vlan.id:
                let (layer, next) = try Dot1Q.decodeValue(data, routing: registry)
                stack.noteVLAN(layer)
                stack.record(.vlan)
                return next
            case LayerType.linuxSLL.id:
                let (layer, next) = try LinuxSLL.decodeValue(data, routing: registry)
                stack.linuxSLL = layer
                stack.record(.linuxSLL)
                return next
            case LayerType.linuxSLL2.id:
                let (layer, next) = try LinuxSLL2.decodeValue(data, routing: registry)
                stack.linuxSLL2 = layer
                stack.record(.linuxSLL2)
                return next
            case LayerType.ipv4.id:
                let (layer, next) = try IPv4.decodeValue(data, routing: registry)
                stack.noteIPv4(layer)
                stack.record(.ipv4)
                return next
            case LayerType.ipv6.id:
                let (layer, next) = try IPv6.decodeValue(data, routing: registry)
                stack.noteIPv6(layer)
                stack.record(.ipv6)
                return next
            case LayerType.arp.id:
                let (layer, next) = try ARP.decodeValue(data)
                stack.arp = layer
                stack.record(.arp)
                return next
            case LayerType.tcp.id:
                let (layer, next) = try TCP.decodeValue(data, routing: registry)
                stack.tcp = layer
                stack.record(.tcp)
                return next
            case LayerType.udp.id:
                let (layer, next) = try UDP.decodeValue(data, routing: registry)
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
        let layerType = layer.layerType
        // Only the built-in types below have typed slots (or extension-header
        // bookkeeping); anything else — DNS, TLS, a third-party protocol —
        // goes straight to `overflow` without running the cast chain. Each
        // concrete built-in reports its own static layer type, so gating the
        // casts on the id changes no outcome.
        guard Self.hasTypedSlot(layerType) else {
            stack.overflow.appendLayer(layer)
            stack.record(layerType)
            return
        }
        switch layer {
        // The IP transports can arrive here — not just via the fast switch —
        // when a fallback decoder yields them: `.rawIP` (a defragmented,
        // link-type `.raw` packet) decodes straight to IPv4/IPv6, and tunnels
        // hand back an inner IP layer. Route them to their typed slots so
        // consumers don't have to dig through `overflow`.
        case let value as Ethernet:
            stack.ethernet = value
        case let value as Dot1Q:
            stack.noteVLAN(value)
        case let value as LinuxSLL:
            stack.linuxSLL = value
        case let value as LinuxSLL2:
            stack.linuxSLL2 = value
        case let value as IPv4:
            stack.noteIPv4(value)
        case let value as IPv6:
            stack.noteIPv6(value)
        case let value as IPv6HopByHop:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.appendLayer(value)
        case let value as IPv6Routing:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.appendLayer(value)
        case let value as IPv6DestinationOptions:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.appendLayer(value)
        case let value as IPv6Fragment:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.appendLayer(value)
        case let value as AH:
            stack.noteExtensionNextHeader(value.nextHeader)
            stack.overflow.appendLayer(value)
        case let value as TCP: stack.tcp = value
        case let value as UDP: stack.udp = value
        case let value as Loopback: stack.loopback = value
        case let value as ARP: stack.arp = value
        case let value as ICMPv4: stack.icmpv4 = value
        case let value as ICMPv6: stack.icmpv6 = value
        case let value as Payload: stack.payload = value
        case let value as DecodeFailure: stack.decodeFailure = value
        default: stack.overflow.appendLayer(layer)
        }
        // Record the concrete layer's type, not the requested one — e.g. a
        // `.rawIP` decode is really an IPv4/IPv6 layer, matching `Packet.decode`.
        stack.record(layerType)
    }

    /// The layer types ``place(_:type:into:)`` handles specially.
    private static func hasTypedSlot(_ type: LayerType) -> Bool {
        switch type.id {
        case LayerType.ethernet.id, LayerType.vlan.id, LayerType.linuxSLL.id, LayerType.linuxSLL2.id,
            LayerType.ipv4.id, LayerType.ipv6.id, LayerType.ipv6HopByHop.id, LayerType.ipv6Routing.id,
            LayerType.ipv6DestinationOptions.id, LayerType.ipv6Fragment.id, LayerType.ah.id,
            LayerType.tcp.id, LayerType.udp.id, LayerType.loopback.id, LayerType.arp.id,
            LayerType.icmpv4.id, LayerType.icmpv6.id, LayerType.payload.id, LayerType.decodeFailure.id:
            return true
        default:
            return false
        }
    }
}
