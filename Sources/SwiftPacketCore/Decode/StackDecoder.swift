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
    // The slots add up to well over a kilobyte. They live behind one
    // reference, so a stack is passed around, captured by a closure or stored
    // for the cost of one reference count, not of a copy with a reference
    // count for every buffer in it. Copies share the storage until one of them
    // is written to; decoding then takes new storage instead of copying what
    // it is about to clear.
    @usableFromInline var storage: Storage

    /// The slots and what decoding tracks besides them.
    @usableFromInline struct Fields: Sendable {
        @usableFromInline var ethernet: Ethernet?
        @usableFromInline var loopback: Loopback?
        @usableFromInline var vlan: Dot1Q?
        @usableFromInline var innerVLAN: Dot1Q?
        @usableFromInline var linuxSLL: LinuxSLL?
        @usableFromInline var linuxSLL2: LinuxSLL2?
        @usableFromInline var ipv4: IPv4?
        @usableFromInline var ipv6: IPv6?
        @usableFromInline var outerIPv4: IPv4?
        @usableFromInline var outerIPv6: IPv6?
        @usableFromInline var arp: ARP?
        @usableFromInline var tcp: TCP?
        @usableFromInline var udp: UDP?
        @usableFromInline var icmpv4: ICMPv4?
        @usableFromInline var icmpv6: ICMPv6?
        @usableFromInline var payload: Payload?
        @usableFromInline var decodeFailure: DecodeFailure?
        @usableFromInline var overflow: [any Layer] = []
        @usableFromInline var layerTypes: [LayerType] = []
        @usableFromInline var captureInfo: CaptureInfo?
        @usableFromInline var linkType: LinkType?

        /// Tracks which IP version was decoded most recently (4 or 6), so
        /// tunneled packets (e.g. 6in4) pair their transport layer with the
        /// innermost IP header.
        var lastIPVersion: UInt8 = 0
        /// Final L4 protocol after walking any IPv6 extension headers.
        var resolvedIPv6Protocol: IPProtocol?

        init() {
            // Ethernet, network, transport and one terminal layer.
            layerTypes.reserveCapacity(4)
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
    }

    /// Owns the fields. They are behind a pointer rather than in a property so
    /// that reading them takes no runtime exclusivity check; `DecodedStack`
    /// writes only to storage that nothing else refers to.
    @usableFromInline final class Storage: @unchecked Sendable {
        @usableFromInline let fields: UnsafeMutablePointer<Fields>

        init(_ fields: Fields) {
            self.fields = .allocate(capacity: 1)
            self.fields.initialize(to: fields)
        }

        deinit {
            fields.deinitialize(count: 1)
            fields.deallocate()
        }

        /// What every new stack starts with. Never written to.
        static let empty = Storage(Fields())
    }

    /// The fields, for writing.
    @usableFromInline mutating func uniqueFields() -> UnsafeMutablePointer<Fields> {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(storage.fields.pointee) }
        return storage.fields
    }

    /// The fields, for a writer that clears them first: they may hold the last
    /// packet's layers or nothing.
    @inline(__always)
    mutating func reusableFields() -> UnsafeMutablePointer<Fields> {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(Fields()) }
        return storage.fields
    }

    private var lastIPVersion: UInt8 { storage.fields.pointee.lastIPVersion }
    private var resolvedIPv6Protocol: IPProtocol? { storage.fields.pointee.resolvedIPv6Protocol }

    @inlinable
    public var ethernet: Ethernet? {
        get { storage.fields.pointee.ethernet }
        _modify { yield &uniqueFields().pointee.ethernet }
    }
    @inlinable
    public var loopback: Loopback? {
        get { storage.fields.pointee.loopback }
        _modify { yield &uniqueFields().pointee.loopback }
    }
    /// Outermost 802.1Q / 802.1ad VLAN tag (non-boxing fast slot).
    @inlinable
    public var vlan: Dot1Q? {
        get { storage.fields.pointee.vlan }
        _modify { yield &uniqueFields().pointee.vlan }
    }
    /// Inner 802.1Q VLAN tag for Q-in-Q frames (non-boxing fast slot).
    /// Any third or deeper stacked VLAN tag is preserved in ``overflow``.
    @inlinable
    public var innerVLAN: Dot1Q? {
        get { storage.fields.pointee.innerVLAN }
        _modify { yield &uniqueFields().pointee.innerVLAN }
    }
    /// Linux cooked capture v1 (`DLT_LINUX_SLL`) fast slot.
    @inlinable
    public var linuxSLL: LinuxSLL? {
        get { storage.fields.pointee.linuxSLL }
        _modify { yield &uniqueFields().pointee.linuxSLL }
    }
    /// Linux cooked capture v2 (`DLT_LINUX_SLL2`) fast slot.
    @inlinable
    public var linuxSLL2: LinuxSLL2? {
        get { storage.fields.pointee.linuxSLL2 }
        _modify { yield &uniqueFields().pointee.linuxSLL2 }
    }
    /// Innermost IPv4 header (or the only IPv4 header for non-tunneled traffic).
    @inlinable
    public var ipv4: IPv4? {
        get { storage.fields.pointee.ipv4 }
        _modify { yield &uniqueFields().pointee.ipv4 }
    }
    /// Innermost IPv6 header (or the only IPv6 header for non-tunneled traffic).
    @inlinable
    public var ipv6: IPv6? {
        get { storage.fields.pointee.ipv6 }
        _modify { yield &uniqueFields().pointee.ipv6 }
    }
    /// Outermost tunnel IPv4 header when an encapsulated inner IP packet was
    /// decoded (GRE, VXLAN, Geneve, L2TP, GTPv1, IP-in-IP, 6in4, etc.).
    @inlinable
    public var outerIPv4: IPv4? {
        get { storage.fields.pointee.outerIPv4 }
        _modify { yield &uniqueFields().pointee.outerIPv4 }
    }
    /// Outermost tunnel IPv6 header when an encapsulated inner IP packet was
    /// decoded.
    @inlinable
    public var outerIPv6: IPv6? {
        get { storage.fields.pointee.outerIPv6 }
        _modify { yield &uniqueFields().pointee.outerIPv6 }
    }
    @inlinable
    public var arp: ARP? {
        get { storage.fields.pointee.arp }
        _modify { yield &uniqueFields().pointee.arp }
    }
    @inlinable
    public var tcp: TCP? {
        get { storage.fields.pointee.tcp }
        _modify { yield &uniqueFields().pointee.tcp }
    }
    @inlinable
    public var udp: UDP? {
        get { storage.fields.pointee.udp }
        _modify { yield &uniqueFields().pointee.udp }
    }
    @inlinable
    public var icmpv4: ICMPv4? {
        get { storage.fields.pointee.icmpv4 }
        _modify { yield &uniqueFields().pointee.icmpv4 }
    }
    @inlinable
    public var icmpv6: ICMPv6? {
        get { storage.fields.pointee.icmpv6 }
        _modify { yield &uniqueFields().pointee.icmpv6 }
    }
    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    @inlinable
    public var payload: Payload? {
        get { storage.fields.pointee.payload }
        _modify { yield &uniqueFields().pointee.payload }
    }
    /// A decode failure, if one stopped the chain.
    @inlinable
    public var decodeFailure: DecodeFailure? {
        get { storage.fields.pointee.decodeFailure }
        _modify { yield &uniqueFields().pointee.decodeFailure }
    }
    /// The layer type whose decoder failed, if a failure stopped the chain
    /// (``DecodeFailure/failedLayerType``).
    public var failedLayerType: LayerType? { decodeFailure?.failedLayerType }
    /// Layers decoded via the registry fallback (any type without a fast slot),
    /// in order — the only part of a decode that boxes.
    @inlinable
    public var overflow: [any Layer] {
        get { storage.fields.pointee.overflow }
        _modify { yield &uniqueFields().pointee.overflow }
    }
    /// The layer types decoded, outermost first. The backing array's capacity
    /// is reused across ``reset()`` calls.
    @inlinable
    public var layerTypes: [LayerType] { storage.fields.pointee.layerTypes }
    /// Capture metadata of the packet last decoded into this stack, when it
    /// was decoded from a ``CapturedPacket`` or ``BorrowedPacketView``;
    /// `nil` after ``reset()`` or a raw-bytes decode
    /// (``StackDecoder/decode(_:startingAt:into:)``).
    @inlinable
    public var captureInfo: CaptureInfo? { storage.fields.pointee.captureInfo }
    /// Link-layer type of the packet last decoded into this stack; `nil`
    /// under the same conditions as ``captureInfo``.
    @inlinable
    public var linkType: LinkType? { storage.fields.pointee.linkType }

    /// The capture time as exact nanoseconds since the Unix epoch, or `nil`
    /// without capture metadata.
    public var timestampNanoseconds: Int64? { captureInfo?.timestampNanoseconds }
    /// The capture time as a (lossy) `Date`, or `nil` without capture metadata.
    public var timestamp: Date? { captureInfo?.timestamp }

    public init() { storage = .empty }

    /// Clears every slot for reuse, keeping array capacity, and the capture
    /// metadata (``captureInfo``, ``linkType``).
    public mutating func reset() {
        let fields = reusableFields()
        fields.pointee.resetLayers()
        fields.pointee.clearCaptureMetadata()
    }

    /// The layer in a slot, where it is, or `nil` if there is none.
    ///
    /// Reading a slot as a property copies the layer, and takes a reference to
    /// each of its buffers. Where only a field or two are needed, this reads
    /// those alone. Whoever uses it keeps `storage` alive until it is done.
    @inline(__always)
    private func slot<L>(_ path: KeyPath<Fields, L?>) -> UnsafePointer<L>? {
        guard let slot = UnsafePointer(storage.fields).pointer(to: path), slot.pointee != nil else { return nil }
        // An optional keeps its value at its own address.
        return UnsafeRawPointer(slot).assumingMemoryBound(to: L.self)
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
        defer { withExtendedLifetime(storage) {} }
        if let tcp = slot(\.tcp) { return tcp.pointee.payload }
        if let udp = slot(\.udp) { return udp.pointee.payload }
        if let icmpv4 = slot(\.icmpv4) { return icmpv4.pointee.payload }
        if let icmpv6 = slot(\.icmpv6) { return icmpv6.pointee.payload }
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
        defer { withExtendedLifetime(storage) {} }
        guard let ethernet = slot(\.ethernet) else { return nil }
        return Flow(source: Endpoint(ethernet.pointee.source), destination: Endpoint(ethernet.pointee.destination))
    }

    /// The network-layer flow (source → destination IP), preferring the
    /// innermost IP layer when tunneled.
    public var networkFlow: Flow? {
        defer { withExtendedLifetime(storage) {} }
        if lastIPVersion == 6, let ipv6 = slot(\.ipv6) {
            return Flow(source: Endpoint(ipv6.pointee.sourceAddress), destination: Endpoint(ipv6.pointee.destinationAddress))
        }
        if let ipv4 = slot(\.ipv4) {
            return Flow(source: Endpoint(ipv4.pointee.sourceAddress), destination: Endpoint(ipv4.pointee.destinationAddress))
        }
        if let ipv6 = slot(\.ipv6) {
            return Flow(source: Endpoint(ipv6.pointee.sourceAddress), destination: Endpoint(ipv6.pointee.destinationAddress))
        }
        return nil
    }

    /// The transport-layer flow (source → destination port), for TCP, UDP,
    /// SCTP, or UDP-Lite (matching ``Packet/transportFlow``).
    public var transportFlow: Flow? {
        defer { withExtendedLifetime(storage) {} }
        if let tcp = slot(\.tcp) {
            return Flow(source: Endpoint(port: tcp.pointee.sourcePort), destination: Endpoint(port: tcp.pointee.destinationPort))
        }
        if let udp = slot(\.udp) {
            return Flow(source: Endpoint(port: udp.pointee.sourcePort), destination: Endpoint(port: udp.pointee.destinationPort))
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
        defer { withExtendedLifetime(storage) {} }
        var sourcePort: UInt16?
        var destinationPort: UInt16?
        if let tcp = slot(\.tcp) {
            sourcePort = tcp.pointee.sourcePort
            destinationPort = tcp.pointee.destinationPort
        } else if let udp = slot(\.udp) {
            sourcePort = udp.pointee.sourcePort
            destinationPort = udp.pointee.destinationPort
        } else if !storage.fields.pointee.overflow.isEmpty {
            for candidate in storage.fields.pointee.overflow.reversed() {
                if let sctp = cast(candidate, to: SCTP.self) {
                    sourcePort = sctp.sourcePort
                    destinationPort = sctp.destinationPort
                    break
                }
                if let udpLite = cast(candidate, to: UDPLite.self) {
                    sourcePort = udpLite.sourcePort
                    destinationPort = udpLite.destinationPort
                    break
                }
            }
        }
        let ipVer = storage.fields.pointee.lastIPVersion
        if ipVer == 4, let ipv4 = slot(\.ipv4) {
            return ConnectionKey(
                ipv4Source: ipv4.pointee.sourceAddress.rawValue,
                ipv4Destination: ipv4.pointee.destinationAddress.rawValue,
                sourcePort: sourcePort, destinationPort: destinationPort,
                proto: ipv4.pointee.proto)
        }
        if ipVer == 6, let ipv6 = slot(\.ipv6) {
            return ConnectionKey(
                ipv6Source: ipv6.pointee.sourceAddress,
                ipv6Destination: ipv6.pointee.destinationAddress,
                sourcePort: sourcePort, destinationPort: destinationPort,
                proto: storage.fields.pointee.resolvedIPv6Protocol ?? ipv6.pointee.nextHeader)
        }
        if let ipv4 = slot(\.ipv4) {
            return ConnectionKey(
                ipv4Source: ipv4.pointee.sourceAddress.rawValue,
                ipv4Destination: ipv4.pointee.destinationAddress.rawValue,
                sourcePort: sourcePort, destinationPort: destinationPort,
                proto: ipv4.pointee.proto)
        }
        if let ipv6 = slot(\.ipv6) {
            return ConnectionKey(
                ipv6Source: ipv6.pointee.sourceAddress,
                ipv6Destination: ipv6.pointee.destinationAddress,
                sourcePort: sourcePort, destinationPort: destinationPort,
                proto: storage.fields.pointee.resolvedIPv6Protocol ?? ipv6.pointee.nextHeader)
        }
        return nil
    }

    /// Fast, zero-copy pre-check for ``IPDefragmenter``: returns `false` when
    /// the stack definitely holds neither an IPv4 fragment nor an IPv6 fragment.
    package var mayHaveFragment: Bool {
        defer { withExtendedLifetime(storage) {} }
        if let ipv4 = slot(\.ipv4), ipv4.pointee.isFragment { return true }
        if let outer = slot(\.outerIPv4), outer.pointee.isFragment { return true }
        if !storage.fields.pointee.overflow.isEmpty, slot(\.ipv6) != nil || slot(\.outerIPv6) != nil {
            return true
        }
        return false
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
        defer { withExtendedLifetime(storage) {} }
        if let outerIPv4 = slot(\.outerIPv4), outerIPv4.pointee.isFragment { return nil }
        let ipVer = storage.fields.pointee.lastIPVersion
        if ipVer != 6, let ipv4 = slot(\.ipv4) {
            if ipv4.pointee.isFragment { return nil }
            let source = ipv4.pointee.sourceAddress
            let destination = ipv4.pointee.destinationAddress
            if let tcp = slot(\.tcp) { return tcp.pointee.isChecksumValid(source: source, destination: destination) }
            if let udp = slot(\.udp) { return udp.pointee.isChecksumValid(source: source, destination: destination) }
            if let icmpv4 = slot(\.icmpv4) { return icmpv4.pointee.isChecksumValid }
            if !storage.fields.pointee.overflow.isEmpty {
                for candidate in storage.fields.pointee.overflow.reversed() {
                    if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
                    if let udpLite = cast(candidate, to: UDPLite.self) {
                        return udpLite.isChecksumValid(source: source, destination: destination)
                    }
                    if let vrrp = cast(candidate, to: VRRP.self) {
                        return vrrp.isChecksumAcceptable(source: source, destination: destination)
                    }
                }
            }
            return nil
        }
        if let ipv4 = slot(\.ipv4), ipv4.pointee.isFragment { return nil }
        if let ipv6 = slot(\.ipv6) {
            let source = ipv6.pointee.sourceAddress
            let destination =
                storage.fields.pointee.overflow.isEmpty
                ? ipv6.pointee.destinationAddress
                : finalDestination(ipv6.pointee.destinationAddress)
            if let tcp = slot(\.tcp) { return tcp.pointee.isChecksumValid(source: source, destination: destination) }
            if let udp = slot(\.udp) { return udp.pointee.isChecksumValid(source: source, destination: destination) }
            if let icmpv6 = slot(\.icmpv6) { return icmpv6.pointee.isChecksumValid(source: source, destination: destination) }
            if let icmpv4 = slot(\.icmpv4) { return icmpv4.pointee.isChecksumValid }
            if !storage.fields.pointee.overflow.isEmpty {
                for candidate in storage.fields.pointee.overflow.reversed() {
                    if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
                    if let udpLite = cast(candidate, to: UDPLite.self) {
                        return udpLite.isChecksumValid(source: source, destination: destination)
                    }
                    if let vrrp = cast(candidate, to: VRRP.self) {
                        return vrrp.isChecksumValid(source: source, destination: destination)
                    }
                }
            }
            return nil
        }
        if let icmpv4 = slot(\.icmpv4) { return icmpv4.pointee.isChecksumValid }
        if !storage.fields.pointee.overflow.isEmpty {
            for candidate in storage.fields.pointee.overflow.reversed() {
                if let sctp = cast(candidate, to: SCTP.self) { return sctp.isChecksumValid }
            }
        }
        return nil
    }

    /// The destination that transport checksums inside the innermost IPv6
    /// header cover (``IPv6Routing/finalDestination``), given the header's own.
    private func finalDestination(_ destination: IPv6Address) -> IPv6Address {
        guard !overflow.isEmpty, let start = layerTypes.lastIndex(of: .ipv6) else {
            return destination
        }
        // Routing headers of an outer IPv6 packet are in `overflow` too.
        var headers = layerTypes[start...].filter { $0 == .ipv6Routing }.count
        for candidate in overflow.reversed() where headers > 0 {
            guard let routing = cast(candidate, to: IPv6Routing.self) else { continue }
            if let final = routing.finalDestination { return final }
            headers -= 1
        }
        return destination
    }

    /// Whether the IPv4 header checksum is correct, or `nil` without an IPv4
    /// layer.
    public var isNetworkChecksumValid: Bool? {
        defer { withExtendedLifetime(storage) {} }
        return slot(\.ipv4)?.pointee.isChecksumValid
    }

    /// What tracking a TCP connection needs of a packet.
    package struct TCPSegment {
        package let source: (high: UInt64, low: UInt64)
        package let destination: (high: UInt64, low: UInt64)
        package let isIPv6: Bool
        package let sourcePort: UInt16
        package let destinationPort: UInt16
        package let sequenceNumber: UInt32
        package let flags: TCPFlags
        package let payload: Data
        /// How many bytes at the end of the payload the capture cut off.
        /// Looked up only for a FIN.
        package let uncaptured: Int
    }

    /// The TCP segment in the innermost IP header, if there is one. An IPv4
    /// address is the low half of `low`.
    package var tcpSegment: TCPSegment? {
        defer { withExtendedLifetime(storage) {} }
        guard let tcp = slot(\.tcp) else { return nil }
        let isFinal = tcp.pointee.flags.contains(.fin)
        if let ip = slot(\.ipv4) {
            return TCPSegment(
                source: (0, UInt64(ip.pointee.sourceAddress.rawValue)),
                destination: (0, UInt64(ip.pointee.destinationAddress.rawValue)), isIPv6: false,
                sourcePort: tcp.pointee.sourcePort, destinationPort: tcp.pointee.destinationPort,
                sequenceNumber: tcp.pointee.sequenceNumber, flags: tcp.pointee.flags, payload: tcp.pointee.payload,
                uncaptured: isFinal ? ip.pointee.uncapturedBytes : 0)
        }
        if let ip = slot(\.ipv6) {
            let (source, destination) = (ip.pointee.sourceAddress, ip.pointee.destinationAddress)
            return TCPSegment(
                source: (source.high, source.low), destination: (destination.high, destination.low), isIPv6: true,
                sourcePort: tcp.pointee.sourcePort, destinationPort: tcp.pointee.destinationPort,
                sequenceNumber: tcp.pointee.sequenceNumber, flags: tcp.pointee.flags, payload: tcp.pointee.payload,
                uncaptured: isFinal ? ip.pointee.uncapturedBytes : 0)
        }
        return nil
    }
}

extension DecodedStack: CustomReflectable {
    /// Shows the slots, not the storage they are in.
    public var customMirror: Mirror {
        Mirror(self, children: Mirror(reflecting: storage.fields.pointee).children, displayStyle: .struct)
    }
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
        let fields = stack.reusableFields()
        decode(captured.data, linkType: captured.linkType, into: &fields.pointee)
        fields.pointee.setCaptureMetadata(captured.info, linkType: captured.linkType)
    }

    private func decode(_ data: Data, linkType: LinkType, into stack: inout DecodedStack.Fields) {
        if let first = registry.initialLayerType(for: linkType) {
            decodeLayers(data, startingAt: first, into: &stack)
        } else {
            stack.resetLayers()
            if !data.isEmpty {
                stack.payload = Payload(data)
                stack.record(.payload)
            }
        }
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
        let fields = stack.reusableFields()
        let linkType = view.linkType
        view.withNoCopyData { data in decode(data, linkType: linkType, into: &fields.pointee) }
        fields.pointee.setCaptureMetadata(view.info, linkType: linkType)
    }

    /// Decodes `data` starting from `first` into `stack`. Clears `stack`
    /// first, including its capture metadata (bare bytes carry none).
    public func decode(_ data: Data, startingAt first: LayerType, into stack: inout DecodedStack) {
        let fields = stack.reusableFields()
        fields.pointee.clearCaptureMetadata()
        decodeLayers(data, startingAt: first, into: &fields.pointee)
    }

    /// The decode loop: clears the layer slots (not the capture metadata)
    /// and decodes `data` from `first`.
    @inline(__always)
    private func decodeLayers(
        _ data: Data, startingAt first: LayerType, into stack: inout DecodedStack.Fields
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
    private func step(_ type: LayerType, _ data: Data, into stack: inout DecodedStack.Fields) throws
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
    private func place(_ layer: any Layer, type: LayerType, into stack: inout DecodedStack.Fields) {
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

extension StackDecoder {
    /// Decode once, then inspect the same slots for checksums and flow identity.
    /// Preserve the general path for nested stacks, fragments and extensions.
    package func monitor(_ packet: CapturedPacket, into stack: inout DecodedStack)
        -> (key: ConnectionKey?, network: Bool?, transport: Bool?)
    {
        decode(packet, into: &stack)
        return stack.monitorFacts()
    }
}

extension DecodedStack {
    fileprivate func monitorFacts() -> (ConnectionKey?, Bool?, Bool?) {
        defer { withExtendedLifetime(storage) {} }
        if let ip = slot(\.ipv4), slot(\.outerIPv4) == nil, slot(\.outerIPv6) == nil,
           !ip.pointee.isFragment {
            let src = ip.pointee.sourceAddress, dst = ip.pointee.destinationAddress
            let sp: UInt16, dp: UInt16, valid: Bool
            if let tcp = slot(\.tcp) {
                sp = tcp.pointee.sourcePort
                dp = tcp.pointee.destinationPort
                valid = tcp.pointee.isChecksumValid(source: src, destination: dst)
            } else if let udp = slot(\.udp) {
                sp = udp.pointee.sourcePort
                dp = udp.pointee.destinationPort
                valid = udp.pointee.isChecksumValid(source: src, destination: dst)
            } else {
                return (connectionKey, isNetworkChecksumValid, isTransportChecksumValid)
            }
            let key = ConnectionKey(ipv4Source: src.rawValue, ipv4Destination: dst.rawValue,
                sourcePort: sp, destinationPort: dp, proto: ip.pointee.proto)
            return (key, ip.pointee.isChecksumValid, valid)
        }
        return (connectionKey, isNetworkChecksumValid, isTransportChecksumValid)
    }
}
