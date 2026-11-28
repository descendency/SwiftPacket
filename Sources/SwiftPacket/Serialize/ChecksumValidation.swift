import Foundation

// Verifying a checksum is the same one's-complement sum used to compute it:
// summing a header that already contains its correct checksum yields zero
// (RFC 1071). These accessors let a consumer flag corrupt IPv4 headers and
// TCP/UDP segments — the "bad checksum" weirds a monitor reports.

extension IPv4 {
    /// Whether the header checksum is correct.
    ///
    /// Self-contained: the IPv4 checksum covers only the header, so no
    /// pseudo-header (and thus no enclosing context) is needed.
    public var isChecksumValid: Bool {
        internetChecksum(layerContents) == 0
    }
}

extension TCP {
    /// Whether the segment checksum is correct, given the IPv4 addresses of the
    /// enclosing network layer (needed for the pseudo-header).
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        verifyChecksum(source: source.dataBytes, destination: destination.dataBytes, isIPv6: false)
    }

    /// Whether the segment checksum is correct, given the IPv6 addresses of the
    /// enclosing network layer.
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        verifyChecksum(source: source.dataBytes, destination: destination.dataBytes, isIPv6: true)
    }

    private func verifyChecksum(source: Data, destination: Data, isIPv6: Bool) -> Bool {
        var segment = layerContents
        segment.append(payload)
        let pseudo = PseudoHeaderSource(source: source, destination: destination, isIPv6: isIPv6)
        let buffer = pseudoHeaderBytes(pseudo, protocolNumber: 6, transportLength: segment.count)
            + segment
        return internetChecksum(buffer) == 0
    }
}

extension UDP {
    /// Whether the datagram checksum is correct, given the enclosing IPv4
    /// addresses.
    ///
    /// A zero checksum means "not computed" for UDP over IPv4 (RFC 768), so it
    /// is treated as valid. Over IPv6 the checksum is mandatory, so use the
    /// IPv6 overload, which rejects zero.
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        if checksum == 0 { return true }  // UDP/IPv4: 0 == "no checksum"
        return verifyChecksum(source: source.dataBytes, destination: destination.dataBytes, isIPv6: false)
    }

    /// Whether the datagram checksum is correct, given the enclosing IPv6
    /// addresses. Per RFC 8200 §8.1, a zero checksum is invalid over IPv6.
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        if checksum == 0 { return false }
        return verifyChecksum(source: source.dataBytes, destination: destination.dataBytes, isIPv6: true)
    }

    private func verifyChecksum(source: Data, destination: Data, isIPv6: Bool) -> Bool {
        var segment = layerContents
        segment.append(payload)
        let pseudo = PseudoHeaderSource(source: source, destination: destination, isIPv6: isIPv6)
        let buffer = pseudoHeaderBytes(pseudo, protocolNumber: 17, transportLength: segment.count)
            + segment
        return internetChecksum(buffer) == 0
    }
}

extension ICMPv4 {
    /// Whether the ICMPv4 message checksum is correct (RFC 792: covers header
    /// plus payload, with no pseudo-header).
    public var isChecksumValid: Bool {
        var message = layerContents
        message.append(payload)
        return internetChecksum(message) == 0
    }
}

extension ICMPv6 {
    /// Whether the ICMPv6 message checksum is correct (RFC 4443 §2.3: covers
    /// the IPv6 pseudo-header with next-header 58 plus the ICMPv6 message).
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        var message = layerContents
        message.append(payload)
        let pseudo = PseudoHeaderSource(
            source: source.dataBytes, destination: destination.dataBytes, isIPv6: true)
        let buffer = pseudoHeaderBytes(pseudo, protocolNumber: 58, transportLength: message.count)
            + message
        return internetChecksum(buffer) == 0
    }
}

extension Packet {
    /// Whether the IPv4 header checksum is correct, or `nil` if the packet has
    /// no IPv4 layer.
    public var isNetworkChecksumValid: Bool? {
        layer(IPv4.self)?.isChecksumValid
    }

    /// Whether the transport checksum (TCP, UDP, ICMPv4, or ICMPv6) is correct,
    /// pairing each transport layer with its immediately enclosing IP layer
    /// (so tunneled packets verify against the right header); `nil` if there
    /// is no checksummed transport over a recognized IP layer.
    public var isTransportChecksumValid: Bool? {
        var enclosingV4: IPv4?
        var enclosingV6: IPv6?
        var result: Bool?

        for layer in layers {
            if let v4 = layer as? IPv4 {
                enclosingV4 = v4
                enclosingV6 = nil
            } else if let v6 = layer as? IPv6 {
                enclosingV6 = v6
                enclosingV4 = nil
            } else if let tcp = layer as? TCP {
                if let v4 = enclosingV4 {
                    result = tcp.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = tcp.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let udp = layer as? UDP {
                if let v4 = enclosingV4 {
                    result = udp.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = udp.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let icmpv4 = layer as? ICMPv4 {
                result = icmpv4.isChecksumValid
            } else if let icmpv6 = layer as? ICMPv6, let v6 = enclosingV6 {
                result = icmpv6.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
            }
        }
        return result
    }
}
