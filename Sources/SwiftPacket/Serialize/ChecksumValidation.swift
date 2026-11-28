import Foundation

// Verifying a checksum is the same one's-complement sum used to compute it:
// summing a header that already contains its correct checksum yields zero
// (RFC 1071). These accessors stream over header, pseudo-header, and payload
// slices without allocating temporary buffers, so high-throughput monitors
// can validate checksums on every packet at minimal cost.

/// Zero-allocation streaming RFC 1071 Internet checksum accumulator.
struct InternetChecksumAccumulator {
    private var sum: UInt32 = 0
    private var pendingByte: UInt8 = 0
    private var hasPendingByte = false

    mutating func update(uint16 value: UInt16) {
        if hasPendingByte {
            sum &+= UInt32(pendingByte) << 8 | UInt32(value >> 8)
            pendingByte = UInt8(value & 0xFF)
        } else {
            sum &+= UInt32(value)
        }
    }

    mutating func update(_ data: Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            update(base, count: raw.count)
        }
    }

    mutating func update(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return }
            update(base, count: buf.count)
        }
    }

    mutating func update(_ ptr: UnsafePointer<UInt8>, count: Int) {
        guard count > 0 else { return }
        var index = 0
        if hasPendingByte {
            sum &+= UInt32(pendingByte) << 8 | UInt32(ptr[0])
            hasPendingByte = false
            index = 1
        }
        while index + 1 < count {
            sum &+= UInt32(ptr[index]) << 8 | UInt32(ptr[index + 1])
            index += 2
        }
        if index < count {
            pendingByte = ptr[index]
            hasPendingByte = true
        }
    }

    mutating func updateIPv4PseudoHeader(
        source: IPv4Address, destination: IPv4Address, protocolNumber: UInt8, transportLength: Int
    ) {
        update(uint16: UInt16(source.rawValue >> 16))
        update(uint16: UInt16(source.rawValue & 0xFFFF))
        update(uint16: UInt16(destination.rawValue >> 16))
        update(uint16: UInt16(destination.rawValue & 0xFFFF))
        update(uint16: UInt16(protocolNumber))
        update(uint16: UInt16(truncatingIfNeeded: transportLength))
    }

    mutating func updateIPv6PseudoHeader(
        source: IPv6Address, destination: IPv6Address, protocolNumber: UInt8, transportLength: Int
    ) {
        update(source.bytes)
        update(destination.bytes)
        let len = UInt32(truncatingIfNeeded: transportLength)
        update(uint16: UInt16(len >> 16))
        update(uint16: UInt16(len & 0xFFFF))
        update(uint16: UInt16(protocolNumber))
    }

    func finalize() -> UInt16 {
        var total = sum
        if hasPendingByte {
            total &+= UInt32(pendingByte) << 8
        }
        while total > 0xFFFF {
            total = (total & 0xFFFF) + (total >> 16)
        }
        return ~UInt16(truncatingIfNeeded: total)
    }
}

extension IPv4 {
    /// Whether the header checksum is correct.
    ///
    /// Self-contained: the IPv4 checksum covers only the header, so no
    /// pseudo-header (and thus no enclosing context) is needed.
    public var isChecksumValid: Bool {
        var acc = InternetChecksumAccumulator()
        acc.update(layerContents)
        return acc.finalize() == 0
    }
}

extension TCP {
    /// Whether the segment checksum is correct, given the IPv4 addresses of the
    /// enclosing network layer (needed for the pseudo-header).
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        var acc = InternetChecksumAccumulator()
        acc.updateIPv4PseudoHeader(
            source: source, destination: destination, protocolNumber: 6,
            transportLength: layerContents.count + payload.count)
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
    }

    /// Whether the segment checksum is correct, given the IPv6 addresses of the
    /// enclosing network layer.
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        var acc = InternetChecksumAccumulator()
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 6,
            transportLength: layerContents.count + payload.count)
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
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
        var acc = InternetChecksumAccumulator()
        acc.updateIPv4PseudoHeader(
            source: source, destination: destination, protocolNumber: 17,
            transportLength: layerContents.count + payload.count)
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
    }

    /// Whether the datagram checksum is correct, given the enclosing IPv6
    /// addresses. Per RFC 8200 §8.1, a zero checksum is invalid over IPv6.
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        if checksum == 0 { return false }
        var acc = InternetChecksumAccumulator()
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 17,
            transportLength: layerContents.count + payload.count)
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
    }
}

extension UDPLite {
    /// Whether the UDP-Lite partial-coverage checksum is correct over IPv4 (RFC 3828).
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        let total = layerContents.count + payload.count
        guard checksum != 0, checksumCoverage == 0 || (checksumCoverage >= 8 && checksumCoverage <= total)
        else { return false }
        let covered = checksumCoverage == 0 ? total : checksumCoverage
        var acc = InternetChecksumAccumulator()
        acc.updateIPv4PseudoHeader(
            source: source, destination: destination, protocolNumber: 136, transportLength: total)
        let headerTake = min(layerContents.count, covered)
        acc.update(layerContents.prefix(headerTake))
        if covered > headerTake {
            acc.update(payload.prefix(covered - headerTake))
        }
        return acc.finalize() == 0
    }

    /// Whether the UDP-Lite partial-coverage checksum is correct over IPv6 (RFC 3828).
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        let total = layerContents.count + payload.count
        guard checksum != 0, checksumCoverage == 0 || (checksumCoverage >= 8 && checksumCoverage <= total)
        else { return false }
        let covered = checksumCoverage == 0 ? total : checksumCoverage
        var acc = InternetChecksumAccumulator()
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 136, transportLength: total)
        let headerTake = min(layerContents.count, covered)
        acc.update(layerContents.prefix(headerTake))
        if covered > headerTake {
            acc.update(payload.prefix(covered - headerTake))
        }
        return acc.finalize() == 0
    }
}

extension ICMPv4 {
    /// Whether the ICMPv4 message checksum is correct (RFC 792: covers header
    /// plus payload, with no pseudo-header).
    public var isChecksumValid: Bool {
        var acc = InternetChecksumAccumulator()
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
    }
}

extension ICMPv6 {
    /// Whether the ICMPv6 message checksum is correct (RFC 4443 §2.3: covers
    /// the IPv6 pseudo-header with next-header 58 plus the ICMPv6 message).
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        var acc = InternetChecksumAccumulator()
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 58,
            transportLength: layerContents.count + payload.count)
        acc.update(layerContents)
        acc.update(payload)
        return acc.finalize() == 0
    }
}

extension Packet {
    /// Whether the IPv4 header checksum is correct, or `nil` if the packet has
    /// no IPv4 layer.
    public var isNetworkChecksumValid: Bool? {
        layer(IPv4.self)?.isChecksumValid
    }

    /// Whether the transport checksum (TCP, UDP, UDP-Lite, ICMPv4, ICMPv6, or
    /// SCTP CRC-32C) is correct, pairing each transport layer with its
    /// immediately enclosing IP layer (so tunneled packets verify against the
    /// right header); `nil` if there is no checksummed transport over a
    /// recognized IP layer.
    public var isTransportChecksumValid: Bool? {
        var enclosingV4: IPv4?
        var enclosingV6: IPv6?
        var result: Bool?

        for layer in layers {
            if let v4 = layer as? IPv4 {
                enclosingV4 = v4
                enclosingV6 = nil
                result = nil
            } else if let v6 = layer as? IPv6 {
                enclosingV6 = v6
                enclosingV4 = nil
                result = nil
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
            } else if let udpLite = layer as? UDPLite {
                if let v4 = enclosingV4 {
                    result = udpLite.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = udpLite.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let icmpv4 = layer as? ICMPv4 {
                result = icmpv4.isChecksumValid
            } else if let icmpv6 = layer as? ICMPv6, let v6 = enclosingV6 {
                result = icmpv6.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
            } else if let sctp = layer as? SCTP {
                result = sctp.isChecksumValid
            }
        }
        return result
    }
}
