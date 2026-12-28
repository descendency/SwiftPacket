import Foundation

// Verifying a checksum is the same one's-complement sum used to compute it:
// summing a header that already contains its correct checksum yields zero
// (RFC 1071). These accessors stream over header, pseudo-header, and payload
// slices without allocating temporary buffers, so high-throughput monitors
// can validate checksums on every packet at minimal cost.

/// Zero-allocation streaming RFC 1071 Internet checksum accumulator.
///
/// The one's-complement sum of 16-bit words doesn't depend on which 16-bit
/// lane of a wider word each one sits in, so bytes are summed eight at a time
/// as big-endian `UInt64` lanes with end-around carry, then folded to 16 bits
/// in ``finalize()``. A 64-bit accumulator with end-around carry also cannot
/// overflow, however long the input (a 32-bit sum of 16-bit words silently
/// wrapped past ~128 KiB, e.g. TSO/GRO-coalesced segments or jumbograms).
///
/// Input split across `update` calls at odd offsets is handled by carrying
/// the pending byte, so callers can stream header, pseudo-header and payload
/// separately.
struct InternetChecksumAccumulator {
    private var sum: UInt64 = 0
    private var pendingByte: UInt8 = 0
    private var hasPendingByte = false

    /// One's-complement add: wraps the carry back into bit 0.
    @inline(__always)
    private mutating func add(_ value: UInt64) {
        let (partial, overflow) = sum.addingReportingOverflow(value)
        sum = partial &+ (overflow ? 1 : 0)
    }

    mutating func update(uint16 value: UInt16) {
        if hasPendingByte {
            add(UInt64(pendingByte) << 8 | UInt64(value >> 8))
            pendingByte = UInt8(value & 0xFF)
        } else {
            add(UInt64(value))
        }
    }

    /// Adds eight bytes in network order (e.g. half of an IPv6 address).
    mutating func update(uint64 value: UInt64) {
        if hasPendingByte {
            withUnsafeBytes(of: value.bigEndian) { raw in
                update(raw.baseAddress!.assumingMemoryBound(to: UInt8.self), count: 8)
            }
        } else {
            add(value)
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

    mutating func update(_ raw: UnsafeRawBufferPointer) {
        guard let base = raw.baseAddress, raw.count > 0 else { return }
        update(base.assumingMemoryBound(to: UInt8.self), count: raw.count)
    }

    mutating func update(_ ptr: UnsafePointer<UInt8>, count: Int) {
        guard count > 0 else { return }
        var index = 0
        if hasPendingByte {
            add(UInt64(pendingByte) << 8 | UInt64(ptr[0]))
            hasPendingByte = false
            index = 1
        }
        let raw = UnsafeRawPointer(ptr)
        // Four independent accumulators per 32-byte stride hide the carry
        // chain latency; they're combined (with end-around carry) after.
        if count - index >= 32 {
            var a: UInt64 = 0, b: UInt64 = 0, c: UInt64 = 0, d: UInt64 = 0
            var ca: UInt64 = 0, cb: UInt64 = 0, cc: UInt64 = 0, cd: UInt64 = 0
            while index + 32 <= count {
                let (ra, oa) = a.addingReportingOverflow(
                    UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: index, as: UInt64.self)))
                let (rb, ob) = b.addingReportingOverflow(
                    UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: index + 8, as: UInt64.self)))
                let (rc, oc) = c.addingReportingOverflow(
                    UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: index + 16, as: UInt64.self)))
                let (rd, od) = d.addingReportingOverflow(
                    UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: index + 24, as: UInt64.self)))
                a = ra; b = rb; c = rc; d = rd
                ca &+= oa ? 1 : 0; cb &+= ob ? 1 : 0; cc &+= oc ? 1 : 0; cd &+= od ? 1 : 0
                index += 32
            }
            add(a); add(b); add(c); add(d)
            add(ca &+ cb &+ cc &+ cd)
        }
        while index + 8 <= count {
            add(UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: index, as: UInt64.self)))
            index += 8
        }
        while index + 1 < count {
            add(UInt64(ptr[index]) << 8 | UInt64(ptr[index + 1]))
            index += 2
        }
        if index < count {
            pendingByte = ptr[index]
            hasPendingByte = true
        }
    }

    @inline(__always)
    mutating func updateIPv4PseudoHeader(
        source: IPv4Address, destination: IPv4Address, protocolNumber: UInt8, transportLength: Int
    ) {
        if _fastPath(!hasPendingByte) {
            add(UInt64(source.rawValue) &+ UInt64(destination.rawValue)
                &+ UInt64(protocolNumber) &+ UInt64(UInt16(truncatingIfNeeded: transportLength)))
            return
        }
        update(uint16: UInt16(source.rawValue >> 16))
        update(uint16: UInt16(source.rawValue & 0xFFFF))
        update(uint16: UInt16(destination.rawValue >> 16))
        update(uint16: UInt16(destination.rawValue & 0xFFFF))
        update(uint16: UInt16(protocolNumber))
        update(uint16: UInt16(truncatingIfNeeded: transportLength))
    }

    @inline(__always)
    mutating func updateIPv6PseudoHeader(
        source: IPv6Address, destination: IPv6Address, protocolNumber: UInt8, transportLength: Int
    ) {
        let len = UInt32(truncatingIfNeeded: transportLength)
        if _fastPath(!hasPendingByte) {
            add(source.high)
            add(source.low)
            add(destination.high)
            add(destination.low)
            add(UInt64(len) &+ UInt64(protocolNumber))
            return
        }
        // Address halves directly: no `bytes` array allocation per call.
        update(uint64: source.high)
        update(uint64: source.low)
        update(uint64: destination.high)
        update(uint64: destination.low)
        update(uint16: UInt16(len >> 16))
        update(uint16: UInt16(len & 0xFFFF))
        update(uint16: UInt16(protocolNumber))
    }

    func finalize() -> UInt16 {
        var total = sum
        if hasPendingByte {
            let (partial, overflow) = total.addingReportingOverflow(UInt64(pendingByte) << 8)
            total = partial &+ (overflow ? 1 : 0)
        }
        // Fold 64 → 16 bits with end-around carry.
        while total > 0xFFFF {
            total = (total & 0xFFFF) &+ (total >> 16)
        }
        return ~UInt16(truncatingIfNeeded: total)
    }
}

// The checks of the common headers are inlined into `DecodedStack`, where they
// read the two buffers they need out of the stack instead of copying the layer.

extension IPv4 {
    /// Whether the header checksum is correct.
    ///
    /// Self-contained: the IPv4 checksum covers only the header, so no
    /// pseudo-header (and thus no enclosing context) is needed.
    @inline(__always)
    public var isChecksumValid: Bool {
        guard !decodedBytes.isEmpty else { return false }
        return decodedBytes.withUnsafeBytes { raw in
            let count = min(max(headerLength, 0), raw.count)
            guard count > 0, let base = raw.baseAddress else { return false }
            if _fastPath(count == 20) {
                let w0 = UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 0, as: UInt64.self))
                let w1 = UInt64(bigEndian: base.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
                let w2 = UInt64(UInt32(bigEndian: base.loadUnaligned(fromByteOffset: 16, as: UInt32.self)))
                let (s0, o0) = w0.addingReportingOverflow(w1)
                let (s1, o1) = s0.addingReportingOverflow(w2 &+ (o0 ? 1 : 0))
                var total = s1 &+ (o1 ? 1 : 0)
                while total > 0xFFFF {
                    total = (total & 0xFFFF) &+ (total >> 16)
                }
                return UInt16(truncatingIfNeeded: total) == 0xFFFF
            }
            var acc = InternetChecksumAccumulator()
            acc.update(base.assumingMemoryBound(to: UInt8.self), count: count)
            return acc.finalize() == 0
        }
    }
}

extension TCP {
    /// Whether the segment checksum is correct, given the IPv4 addresses of the
    /// enclosing network layer (needed for the pseudo-header).
    @inline(__always)
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        var acc = InternetChecksumAccumulator()
        if _fastPath(!decodedBytes.isEmpty && decodedBytes.count == headerLength + payload.count) {
            acc.updateIPv4PseudoHeader(
                source: source, destination: destination, protocolNumber: 6,
                transportLength: decodedBytes.count)
            acc.update(decodedBytes)
            return acc.finalize() == 0
        }
        let header = layerContents
        acc.updateIPv4PseudoHeader(
            source: source, destination: destination, protocolNumber: 6,
            transportLength: header.count + payload.count)
        acc.update(header)
        acc.update(payload)
        return acc.finalize() == 0
    }

    /// Whether the segment checksum is correct, given the IPv6 addresses of the
    /// enclosing network layer.
    @inline(__always)
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        var acc = InternetChecksumAccumulator()
        if _fastPath(!decodedBytes.isEmpty && decodedBytes.count == headerLength + payload.count) {
            acc.updateIPv6PseudoHeader(
                source: source, destination: destination, protocolNumber: 6,
                transportLength: decodedBytes.count)
            acc.update(decodedBytes)
            return acc.finalize() == 0
        }
        let header = layerContents
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 6,
            transportLength: header.count + payload.count)
        acc.update(header)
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
    @inline(__always)
    public func isChecksumValid(source: IPv4Address, destination: IPv4Address) -> Bool {
        if checksum == 0 { return true }  // UDP/IPv4: 0 == "no checksum"
        var acc = InternetChecksumAccumulator()
        let total = 8 + payload.count
        if _fastPath(!decodedBytes.isEmpty && total <= decodedBytes.count) {
            acc.updateIPv4PseudoHeader(
                source: source, destination: destination, protocolNumber: 17,
                transportLength: total)
            decodedBytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                acc.update(base.assumingMemoryBound(to: UInt8.self), count: total)
            }
            return acc.finalize() == 0
        }
        let header = layerContents
        acc.updateIPv4PseudoHeader(
            source: source, destination: destination, protocolNumber: 17,
            transportLength: header.count + payload.count)
        acc.update(header)
        acc.update(payload)
        return acc.finalize() == 0
    }

    /// Whether the datagram checksum is correct, given the enclosing IPv6
    /// addresses. Per RFC 8200 §8.1, a zero checksum is invalid over IPv6.
    @inline(__always)
    public func isChecksumValid(source: IPv6Address, destination: IPv6Address) -> Bool {
        if checksum == 0 { return false }
        var acc = InternetChecksumAccumulator()
        let total = 8 + payload.count
        if _fastPath(!decodedBytes.isEmpty && total <= decodedBytes.count) {
            acc.updateIPv6PseudoHeader(
                source: source, destination: destination, protocolNumber: 17,
                transportLength: total)
            decodedBytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                acc.update(base.assumingMemoryBound(to: UInt8.self), count: total)
            }
            return acc.finalize() == 0
        }
        let header = layerContents
        acc.updateIPv6PseudoHeader(
            source: source, destination: destination, protocolNumber: 17,
            transportLength: header.count + payload.count)
        acc.update(header)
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
    @inline(__always)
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
    @inline(__always)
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

    /// Whether the transport checksum (TCP, UDP, UDP-Lite, ICMPv4, ICMPv6,
    /// VRRP, or SCTP CRC-32C) is correct, pairing each transport layer with its
    /// immediately enclosing IP layer (so tunneled packets verify against the
    /// right header); `nil` if there is no checksummed transport over a
    /// recognized IP layer. Also `nil` for an IPv4 fragment: the checksum
    /// covers the whole datagram, so reassemble it first.
    ///
    /// VRRP version 3 over IPv4 counts as valid under either the RFC 9568 rule
    /// (no pseudo-header) or the older reading some implementations still send
    /// (an IPv4 pseudo-header); see
    /// ``VRRP/isChecksumValidWithIPv4PseudoHeader(source:destination:)``.
    public var isTransportChecksumValid: Bool? {
        var enclosingV4: IPv4?
        var enclosingV6: (sourceAddress: IPv6Address, destinationAddress: IPv6Address)?
        var result: Bool?

        for layer in layers {
            let type = type(of: layer)
            if let v4 = cast(layer, of: type, to: IPv4.self) {
                if v4.isFragment { return nil }
                enclosingV4 = v4
                enclosingV6 = nil
                result = nil
            } else if let v6 = cast(layer, of: type, to: IPv6.self) {
                enclosingV6 = (v6.sourceAddress, v6.destinationAddress)
                enclosingV4 = nil
                result = nil
            } else if let tcp = cast(layer, of: type, to: TCP.self) {
                if let v4 = enclosingV4 {
                    result = tcp.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = tcp.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let udp = cast(layer, of: type, to: UDP.self) {
                if let v4 = enclosingV4 {
                    result = udp.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = udp.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let udpLite = cast(layer, of: type, to: UDPLite.self) {
                if let v4 = enclosingV4 {
                    result = udpLite.isChecksumValid(source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = udpLite.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if let icmpv4 = cast(layer, of: type, to: ICMPv4.self) {
                result = icmpv4.isChecksumValid
            } else if let icmpv6 = cast(layer, of: type, to: ICMPv6.self), let v6 = enclosingV6 {
                result = icmpv6.isChecksumValid(source: v6.sourceAddress, destination: v6.destinationAddress)
            } else if let sctp = cast(layer, of: type, to: SCTP.self) {
                result = sctp.isChecksumValid
            } else if let vrrp = cast(layer, of: type, to: VRRP.self) {
                if let v4 = enclosingV4 {
                    result = vrrp.isChecksumAcceptable(
                        source: v4.sourceAddress, destination: v4.destinationAddress)
                } else if let v6 = enclosingV6 {
                    result = vrrp.isChecksumValid(
                        source: v6.sourceAddress, destination: v6.destinationAddress)
                }
            } else if enclosingV6 != nil, let final = cast(layer, of: type, to: IPv6Routing.self)?.finalDestination {
                enclosingV6?.destinationAddress = final
            }
        }
        return result
    }
}
