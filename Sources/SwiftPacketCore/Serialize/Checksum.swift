import Foundation

/// Computes the 16-bit one's-complement Internet checksum (RFC 1071) over
/// `data`.
///
/// Computing the checksum over a buffer that already contains its correct
/// checksum yields `0`, which is the basis for verification.
public func internetChecksum(_ data: Data) -> UInt16 {
    var accumulator = InternetChecksumAccumulator()
    accumulator.update(data)
    return accumulator.finalize()
}

/// ``internetChecksum(_:)`` over a byte array, without wrapping it in `Data`.
package func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
    var accumulator = InternetChecksumAccumulator()
    accumulator.update(bytes)
    return accumulator.finalize()
}

/// The source and destination addresses of the enclosing network layer, used to
/// build a transport-layer pseudo-header for TCP/UDP checksums. Holds the
/// addresses themselves, so deriving it allocates nothing.
enum PseudoHeaderSource: Sendable {
    case ipv4(source: IPv4Address, destination: IPv4Address)
    case ipv6(source: IPv6Address, destination: IPv6Address)

    var isIPv6: Bool {
        if case .ipv6 = self { return true }
        return false
    }

    /// Adds the pseudo-header (12 bytes for IPv4, 40 for IPv6) to `accumulator`.
    func accumulate(
        into accumulator: inout InternetChecksumAccumulator,
        protocolNumber: UInt8, transportLength: Int
    ) {
        switch self {
        case let .ipv4(source, destination):
            accumulator.updateIPv4PseudoHeader(
                source: source, destination: destination,
                protocolNumber: protocolNumber, transportLength: transportLength & 0xFFFF)
        case let .ipv6(source, destination):
            accumulator.updateIPv6PseudoHeader(
                source: source, destination: destination,
                protocolNumber: protocolNumber, transportLength: transportLength)
        }
    }
}

/// The checksum over `header` followed by the bytes already in `payload`
/// (the serialized inner layers), without concatenating them.
///
/// `header` must have its checksum field zeroed. With `coveredLength`, only
/// that many leading bytes of header + payload are summed (UDP-Lite).
func internetChecksum(
    header: Data, payload: SerializeBuffer, coveredLength: Int? = nil
) -> UInt16 {
    var accumulator = InternetChecksumAccumulator()
    accumulate(header: header, payload: payload, coveredLength: coveredLength, into: &accumulator)
    return accumulator.finalize()
}

/// The transport checksum over the pseudo-header, `header` (checksum field
/// zeroed), and the bytes already in `payload`, without building any
/// intermediate buffer.
func transportChecksum(
    pseudo: PseudoHeaderSource,
    protocolNumber: UInt8,
    transportLength: Int,
    header: Data,
    payload: SerializeBuffer,
    coveredLength: Int? = nil
) -> UInt16 {
    var accumulator = InternetChecksumAccumulator()
    pseudo.accumulate(
        into: &accumulator, protocolNumber: protocolNumber, transportLength: transportLength)
    accumulate(header: header, payload: payload, coveredLength: coveredLength, into: &accumulator)
    return accumulator.finalize()
}

/// The transport checksum over the pseudo-header and `segment`: a header with
/// its checksum field zeroed, and everything after it.
func transportChecksum(
    pseudo: PseudoHeaderSource, protocolNumber: UInt8, transportLength: Int,
    segment: UnsafeMutableRawBufferPointer
) -> UInt16 {
    var accumulator = InternetChecksumAccumulator()
    pseudo.accumulate(
        into: &accumulator, protocolNumber: protocolNumber, transportLength: transportLength)
    accumulator.update(UnsafeRawBufferPointer(segment))
    return accumulator.finalize()
}

private func accumulate(
    header: Data, payload: SerializeBuffer, coveredLength: Int?,
    into accumulator: inout InternetChecksumAccumulator
) {
    let covered = coveredLength ?? (header.count + payload.count)
    if covered >= header.count {
        accumulator.update(header)
    } else {
        accumulator.update(header.prefix(max(0, covered)))
        return
    }
    let fromPayload = min(covered - header.count, payload.count)
    guard fromPayload > 0 else { return }
    payload.withUnsafeBytes { raw in
        accumulator.update(UnsafeRawBufferPointer(rebasing: raw[..<fromPayload]))
    }
}
