import Foundation

// MARK: - MLD

/// A Multicast Listener Discovery query (MLDv1 RFC 2710 / MLDv2 RFC 3810),
/// carried as ICMPv6 type 130.
public struct MLDQuery: Sendable {
    /// The maximum response delay/code (milliseconds for v1).
    public let maximumResponseCode: UInt16
    /// The multicast group being queried, or the all-zeros address for a
    /// general query.
    public let multicastAddress: IPv6Address
    /// MLDv2 source addresses (empty for MLDv1 and for v2 general/group queries).
    public let sourceAddresses: [IPv6Address]
    /// Whether the message used the longer MLDv2 query format.
    public let isVersion2: Bool
}

/// One MLDv2 multicast-address record (RFC 3810 §5.2.).
public struct MLDv2Record: Sendable {
    public let recordType: UInt8
    public let multicastAddress: IPv6Address
    public let sourceAddresses: [IPv6Address]
}

extension ICMPv6 {
    /// The MLD query, if this is one (type 130). Distinguishes MLDv1 (24-byte
    /// body) from MLDv2 (≥28 bytes, with a source list) by length.
    public var mldQuery: MLDQuery? {
        guard type == 130 else { return nil }
        var reader = ByteReader(payload)
        guard let responseCode = try? reader.readUInt16(),
            (try? reader.skip(2)) != nil,  // reserved
            let multicast = try? reader.readIPv6Address()
        else { return nil }

        var sources: [IPv6Address] = []
        var isV2 = false
        // MLDv2 appends: flags(1), QQIC(1), number of sources(2), sources…
        if reader.remaining >= 4 {
            isV2 = true
            _ = try? reader.skip(2)  // flags + QQIC
            if let count = try? reader.readUInt16() {
                for _ in 0..<min(Int(count), 512) {
                    guard let source = try? reader.readIPv6Address() else { break }
                    sources.append(source)
                }
            }
        }
        return MLDQuery(
            maximumResponseCode: responseCode, multicastAddress: multicast,
            sourceAddresses: sources, isVersion2: isV2)
    }

    /// The multicast group of an MLDv1 report (131) or done (132) message.
    public var mldv1MulticastAddress: IPv6Address? {
        guard type == 131 || type == 132 else { return nil }
        var reader = ByteReader(payload)
        guard (try? reader.skip(4)) != nil else { return nil }  // max resp delay + reserved
        return try? reader.readIPv6Address()
    }

    /// The records of an MLDv2 report (type 143).
    public var mldv2Records: [MLDv2Record]? {
        guard type == 143 else { return nil }
        var reader = ByteReader(payload)
        guard (try? reader.skip(2)) != nil,  // reserved
            let recordCount = try? reader.readUInt16()
        else { return nil }

        var records: [MLDv2Record] = []
        for _ in 0..<min(Int(recordCount), 512) {
            guard let recordType = try? reader.readUInt8(),
                let auxLength = try? reader.readUInt8(),
                let sourceCount = try? reader.readUInt16(),
                let multicast = try? reader.readIPv6Address()
            else { break }
            var sources: [IPv6Address] = []
            for _ in 0..<min(Int(sourceCount), 512) {
                guard let source = try? reader.readIPv6Address() else { break }
                sources.append(source)
            }
            _ = try? reader.skip(Int(auxLength) * 4)
            records.append(
                MLDv2Record(
                    recordType: recordType, multicastAddress: multicast, sourceAddresses: sources))
        }
        return records
    }
}
