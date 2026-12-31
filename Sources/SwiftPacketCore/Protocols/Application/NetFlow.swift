import Foundation

// MARK: - NetFlow v5, v9 and IPFIX (UDP 2055 and 4739)

public struct NetFlowV5Record: Sendable, Hashable {
    public let sourceAddress: IPv4Address
    public let destinationAddress: IPv4Address
    public let nextHop: IPv4Address
    public let inputInterface: UInt16
    public let outputInterface: UInt16
    public let packetCount: UInt32
    public let octetCount: UInt32
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let tcpFlags: UInt8
    public let proto: IPProtocol
}

/// A message of a flow exporter. Give those of version 9 and 10 to a ``NetFlowSession``, which reads
/// their records.
public struct NetFlow: Layer {
    public static let layerType = LayerType.netflow

    /// 5, 9, or 10 (IPFIX, RFC 7011).
    public let version: UInt16
    /// The number of records in the message. Zero for IPFIX, which carries
    /// ``messageLength`` instead.
    public let count: UInt16
    /// Zero for IPFIX, which does not carry it.
    public let sysUptimeMilliseconds: UInt32
    /// The export time.
    public let unixSeconds: UInt32
    public let flowSequence: UInt32
    /// IPFIX only: the length of the message, header included.
    public let messageLength: UInt16?
    /// The part of the exporter that sent the message: the observation domain of IPFIX or the source
    /// ID of NetFlow 9.
    public let observationDomainID: UInt32?
    public let records: [NetFlowV5Record]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct NetFlowDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt16()
        guard version == 5 || version == 9 || version == 10 else {
            throw DecodingError.invalidValue(field: "NetFlow version", value: UInt64(version))
        }
        if version == 10 {
            let length = try reader.readUInt16()
            let exportTime = try reader.readUInt32()
            let sequence = try reader.readUInt32()
            let domainID = try reader.readUInt32()
            let layer = NetFlow(
                version: version, count: 0, sysUptimeMilliseconds: 0, unixSeconds: exportTime,
                flowSequence: sequence, messageLength: length, observationDomainID: domainID,
                records: [], bytes: data)
            return DecodeResult(layer: layer, next: .done)
        }
        let count = try reader.readUInt16()
        let sysUptime = try reader.readUInt32()
        let unixSecs = try reader.readUInt32()
        var flowSeq: UInt32 = 0
        var sourceID: UInt32?
        var records: [NetFlowV5Record] = []

        if version == 5 {
            _ = try reader.readUInt32()  // unix_nsecs
            flowSeq = try reader.readUInt32()
            try reader.skip(4)  // engine_type, engine_id, sampling_interval
            for _ in 0..<min(Int(count), 64) {
                guard reader.remaining >= 48 else { break }
                let src = try reader.readIPv4Address()
                let dst = try reader.readIPv4Address()
                let nextHop = try reader.readIPv4Address()
                let inIf = try reader.readUInt16()
                let outIf = try reader.readUInt16()
                let packets = try reader.readUInt32()
                let octets = try reader.readUInt32()
                try reader.skip(8)  // first, last timestamps
                let sport = try reader.readUInt16()
                let dport = try reader.readUInt16()
                try reader.skip(1)  // pad1
                let tcpFlags = try reader.readUInt8()
                let proto = IPProtocol(rawValue: try reader.readUInt8())
                try reader.skip(9)  // tos, src_as, dst_as, src_mask, dst_mask, pad2
                records.append(
                    NetFlowV5Record(
                        sourceAddress: src, destinationAddress: dst, nextHop: nextHop,
                        inputInterface: inIf, outputInterface: outIf,
                        packetCount: packets, octetCount: octets,
                        sourcePort: sport, destinationPort: dport,
                        tcpFlags: tcpFlags, proto: proto))
            }
        } else {
            flowSeq = try reader.readUInt32()
            sourceID = try reader.readUInt32()
        }

        let layer = NetFlow(
            version: version, count: count, sysUptimeMilliseconds: sysUptime,
            unixSeconds: unixSecs, flowSequence: flowSeq, messageLength: nil,
            observationDomainID: sourceID, records: records, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension NetFlow: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
