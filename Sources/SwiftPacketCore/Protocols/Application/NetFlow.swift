import Foundation

// MARK: - NetFlow v5 (UDP 2055)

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

public struct NetFlow: Layer {
    public static let layerType = LayerType.netflow

    public let version: UInt16
    public let count: UInt16
    public let sysUptimeMilliseconds: UInt32
    public let unixSeconds: UInt32
    public let flowSequence: UInt32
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
        let count = try reader.readUInt16()
        let sysUptime = try reader.readUInt32()
        let unixSecs = try reader.readUInt32()
        var flowSeq: UInt32 = 0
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
        }

        let layer = NetFlow(
            version: version, count: count, sysUptimeMilliseconds: sysUptime,
            unixSeconds: unixSecs, flowSequence: flowSeq, records: records, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}
