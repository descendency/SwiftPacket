import Foundation

/// One DTLS 1.0 / 1.2 / 1.3 plaintext record (RFC 6347 §4.1 / RFC 9147 §4).
public struct DTLSRecord: Sendable {
    /// 20 = change_cipher_spec, 21 = alert, 22 = handshake, 23 = application_data, 26 = ack (DTLS 1.3).
    public let contentType: UInt8
    /// Record version (`0xFEFF` = DTLS 1.0, `0xFEFD` = DTLS 1.2 / DTLS 1.3 legacy, `0xFEFC` = DTLS 1.3).
    public let version: UInt16
    /// 16-bit DTLS epoch counter.
    public let epoch: UInt16
    /// 48-bit per-epoch record sequence number.
    public let sequenceNumber: UInt64
    /// Declared fragment length.
    public let declaredLength: Int
    /// Fragment bytes present in the buffer.
    public let fragment: Data

    public var isHandshake: Bool { contentType == 22 }
    public var isApplicationData: Bool { contentType == 23 }
    public var isAlert: Bool { contentType == 21 }
    public var isChangeCipherSpec: Bool { contentType == 20 }
    public var isComplete: Bool { fragment.count == declaredLength }
    public var wireLength: Int { 13 + declaredLength }
    public var versionName: String { TLSVersion.name(for: version) }
}

/// Decoded DTLS 1.2 / 1.3 records and plaintext handshake messages (RFC 6347 /
/// RFC 9147), reusing ``TLSClientHello`` and ``TLSServerHello`` with
/// ``JA4Transport/dtls`` fingerprinting (`d12...` / `d13...`).
public struct DTLS: Layer {
    public static let layerType = LayerType.dtls

    public let records: [DTLSRecord]
    public let clientHello: TLSClientHello?
    public let serverHello: TLSServerHello?
    public let certificateDERs: [Data]
    public let certificates: [X509Certificate]
    public let alerts: [TLSAlert]
    public let isTruncated: Bool

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The SNI hostname from the ClientHello, if present.
    public var serverName: String? { clientHello?.serverName }

    /// The DTLS JA4 client fingerprint (`d12d...` / `d13d...`), if a ClientHello was parsed.
    public var ja4: String? { clientHello?.ja4(transport: .dtls) }

    /// The DTLS JA4S server fingerprint (`d12...` / `d13...`), if a ServerHello was parsed.
    public var ja4s: String? { serverHello?.ja4s(transport: .dtls) }
}

/// Decodes DTLS 1.0 / 1.2 / 1.3 records and reassembles fragmented DTLS
/// handshake messages within a datagram or flight.
public struct DTLSDecoder: LayerDecoder {
    public init() {}

    private static let maxRecordLength = 18_432

    /// Heuristic check for DTLS plaintext record headers:
    /// contentType in `20...23` (or `26` DTLS 1.3 ACK), version `0xFEFF` /
    /// `0xFEFD` / `0xFEFC`, and a plausible record length fitting within `data`.
    public static func looksLikeDTLSRecord(_ data: Data) -> Bool {
        guard data.count >= 13 else { return false }
        let b = data.startIndex
        let contentType = data[b]
        guard (20...23).contains(contentType) || contentType == 26 else { return false }
        let version = UInt16(data[b + 1]) << 8 | UInt16(data[b + 2])
        guard version == 0xFEFF || version == 0xFEFD || version == 0xFEFC else { return false }
        let length = Int(data[b + 11]) << 8 | Int(data[b + 12])
        return length > 0 && length <= maxRecordLength && (13 + length) <= data.count
    }

    /// Parses DTLS records directly from a datagram or concatenated flight.
    public static func parse(_ data: Data) throws -> DTLS {
        try DTLSDecoder().decodeValue(data)
    }

    private struct HandshakeReassembly {
        let msgType: UInt8
        let totalLength: Int
        var buffer: [UInt8]
        var received: [Bool]
        var coveredCount = 0

        init(msgType: UInt8, totalLength: Int) {
            self.msgType = msgType
            self.totalLength = totalLength
            self.buffer = [UInt8](repeating: 0, count: totalLength)
            self.received = [Bool](repeating: false, count: totalLength)
        }

        mutating func add(offset: Int, fragment: Data) {
            let base = fragment.startIndex
            let count = fragment.count
            guard offset >= 0, offset + count <= totalLength else { return }
            for i in 0..<count {
                let pos = offset + i
                if !received[pos] {
                    received[pos] = true
                    coveredCount += 1
                }
                buffer[pos] = fragment[base + i]
            }
        }

        var isComplete: Bool { coveredCount == totalLength }
    }

    public func decode(_ data: Data) throws -> DecodeResult {
        DecodeResult(layer: try decodeValue(data), next: .done)
    }

    /// Decodes `data` as a concrete ``DTLS`` value (no boxing, no cast).
    func decodeValue(_ data: Data) throws -> DTLS {
        var reader = ByteReader(data)
        var records: [DTLSRecord] = []
        var alerts: [TLSAlert] = []
        var truncated = false
        var handshakeFragments: [UInt16: HandshakeReassembly] = [:]
        var handshakeOrder: [UInt16] = []

        while reader.remaining >= 13 {
            let contentType = try reader.readUInt8()
            let version = try reader.readUInt16()
            let epoch = try reader.readUInt16()
            let seqHi = UInt64(try reader.readUInt16())
            let seqLo = UInt64(try reader.readUInt32())
            let sequenceNumber = (seqHi << 32) | seqLo
            let declaredLength = Int(try reader.readUInt16())

            guard ((20...23).contains(contentType) || contentType == 26),
                (version == 0xFEFF || version == 0xFEFD || version == 0xFEFC),
                declaredLength <= Self.maxRecordLength
            else {
                if records.isEmpty {
                    throw DecodingError.malformed("not a DTLS record")
                }
                truncated = true
                break
            }

            let fragment: Data
            if declaredLength <= reader.remaining {
                fragment = try reader.readBytes(declaredLength)
            } else {
                fragment = reader.readRemaining()
                truncated = true
            }

            records.append(
                DTLSRecord(
                    contentType: contentType,
                    version: version,
                    epoch: epoch,
                    sequenceNumber: sequenceNumber,
                    declaredLength: declaredLength,
                    fragment: fragment))

            if contentType == 21, fragment.count == 2 {
                let b = fragment.startIndex
                let level = fragment[b]
                if level == 1 || level == 2 {
                    alerts.append(TLSAlert(level: level, descriptionCode: fragment[b + 1]))
                }
            } else if contentType == 22, epoch == 0 {
                // Plaintext DTLS handshake messages (epoch 0):
                // msg_type(1) length(3) message_seq(2) fragment_offset(3) fragment_length(3)
                var hs = ByteReader(fragment)
                while hs.remaining >= 12 {
                    guard let msgType = try? hs.readUInt8(),
                        let totalLen = try? hs.readUInt24(),
                        let msgSeq = try? hs.readUInt16(),
                        let fragOffset = try? hs.readUInt24(),
                        let fragLen = try? hs.readUInt24(),
                        Int(totalLen) <= 65_536,
                        Int(fragLen) <= hs.remaining,
                        let body = try? hs.readBytes(Int(fragLen))
                    else {
                        truncated = true
                        break
                    }
                    if handshakeFragments[msgSeq] == nil {
                        handshakeOrder.append(msgSeq)
                        handshakeFragments[msgSeq] = HandshakeReassembly(
                            msgType: msgType, totalLength: Int(totalLen))
                    }
                    handshakeFragments[msgSeq]?.add(offset: Int(fragOffset), fragment: body)
                }
            }
        }

        if records.isEmpty {
            throw DecodingError.insufficientBytes(needed: 13, available: reader.remaining)
        }
        if !reader.isAtEnd { truncated = true }

        var clientHello: TLSClientHello?
        var serverHello: TLSServerHello?
        var certificateDERs: [Data] = []

        for seq in handshakeOrder {
            guard let msg = handshakeFragments[seq] else { continue }
            guard msg.isComplete else {
                truncated = true
                continue
            }
            let body = Data(msg.buffer)
            switch msg.msgType {
            case 1:
                clientHello = clientHello ?? TLSClientHello.parse(body, isDTLS: true)
            case 2:
                if serverHello == nil || serverHello?.isHelloRetryRequest == true {
                    if let parsed = TLSServerHello.parse(body) {
                        serverHello = parsed
                    }
                }
            case 11:
                if certificateDERs.isEmpty {
                    certificateDERs = TLSDecoder.parseCertificateMessage(body)
                }
            default:
                break
            }
        }

        let consumed = data.count - reader.remaining
        let layer = DTLS(
            records: records,
            clientHello: clientHello,
            serverHello: serverHello,
            certificateDERs: certificateDERs,
            certificates: certificateDERs.compactMap { try? X509Certificate(der: $0) },
            alerts: alerts,
            isTruncated: truncated,
            bytes: data.prefix(consumed))
        return layer
    }
}
