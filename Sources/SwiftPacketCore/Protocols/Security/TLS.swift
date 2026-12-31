import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

extension LayerType {
    public static let tls = LayerType(builtIn: 13, name: "TLS", category: .application)
}

/// One TLS record (RFC 8446 §5.1): the five-byte header plus its fragment.
public struct TLSRecord: Sendable {
    /// 20 = change_cipher_spec, 21 = alert, 22 = handshake, 23 = application_data.
    public let contentType: UInt8
    /// The version from the record header (`0x0303` for everything modern —
    /// TLS 1.3 masquerades as 1.2 on the wire).
    public let legacyVersion: UInt16
    /// The declared fragment length, which may exceed ``fragment`` when the
    /// record was cut off by the capture's snap length or TCP segmentation.
    public let declaredLength: Int
    /// The fragment bytes actually present.
    public let fragment: Data

    public var isHandshake: Bool { contentType == 22 }
    public var isApplicationData: Bool { contentType == 23 }
    public var isAlert: Bool { contentType == 21 }
    public var isChangeCipherSpec: Bool { contentType == 20 }
    /// Whether the entire declared fragment was present in the input buffer.
    public var isComplete: Bool { fragment.count == declaredLength }
    /// Total on-wire byte length of this record (5-byte header + ``declaredLength``).
    public var wireLength: Int { 5 + declaredLength }
}

/// A parsed TLS alert record (content type 21, RFC 8446 §6).
public struct TLSAlert: Sendable, Hashable {
    /// 1 = warning, 2 = fatal.
    public let level: UInt8
    /// Alert description code (e.g. 0 = close_notify, 40 = handshake_failure, 42 = bad_certificate).
    public let descriptionCode: UInt8

    public init(level: UInt8, descriptionCode: UInt8) { (self.level, self.descriptionCode) = (level, descriptionCode) }

    public var isFatal: Bool { level == 2 }

    public var descriptionName: String {
        switch descriptionCode {
        case 0: return "close_notify"
        case 10: return "unexpected_message"
        case 20: return "bad_record_mac"
        case 22: return "record_overflow"
        case 40: return "handshake_failure"
        case 42: return "bad_certificate"
        case 43: return "unsupported_certificate"
        case 44: return "certificate_revoked"
        case 45: return "certificate_expired"
        case 46: return "certificate_unknown"
        case 47: return "illegal_parameter"
        case 48: return "unknown_ca"
        case 49: return "access_denied"
        case 50: return "decode_error"
        case 51: return "decrypt_error"
        case 70: return "protocol_version"
        case 71: return "insufficient_security"
        case 80: return "internal_error"
        case 86: return "inappropriate_fallback"
        case 90: return "user_canceled"
        case 109: return "missing_extension"
        case 110: return "unsupported_extension"
        case 112: return "unrecognized_name"
        case 113: return "bad_certificate_status_response"
        case 115: return "unknown_psk_identity"
        case 116: return "certificate_required"
        case 120: return "no_application_protocol"
        default: return "alert-\(descriptionCode)"
        }
    }
}

/// Standalone lookup for standard TLS/DTLS protocol version names.
public enum TLSVersion {
    /// Human-readable name for a 16-bit TLS/DTLS protocol version
    /// (`0x0300`…`0x0304`, DTLS `0xFEFF`/`0xFEFD`/`0xFEFC`), falling back to
    /// uppercase hex (`"0xXXXX"`).
    public static func name(for version: UInt16) -> String {
        switch version {
        case 0x0300: return "SSL 3.0"
        case 0x0301: return "TLS 1.0"
        case 0x0302: return "TLS 1.1"
        case 0x0303: return "TLS 1.2"
        case 0x0304: return "TLS 1.3"
        case 0xFEFF: return "DTLS 1.0"
        case 0xFEFD: return "DTLS 1.2"
        case 0xFEFC: return "DTLS 1.3"
        default: return String(format: "0x%04X", version)
        }
    }
}

/// Standalone lookup for standard IANA TLS cipher-suite names.
public enum TLSCipherSuite {
    /// Human-readable name for common TLS 1.3 and TLS 1.2 IANA cipher suites,
    /// falling back to uppercase hex (`"0xXXXX"`).
    public static func name(for suite: UInt16) -> String {
        switch suite {
        case 0x1301: return "TLS_AES_128_GCM_SHA256"
        case 0x1302: return "TLS_AES_256_GCM_SHA384"
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256"
        case 0x1304: return "TLS_AES_128_CCM_SHA256"
        case 0x1305: return "TLS_AES_128_CCM_8_SHA256"
        case 0x0005: return "TLS_RSA_WITH_RC4_128_SHA"
        case 0x000A: return "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
        case 0x002F: return "TLS_RSA_WITH_AES_128_CBC_SHA"
        case 0x0035: return "TLS_RSA_WITH_AES_256_CBC_SHA"
        case 0x003C: return "TLS_RSA_WITH_AES_128_CBC_SHA256"
        case 0x003D: return "TLS_RSA_WITH_AES_256_CBC_SHA256"
        case 0x009C: return "TLS_RSA_WITH_AES_128_GCM_SHA256"
        case 0x009D: return "TLS_RSA_WITH_AES_256_GCM_SHA384"
        case 0x009E: return "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"
        case 0x009F: return "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"
        case 0x00A8: return "TLS_PSK_WITH_AES_128_GCM_SHA256"
        case 0xC009: return "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"
        case 0xC00A: return "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"
        case 0xC013: return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        case 0xC014: return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
        case 0xC023: return "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"
        case 0xC024: return "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"
        case 0xC027: return "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"
        case 0xC028: return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"
        case 0xC02B: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        case 0xC02C: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        case 0xC02F: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        case 0xC030: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        case 0xCCA8: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        case 0xCCA9: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        case 0xCCAA: return "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        default: return String(format: "0x%04X", suite)
        }
    }
}

/// Decoded QUIC transport parameters carried in TLS extension `0x0039`
/// (RFC 9001 §8.2 / RFC 9000 §18.2), exposing structured fields and ordered
/// parameter IDs for QUIC client fingerprinting (such as CYU).
public struct QUICTransportParameters: Sendable, Hashable {
    /// One raw `(id, value)` transport parameter entry.
    public struct RawParameter: Sendable, Hashable {
        public let id: UInt64
        public let value: Data

        public init(id: UInt64, value: Data) {
            self.id = id
            self.value = value
        }
    }

    /// Parameter IDs in wire order (input to CYU fingerprinting).
    public let parameterIDs: [UInt64]
    public let originalDestinationConnectionID: Data?
    public let maxIdleTimeout: UInt64?
    public let maxUDPPayloadSize: UInt64?
    public let initialMaxData: UInt64?
    public let initialMaxStreamDataBidiLocal: UInt64?
    public let initialMaxStreamDataBidiRemote: UInt64?
    public let initialMaxStreamDataUni: UInt64?
    public let initialMaxStreamsBidi: UInt64?
    public let initialMaxStreamsUni: UInt64?
    public let ackDelayExponent: UInt64?
    public let maxAckDelay: UInt64?
    public let disableActiveMigration: Bool
    public let activeConnectionIDLimit: UInt64?
    public let initialSourceConnectionID: Data?
    public let retrySourceConnectionID: Data?
    public let rawParameters: [RawParameter]

    /// Where a client may continue after the handshake.
    public struct PreferredAddress: Sendable, Hashable {
        public let ipv4: IPv4Address
        public let ipv4Port: UInt16
        public let ipv6: IPv6Address
        public let ipv6Port: UInt16
        public let connectionID: Data
        public let statelessResetToken: Data
    }

    /// The versions that one side can use (RFC 9368).
    public struct VersionInformation: Sendable, Hashable {
        public let chosen: UInt32
        public let available: [UInt32]
    }

    /// The raw value of a parameter, or nil.
    public subscript(id: UInt64) -> Data? { rawParameters.first { $0.id == id }?.value }

    /// A server that has lost its state ends the connection with these 16 bytes.
    public var statelessResetToken: Data? { self[0x02] }
    /// The largest DATAGRAM frame that the sender takes (RFC 9221).
    public var maxDatagramFrameSize: UInt64? {
        guard let value = self[0x20] else { return nil }
        var reader = ByteReader(value)
        return try? reader.readQUICInteger()
    }
    /// Whether packets to the sender may clear the fixed bit (RFC 9287).
    public var greasesQUICBit: Bool { self[0x2AB2] != nil }
    public var preferredAddress: PreferredAddress? {
        guard let value = self[0x0D] else { return nil }
        var reader = ByteReader(value)
        guard let ipv4 = try? reader.readUInt32(), let ipv4Port = try? reader.readUInt16(),
            let high = try? reader.readUInt64(), let low = try? reader.readUInt64(),
            let ipv6Port = try? reader.readUInt16(), let connectionID = try? reader.readVector8(),
            let token = try? reader.readBytes(16)
        else { return nil }
        return PreferredAddress(
            ipv4: IPv4Address(rawValue: ipv4), ipv4Port: ipv4Port, ipv6: IPv6Address(high: high, low: low),
            ipv6Port: ipv6Port, connectionID: connectionID, statelessResetToken: token)
    }
    public var versionInformation: VersionInformation? {
        guard let value = self[0x11], value.count >= 4, value.count % 4 == 0 else { return nil }
        var reader = ByteReader(value)
        let versions = (0..<(value.count / 4)).compactMap { _ in try? reader.readUInt32() }
        return VersionInformation(chosen: versions[0], available: Array(versions.dropFirst()))
    }

    /// The registered name of a parameter, `reserved` for one that receivers must ignore, or nil.
    public static func name(of id: UInt64) -> String? {
        let names = [
            "original_destination_connection_id", "max_idle_timeout", "stateless_reset_token", "max_udp_payload_size",
            "initial_max_data", "initial_max_stream_data_bidi_local", "initial_max_stream_data_bidi_remote",
            "initial_max_stream_data_uni", "initial_max_streams_bidi", "initial_max_streams_uni", "ack_delay_exponent",
            "max_ack_delay", "disable_active_migration", "preferred_address", "active_connection_id_limit",
            "initial_source_connection_id", "retry_source_connection_id", "version_information",
        ]
        if id < names.count { return names[Int(id)] }
        switch id {
        case 0x20: return "max_datagram_frame_size"
        case 0x2AB2: return "grease_quic_bit"
        default: return id % 31 == 27 ? "reserved" : nil
        }
    }

    /// Parses RFC 9000 §18.2 QUIC transport parameters from the body of TLS
    /// extension `0x0039` (or draft `0xFFA5`).
    public static func parse(_ data: Data) -> QUICTransportParameters {
        data.withByteReader { parse($0) }
    }

    fileprivate static func parse(_ content: RawByteReader) -> QUICTransportParameters {
        var reader = content
        var ids: [UInt64] = []
        var raw: [RawParameter] = []
        var origDCID: Data?
        var maxIdle: UInt64?
        var maxUDP: UInt64?
        var maxData: UInt64?
        var maxBidiLocal: UInt64?
        var maxBidiRemote: UInt64?
        var maxUni: UInt64?
        var maxStreamsBidi: UInt64?
        var maxStreamsUni: UInt64?
        var ackDelayExp: UInt64?
        var maxAckDelay: UInt64?
        var disableMigration = false
        var activeCIDLimit: UInt64?
        var initSCID: Data?
        var retrySCID: Data?

        func readVarInt(_ r: inout RawByteReader) -> UInt64? {
            guard let first = r.nextUInt8() else { return nil }
            let prefix = first >> 6
            let length = 1 << prefix
            var value = UInt64(first & 0x3F)
            for _ in 1..<length {
                guard let b = r.nextUInt8() else { return nil }
                value = (value << 8) | UInt64(b)
            }
            return value
        }

        while reader.remaining > 0 {
            guard let id = readVarInt(&reader),
                let len = readVarInt(&reader),
                len <= UInt64(reader.remaining),
                var value = reader.nextReader(Int(len))
            else { break }
            let valData = Data(value.rest)
            // Each parameter takes at least two bytes. Reserve only after
            // the first valid entry, with a fixed cap for untrusted input.
            if ids.isEmpty {
                let capacity = min(16, 1 + reader.remaining / 2)
                ids.reserveCapacity(capacity)
                raw.reserveCapacity(capacity)
            }
            ids.append(id)
            raw.append(RawParameter(id: id, value: valData))

            switch id {
            case 0x00: origDCID = valData
            case 0x01: maxIdle = readVarInt(&value)
            case 0x03: maxUDP = readVarInt(&value)
            case 0x04: maxData = readVarInt(&value)
            case 0x05: maxBidiLocal = readVarInt(&value)
            case 0x06: maxBidiRemote = readVarInt(&value)
            case 0x07: maxUni = readVarInt(&value)
            case 0x08: maxStreamsBidi = readVarInt(&value)
            case 0x09: maxStreamsUni = readVarInt(&value)
            case 0x0A: ackDelayExp = readVarInt(&value)
            case 0x0B: maxAckDelay = readVarInt(&value)
            case 0x0C: disableMigration = true
            case 0x0E: activeCIDLimit = readVarInt(&value)
            case 0x0F: initSCID = valData
            case 0x10: retrySCID = valData
            default: break
            }
        }

        return QUICTransportParameters(
            parameterIDs: ids,
            originalDestinationConnectionID: origDCID,
            maxIdleTimeout: maxIdle,
            maxUDPPayloadSize: maxUDP,
            initialMaxData: maxData,
            initialMaxStreamDataBidiLocal: maxBidiLocal,
            initialMaxStreamDataBidiRemote: maxBidiRemote,
            initialMaxStreamDataUni: maxUni,
            initialMaxStreamsBidi: maxStreamsBidi,
            initialMaxStreamsUni: maxStreamsUni,
            ackDelayExponent: ackDelayExp,
            maxAckDelay: maxAckDelay,
            disableActiveMigration: disableMigration,
            activeConnectionIDLimit: activeCIDLimit,
            initialSourceConnectionID: initSCID,
            retrySourceConnectionID: retrySCID,
            rawParameters: raw)
    }

    /// Raw CYU fingerprint string (`"<version>,<param_id_1>-<param_id_2>-..."`)
    /// combining the QUIC version and ordered transport parameter IDs.
    public func cyuString(version: UInt32) -> String {
        let idList = parameterIDs.map { String($0, radix: 16) }.joined(separator: "-")
        return "\(version),\(idList)"
    }

    /// MD5 CYU fingerprint hash for this QUIC client's transport parameters.
    public func cyu(version: UInt32) -> String {
        md5Hex(cyuString(version: version))
    }
}

/// A parsed TLS ClientHello, with the fields a network monitor wants: SNI,
/// ALPN, and the JA3/JA4 ingredients.
public struct TLSClientHello: Sendable {
    public let legacyVersion: UInt16
    public let random: Data
    public let sessionID: Data
    public let cipherSuites: [UInt16]
    public let compressionMethods: [UInt8]
    /// Extension type codes, in offered order (GREASE included).
    public let extensionTypes: [UInt16]
    /// The server name from an SNI extension.
    public let serverName: String?
    /// Offered ALPN protocols, e.g. `["h2", "http/1.1"]`.
    public let alpnProtocols: [String]
    /// The bytes of the first of ``alpnProtocols``. They need not be UTF-8,
    /// and JA4 is defined on the bytes.
    let firstALPNValue: Data?
    /// Supported groups (curves) from extension 10.
    public let supportedGroups: [UInt16]
    /// EC point formats from extension 11.
    public let ecPointFormats: [UInt8]
    /// Offered protocol versions from extension 43 (TLS 1.3).
    public let supportedVersions: [UInt16]
    /// Offered signature schemes from extension 13.
    public let signatureAlgorithms: [UInt16]
    /// Named groups offered in the TLS 1.3 `key_share` extension (51).
    public let keyShareGroups: [UInt16]
    /// Decoded QUIC transport parameters from extension `0x0039` (RFC 9001), if present.
    public let quicTransportParameters: QUICTransportParameters?

    /// Parses a raw TLS/DTLS ClientHello handshake body (everything after the
    /// 4-byte TLS handshake header or 12-byte DTLS handshake header).
    ///
    /// - Parameters:
    ///   - body: The ClientHello body starting at `legacy_version`.
    ///   - isDTLS: Set `true` for DTLS ClientHellos, which include a variable-length
    ///     `cookie` vector immediately after `legacy_session_id`.
    public static func parse(_ body: Data, isDTLS: Bool = false) -> TLSClientHello? {
        TLSDecoder.parseClientHello(body, isDTLS: isDTLS)
    }

    /// The JA3 fingerprint input string
    /// (`version,ciphers,extensions,groups,pointFormats`, GREASE excluded).
    public var ja3String: String {
        BufferWriter.string(capacity: ja3Capacity, writeJA3)
    }

    /// The JA3 fingerprint: the MD5 of ``ja3String``, as lowercase hex.
    public var ja3: String { BufferWriter.md5(capacity: ja3Capacity, writeJA3) }

    /// Room for at most five digits and a separator per value.
    private var ja3Capacity: Int {
        6 * (1 + cipherSuites.count + extensionTypes.count + supportedGroups.count + ecPointFormats.count) + 4
    }

    private func writeJA3(to text: inout BufferWriter) {
        text.appendDecimal(UInt64(legacyVersion))
        for values in [cipherSuites, extensionTypes, supportedGroups] {
            text.append(",")
            text.append(values.lazy.filter { !isGREASE($0) }, separator: "-") { $0.appendDecimal(UInt64($1)) }
        }
        text.append(",")
        text.append(ecPointFormats, separator: "-") { $0.appendDecimal(UInt64($1)) }
    }

    /// Human-readable name of the highest offered version (or ``legacyVersion``).
    public var versionName: String {
        let offered = supportedVersions.filter { !isGREASE($0) }
        // DTLS wire versions count downward (0xFEFD = 1.2, 0xFEFC = 1.3).
        let isDTLS = legacyVersion >> 8 == 0xFE
        let best = (isDTLS ? offered.min() : offered.max()) ?? legacyVersion
        return TLS.versionName(for: best)
    }
}

/// A parsed TLS ServerHello (or TLS 1.3 HelloRetryRequest).
public struct TLSServerHello: Sendable {
    /// RFC 8446 §4.1.3 magic random value identifying a HelloRetryRequest.
    public static let helloRetryRequestRandom = Data([
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ])

    public let legacyVersion: UInt16
    public let random: Data
    public let sessionID: Data
    public let cipherSuite: UInt16
    public let compressionMethod: UInt8
    /// Extension type codes, in sent order.
    public let extensionTypes: [UInt16]
    /// The ALPN protocol the server selected.
    public let alpnProtocol: String?
    /// The bytes of ``alpnProtocol`` (see ``TLSClientHello/firstALPNValue``).
    let alpnValue: Data?
    /// The negotiated version from extension 43, when present (TLS 1.3).
    public let supportedVersion: UInt16?
    /// The selected key_share group (extension 51), when present (TLS 1.3).
    public let keyShareGroup: UInt16?
    /// Decoded QUIC transport parameters from extension `0x0039` (if present).
    public let quicTransportParameters: QUICTransportParameters?

    /// Parses a raw TLS/DTLS ServerHello handshake body (everything after the
    /// handshake message header, starting at `legacy_version`).
    public static func parse(_ body: Data) -> TLSServerHello? {
        TLSDecoder.parseServerHello(body)
    }

    /// Whether this ServerHello is actually a TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3).
    public var isHelloRetryRequest: Bool { random == Self.helloRetryRequestRandom }

    /// The version actually negotiated: the supported_versions extension when
    /// present, the legacy field otherwise.
    public var negotiatedVersion: UInt16 { supportedVersion ?? legacyVersion }

    /// Human-readable name of ``negotiatedVersion`` (e.g. `"TLS 1.3"`).
    public var negotiatedVersionName: String { TLS.versionName(for: negotiatedVersion) }

    /// Human-readable name of ``cipherSuite`` (e.g. `"TLS_AES_128_GCM_SHA256"`).
    public var cipherSuiteName: String { TLS.cipherSuiteName(for: cipherSuite) }

    /// The JA3S fingerprint input string (`version,cipher,extensions`).
    public var ja3sString: String {
        BufferWriter.string(capacity: ja3sCapacity, writeJA3S)
    }

    /// The JA3S fingerprint: the MD5 of ``ja3sString``, as lowercase hex.
    public var ja3s: String { BufferWriter.md5(capacity: ja3sCapacity, writeJA3S) }

    private var ja3sCapacity: Int { 6 * (2 + extensionTypes.count) }

    private func writeJA3S(to text: inout BufferWriter) {
        text.appendDecimal(UInt64(legacyVersion))
        text.append(",")
        text.appendDecimal(UInt64(cipherSuite))
        text.append(",")
        text.append(extensionTypes, separator: "-") { $0.appendDecimal(UInt64($1)) }
    }
}

/// TLS records and whatever plaintext handshake content they carry (RFC 8446).
///
/// One decoded layer covers *all* records present in the byte range it was
/// given. Handshake messages that span records within that range are
/// reassembled; a handshake flight that spans multiple **TCP segments** (a
/// certificate chain usually does) cannot be completed from a single packet —
/// for that, reassemble the stream and call ``TLSDecoder/parse(_:)`` on the
/// joined bytes. ``isTruncated`` reports when content ran past the available
/// bytes.
public struct TLS: Layer {
    public static let layerType = LayerType.tls

    public let records: [TLSRecord]
    public let clientHello: TLSClientHello?
    public let serverHello: TLSServerHello?
    /// The raw DER blobs from a Certificate message, in wire order (leaf first).
    public let certificateDERs: [Data]
    /// The certificates that parsed successfully, in wire order.
    public let certificates: [X509Certificate]
    /// Plaintext alert records decoded from this flight (content type 21, 2-byte body).
    public let alerts: [TLSAlert]
    /// Whether a record or handshake message extended past the available bytes.
    public let isTruncated: Bool

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    /// The server name (SNI) from the ClientHello, if this is one.
    public var serverName: String? { clientHello?.serverName }

    /// Total bytes consumed from the input buffer by the parsed TLS records.
    public var consumedBytes: Int { bytes.count }

    /// Reuse a packet parse only when it covers exactly the assembled bytes.
    /// Packet decoding already copies handshake storage, including the DERs
    /// and hello fields. Only the record fragments and layer bytes can still
    /// refer to a borrowed capture. Rebase those on the assembler's buffer.
    package func reusingHandshake(in owned: Data) -> TLS? {
        guard !isTruncated, bytes == owned else { return nil }
        var offset = owned.startIndex
        let rebased = records.map { record in
            let start = offset + 5
            offset = start + record.declaredLength
            return TLSRecord(
                contentType: record.contentType, legacyVersion: record.legacyVersion,
                declaredLength: record.declaredLength, fragment: owned[start..<offset])
        }
        return TLS(
            records: rebased, clientHello: clientHello, serverHello: serverHello,
            certificateDERs: certificateDERs, certificates: certificates, alerts: alerts,
            isTruncated: false, bytes: owned)
    }

    /// Human-readable name for a 16-bit TLS protocol version (`0x0300`…`0x0304`),
    /// falling back to uppercase hex (`"0xXXXX"`). Delegates to ``TLSVersion/name(for:)``.
    public static func versionName(for version: UInt16) -> String {
        TLSVersion.name(for: version)
    }

    /// Human-readable name for common TLS 1.3 and TLS 1.2 IANA cipher suites,
    /// falling back to uppercase hex (`"0xXXXX"`). Delegates to ``TLSCipherSuite/name(for:)``.
    public static func cipherSuiteName(for suite: UInt16) -> String {
        TLSCipherSuite.name(for: suite)
    }
}

/// Decodes TLS records from a TCP payload — or, via ``parse(_:)``, from a
/// reassembled TCP stream.
public struct TLSDecoder: LayerDecoder {
    public init() {}

    // Reuse immutable storage for common short lists. Other values
    // stay independent, and Swift detaches a shared array on mutation.
    // ServerHello commonly advertises supported_versions and key_share
    // together, or just renegotiation_info on older connections.
    private static let renegotiation: [UInt16] = [0xFF01]
    private static let serverPair: [UInt16] = [43, 51]
    private static let modernVersions: [UInt16] = [0x0304, 0x0303]
    private static let httpOfferBytes = Array("\u{02}h2\u{08}http/1.1".utf8)
    private static let httpOffers = ["h2", "http/1.1"]
    private static let singleZero: [UInt8] = [0]
    private static let singleX25519: [UInt16] = [29]

    private static func byteList(_ bytes: UnsafeRawBufferPointer) -> [UInt8] {
        bytes.count == 1 && bytes[0] == 0 ? singleZero : Array(bytes)
    }

    /// Maximum legal TLS record fragment length (RFC 5246 §6.2.3: 2^14 + 2048).
    private static let maxRecordLength = 18_432

    /// Whether `data` plausibly starts a TLS record: a known content type,
    /// an SSL3/TLS version, and a valid length (`1...18432`). Used to route TCP payloads.
    public static func looksLikeTLSRecord(_ data: Data) -> Bool {
        guard data.count >= 5 else { return false }
        let base = data.startIndex
        // Most TCP segments start mid-record or carry another protocol.
        guard (20...23).contains(data[base]), data[base + 1] == 3, data[base + 2] <= 4 else {
            return false
        }
        let length = Int(data[base + 3]) << 8 | Int(data[base + 4])
        return length > 0 && length <= maxRecordLength
    }

    /// Parses TLS content from `data`, which must start at a record boundary.
    public static func parse(_ data: Data) throws -> TLS {
        try TLSDecoder().decodeValue(data)
    }

    public func decode(_ data: Data) throws -> DecodeResult {
        let layer = try decodeValue(data)
        // Keep a partial next record available for lossless packet replay.
        let tail = data.dropFirst(layer.layerContents.count)
        return DecodeResult(layer: layer, next: tail.isEmpty ? .done : .next(.payload, tail))
    }

    /// Decodes `data` as a concrete ``TLS`` value (no boxing, no cast).
    func decodeValue(_ data: Data) throws -> TLS {
        try data.withByteReader { try Self.decode(&$0, of: data, owned: false) }
    }

    /// Only for the assembler's owned buffer. A capture view may expire as
    /// soon as its callback returns and must use the copying path instead.
    package static func parseOwnedStream(_ data: Data) throws -> TLS {
        try data.withByteReader { try decode(&$0, of: data, owned: true) }
    }

    private static func decode(_ reader: inout RawByteReader, of data: Data, owned: Bool) throws -> TLS {
        var records: [TLSRecord] = []
        var messages = HandshakeMessages()
        var handshakeData = Data()
        var handshakeDataAfterCCS = Data()
        var sawChangeCipherSpec = false
        var consumed = 0
        var alerts: [TLSAlert] = []
        var truncated = false

        // Records: type(1) version(2) length(2) fragment.
        while reader.remaining >= 5 {
            let contentType = try reader.readUInt8()
            let version = try reader.readUInt16()
            let declaredLength = Int(try reader.readUInt16())
            guard (20...23).contains(contentType), version >> 8 == 3 else {
                if records.isEmpty {
                    throw DecodingError.malformed("not a TLS record")
                }
                truncated = true  // mid-stream garbage; keep what we have
                break
            }

            if declaredLength > reader.remaining { truncated = true }
            let fragment = try reader.readBytes(of: data, min(declaredLength, reader.remaining))
            // A typical multi-record flight has two to four records. Leave
            // single-record packets alone and bound the initial reservation.
            if records.isEmpty && reader.remaining >= 5 { records.reserveCapacity(4) }
            records.append(
                TLSRecord(
                    contentType: contentType,
                    legacyVersion: version,
                    declaredLength: declaredLength,
                    fragment: fragment
                ))
            consumed = reader.bytesRead
            // Keep pre- and post-CCS handshakes separate. For owned input
            // the first fragment can share storage. Appending another
            // fragment detaches it via Data's copy-on-write semantics.
            if contentType == 22 {
                if sawChangeCipherSpec {
                    if owned && handshakeDataAfterCCS.isEmpty { handshakeDataAfterCCS = fragment }
                    else { handshakeDataAfterCCS.append(fragment) }
                } else if owned && handshakeData.isEmpty {
                    // A whole message at a record boundary needs no joining
                    // with a later record (often ServerHello then Certificate).
                    // Keep partial or packed messages on the coalescing path.
                    if fragment.count >= 4, fragment.withByteReader({ header in
                        _ = header.nextUInt8()
                        return header.nextUInt24() == fragment.count - 4
                    }) {
                        _ = messages.parse(fragment)
                    } else {
                        handshakeData = fragment
                    }
                } else {
                    handshakeData.append(fragment)
                }
            } else if contentType == 20 {
                sawChangeCipherSpec = true
            } else if contentType == 21, fragment.count == 2 {
                let b = fragment.startIndex
                let level = fragment[b]
                if level == 1 || level == 2 {
                    alerts.append(TLSAlert(level: level, descriptionCode: fragment[b + 1]))
                }
            }
        }
        if records.isEmpty {
            throw DecodingError.insufficientBytes(needed: 5, available: reader.remaining)
        }
        if reader.remaining > 0 { truncated = true }

        if !handshakeData.isEmpty, !messages.parse(handshakeData) { truncated = true }
        // After a ChangeCipherSpec, handshake records are normally encrypted
        // (RFC 5246 §7.1), so bytes that do not frame as messages are no sign
        // of truncation. They are still worth a look: in TLS 1.3's
        // compatibility mode a plaintext hello can follow a HelloRetryRequest
        // and a ChangeCipherSpec (RFC 8446 Appendix D.4).
        if !handshakeDataAfterCCS.isEmpty { _ = messages.parse(handshakeDataAfterCCS) }

        var certificates: [X509Certificate] = []
        // Reserve for a short chain without scaling raw DER counts into a
        // large allocation when most entries are malformed.
        certificates.reserveCapacity(min(messages.certificateDERs.count, 4))
        for der in messages.certificateDERs {
            if let certificate = try? X509Certificate(der: der) { certificates.append(certificate) }
        }
        return TLS(
            records: records,
            clientHello: messages.clientHello,
            serverHello: messages.serverHello,
            certificateDERs: messages.certificateDERs,
            certificates: certificates,
            alerts: alerts,
            isTruncated: truncated,
            bytes: data.headSlice(consumed)
        )
    }

    /// The plaintext handshake messages that are parsed.
    private struct HandshakeMessages {
        var clientHello: TLSClientHello?
        var serverHello: TLSServerHello?
        var certificateDERs: [Data] = []

        /// Parses messages: type(1) length(3) body. Returns whether `bytes`
        /// ended at the end of one.
        mutating func parse(_ bytes: Data) -> Bool {
            bytes.withByteReader { reader in
                while let messageType = reader.nextUInt8() {
                    // A capture or TCP segment often ends mid-message. Check
                    // before the throwing read so this normal case stays cheap.
                    guard let length = reader.nextUInt24(), length <= reader.remaining,
                        let body = try? reader.readBytes(of: bytes, length)
                    else { return false }
                    switch messageType {
                    case 1: if clientHello == nil { clientHello = TLSDecoder.parseClientHello(body) }
                    case 2:
                        // Prefer a real ServerHello over an earlier HelloRetryRequest
                        // when both appear in the same stream buffer.
                        if serverHello == nil || serverHello?.isHelloRetryRequest == true {
                            if let parsed = TLSDecoder.parseServerHello(body) {
                                serverHello = parsed
                            }
                        }
                    case 11:
                        if certificateDERs.isEmpty {
                            certificateDERs = TLSDecoder.parseCertificateMessage(body)
                        }
                    default: break
                    }
                }
                return true
            }
        }
    }

    // MARK: - Handshake bodies

    /// Both hello messages share a prefix: version(2) random(32)
    /// session_id<0..32>. Returns nil on underflow (tolerated, not fatal).
    private static func parseHelloPrefix(
        _ reader: inout RawByteReader, of body: Data
    ) -> (version: UInt16, random: Data, sessionID: Data)? {
        guard
            let version = reader.nextUInt16(),
            let random = try? reader.readBytes(of: body, 32),
            let sessionIDLength = reader.nextUInt8(),
            sessionIDLength <= 32,
            let sessionID = try? reader.readBytes(of: body, Int(sessionIDLength))
        else { return nil }
        return (version, random, sessionID)
    }

    static func parseClientHello(_ body: Data, isDTLS: Bool = false) -> TLSClientHello? {
        body.withByteReader { parseClientHello(&$0, of: body, isDTLS: isDTLS) }
    }

    private static func parseClientHello(
        _ reader: inout RawByteReader, of body: Data, isDTLS: Bool
    ) -> TLSClientHello? {
        guard let prefix = parseHelloPrefix(&reader, of: body) else { return nil }

        // DTLS ClientHello inserts `opaque cookie<0..2^8-1>` after session_id.
        if isDTLS {
            guard let cookieLen = reader.nextUInt8(), reader.nextReader(Int(cookieLen)) != nil
            else { return nil }
        }

        guard
            let cipherSuitesLength = reader.nextUInt16(),
            cipherSuitesLength % 2 == 0,
            var suites = reader.nextReader(Int(cipherSuitesLength)),
            let compressionCount = reader.nextUInt8(),
            let compressionMethods = reader.nextReader(Int(compressionCount))
        else { return nil }
        let cipherSuites = readUInt16s(&suites)

        // Extensions are optional in ancient hellos.
        var extensionTypes: [UInt16] = []
        var serverName: String?
        var alpnProtocols: [String] = []
        var firstALPNValue: Data?
        var supportedGroups: [UInt16] = []
        var ecPointFormats: [UInt8] = []
        var supportedVersions: [UInt16] = []
        var signatureAlgorithms: [UInt16] = []
        var keyShareGroups: [UInt16] = []
        var quicTransportParams: QUICTransportParameters?

        var extensions = extensionsReader(&reader)
        // Avoid allocating for absent, empty or incomplete extension headers.
        if extensions.remaining >= 4 { extensionTypes.reserveCapacity(24) }
        while let (type, content) = nextExtension(&extensions) {
            extensionTypes.append(type)
            var ext = content
            switch type {
            case 0:  // server_name: list length, then entries (type(1), length(2), name)
                if let listLen = ext.nextUInt16(), var names = ext.nextReader(Int(listLen)) {
                    while let nameType = names.nextUInt8(),
                        let nameLength = names.nextUInt16(),
                        let name = names.nextReader(Int(nameLength))
                    {
                        if nameType == 0 && serverName == nil {
                            serverName = String(decoding: name.rest, as: UTF8.self)
                            break
                        }
                    }
                }
            case 10:  // supported_groups
                supportedGroups = readUInt16List(&ext)
            case 11:  // ec_point_formats: length(1), bytes
                if let count = ext.nextUInt8(), let formats = ext.nextReader(Int(count)) {
                    ecPointFormats = byteList(formats.rest)
                }
            case 13:  // signature_algorithms
                signatureAlgorithms = readUInt16List(&ext)
            case 16:  // ALPN: list length(2), then length(1)-prefixed names
                if let listLen = ext.nextUInt16(), var list = ext.nextReader(Int(listLen)) {
                    // Match the complete length-prefixed list only. Later
                    // extensions can still append via array copy-on-write.
                    if alpnProtocols.isEmpty, list.rest.elementsEqual(httpOfferBytes) {
                        firstALPNValue = Data("h2".utf8)
                        alpnProtocols = httpOffers
                        continue
                    }
                    while let length = list.nextUInt8(), let name = list.nextReader(Int(length)) {
                        if alpnProtocols.isEmpty {
                            firstALPNValue = Data(name.rest)
                            // A second offer is common. Keep the reservation bounded
                            // even for a very long or malformed list.
                            if list.remaining > 0 { alpnProtocols.reserveCapacity(2) }
                        }
                        alpnProtocols.append(String(decoding: name.rest, as: UTF8.self))
                    }
                }
            case 43:  // supported_versions (client form): length(1), UInt16s
                if let listLen = ext.nextUInt8(), var list = ext.nextReader(Int(listLen)) {
                    let versions = list.rest.elementsEqual([3, 4, 3, 3])
                        ? modernVersions : readUInt16s(&list)
                    supportedVersions = supportedVersions.isEmpty ? versions : supportedVersions + versions
                }
            case 51:  // key_share (client form): client_shares length(2), then (group(2), key_exchange_len(2), bytes)
                if let listLen = ext.nextUInt16(), var list = ext.nextReader(Int(listLen)) {
                    while let group = list.nextUInt16(),
                        let keyLen = list.nextUInt16(),
                        list.nextReader(Int(keyLen)) != nil
                    {
                        if keyShareGroups.isEmpty && group == 29 && list.remaining == 0 {
                            keyShareGroups = singleX25519
                        } else {
                            keyShareGroups.append(group)
                        }
                    }
                }
            case 0x0039, 0xFFA5:  // quic_transport_parameters (RFC 9001 / legacy draft)
                quicTransportParams = QUICTransportParameters.parse(content)
            default:
                break
            }
        }

        return TLSClientHello(
            legacyVersion: prefix.version,
            random: prefix.random,
            sessionID: prefix.sessionID,
            cipherSuites: cipherSuites,
            compressionMethods: byteList(compressionMethods.rest),
            extensionTypes: extensionTypes,
            serverName: serverName,
            alpnProtocols: alpnProtocols,
            firstALPNValue: firstALPNValue,
            supportedGroups: supportedGroups,
            ecPointFormats: ecPointFormats,
            supportedVersions: supportedVersions,
            signatureAlgorithms: signatureAlgorithms,
            keyShareGroups: keyShareGroups,
            quicTransportParameters: quicTransportParams
        )
    }

    static func parseServerHello(_ body: Data) -> TLSServerHello? {
        body.withByteReader { parseServerHello(&$0, of: body) }
    }

    private static func parseServerHello(
        _ reader: inout RawByteReader, of body: Data
    ) -> TLSServerHello? {
        guard let prefix = parseHelloPrefix(&reader, of: body),
            let cipherSuite = reader.nextUInt16(),
            let compressionMethod = reader.nextUInt8()
        else { return nil }

        var extensionTypes: [UInt16] = []
        var alpnProtocol: String?
        var alpnValue: Data?
        var supportedVersion: UInt16?
        var keyShareGroup: UInt16?
        var quicTransportParams: QUICTransportParameters?

        var extensions = extensionsReader(&reader)
        // Defer allocating until the second type so both common shapes
        // can reuse immutable storage. Preserve wire order and duplicates.
        var firstType: UInt16?
        while let (type, content) = nextExtension(&extensions) {
            if let firstType {
                if extensionTypes.isEmpty {
                    extensionTypes = firstType == 43 && type == 51 && extensions.remaining == 0
                        ? serverPair : [firstType, type]
                } else {
                    extensionTypes.append(type)
                }
            } else {
                firstType = type
            }
            var ext = content
            switch type {
            case 16:
                if let listLen = ext.nextUInt16(), var list = ext.nextReader(Int(listLen)),
                    let length = list.nextUInt8(), let name = list.nextReader(Int(length))
                {
                    alpnProtocol = String(decoding: name.rest, as: UTF8.self)
                    alpnValue = Data(name.rest)
                }
            case 43:  // supported_versions (server form): a single UInt16
                supportedVersion = ext.nextUInt16()
            case 51:  // key_share (server form): group(2) [+ key_exchange_len(2) + bytes]
                keyShareGroup = ext.nextUInt16()
            case 0x0039, 0xFFA5:
                quicTransportParams = QUICTransportParameters.parse(content)
            default:
                break
            }
        }

        if extensionTypes.isEmpty, let firstType {
            extensionTypes = firstType == 0xFF01 ? renegotiation : [firstType]
        }
        return TLSServerHello(
            legacyVersion: prefix.version,
            random: prefix.random,
            sessionID: prefix.sessionID,
            cipherSuite: cipherSuite,
            compressionMethod: compressionMethod,
            extensionTypes: extensionTypes,
            alpnProtocol: alpnProtocol,
            alpnValue: alpnValue,
            supportedVersion: supportedVersion,
            keyShareGroup: keyShareGroup,
            quicTransportParameters: quicTransportParams
        )
    }

    /// Certificate (TLS ≤ 1.2, RFC 5246 §7.4.2): total length(3), then
    /// length(3)-prefixed DER blobs. (TLS 1.3 encrypts its certificates, so
    /// they are not visible to passive capture at all.)
    static func parseCertificateMessage(_ body: Data) -> [Data] {
        var reader = ByteReader(body)
        guard let totalLength = try? reader.readUInt24(),
            let listData = try? reader.readBytes(Int(totalLength))
        else { return [] }
        var list = ByteReader(listData)
        var certificates: [Data] = []
        while list.remaining >= 3 {
            guard let length = try? list.readUInt24(),
                let der = try? list.readBytes(Int(length))
            else { break }
            if certificates.isEmpty && list.remaining >= 3 { certificates.reserveCapacity(2) }
            certificates.append(der)
        }
        return certificates
    }

    /// A reader over the extensions block (total length(2), then entries);
    /// empty when absent or malformed.
    private static func extensionsReader(_ reader: inout RawByteReader) -> RawByteReader {
        reader.nextUInt16().flatMap { reader.nextReader(Int($0)) }
            ?? RawByteReader(bytes: UnsafeRawBufferPointer(start: nil, count: 0))
    }

    /// The next extension of a block: type(2) length(2) value.
    @inline(__always)
    private static func nextExtension(
        _ extensions: inout RawByteReader
    ) -> (type: UInt16, content: RawByteReader)? {
        guard let type = extensions.nextUInt16(),
            let length = extensions.nextUInt16(),
            let content = extensions.nextReader(Int(length))
        else { return nil }
        return (type, content)
    }

    /// A list of integers behind its length(2).
    private static func readUInt16List(_ reader: inout RawByteReader) -> [UInt16] {
        guard let listLength = reader.nextUInt16(),
            var list = reader.nextReader(Int(listLength))
        else { return [] }
        return readUInt16s(&list)
    }

    /// Every whole integer left in `reader`.
    private static func readUInt16s(_ reader: inout RawByteReader) -> [UInt16] {
        var values: [UInt16] = []
        values.reserveCapacity(reader.remaining / 2)
        while let value = reader.nextUInt16() { values.append(value) }
        return values
    }
}

/// Whether a TLS code point is a GREASE value (RFC 8701): both bytes equal
/// and ending in nibble `0xA` (0x0A0A, 0x1A1A, … 0xFAFA). Excluded from JA3
/// so randomized GREASE doesn't churn the hash.
func isGREASE(_ value: UInt16) -> Bool {
    value >> 8 == value & 0xFF && value & 0x0F == 0x0A
}

func md5Hex(_ string: String) -> String {
    BufferWriter.md5(capacity: string.utf8.count) { $0.append(string) }
}

// MARK: - Serialization

/// Replay the decoded layer bytes without synthesizing fields or changing record contents.
extension TLS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
