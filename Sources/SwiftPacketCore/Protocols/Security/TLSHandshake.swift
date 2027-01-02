import Foundation

/// One message of a handshake with all its fields (RFC 8446 §4, RFC 5246 §7.4).
public enum TLSHandshakeMessage: Sendable, Equatable {
    /// The server of an old version asks the client to start again.
    case helloRequest
    case clientHello(TLSHandshakeHello)
    case serverHello(TLSHandshakeHello)
    case newSessionTicket(TLSSessionTicket)
    case endOfEarlyData
    case encryptedExtensions([TLSExtension])
    case certificate(context: Data, [TLSCertificateEntry])
    /// The same after its expansion (RFC 8879).
    case compressedCertificate(algorithm: UInt16, context: Data, [TLSCertificateEntry])
    case serverKeyExchange(TLSServerKeyExchange)
    case certificateRequest(TLSCertificateRequest)
    case serverHelloDone
    /// Versions before 1.2 have no scheme.
    case certificateVerify(scheme: UInt16?, signature: Data)
    /// An encrypted secret, a public key or a name, as the cipher suite says.
    case clientKeyExchange(Data)
    case finished(Data)
    /// A stapled answer about the certificate.
    case certificateStatus(TLSCertificateStatus)
    case keyUpdate(asksForUpdate: Bool)
    case other(type: UInt8, Data)
}

/// A ClientHello or ServerHello with its extensions in order. ``TLSClientHello`` and ``TLSServerHello``
/// have the values of the common ones.
public struct TLSHandshakeHello: Sendable, Equatable {
    public let legacyVersion: UInt16
    public let random: Data
    public let sessionID: Data
    /// The offered suites, or the one that the server chose.
    public let cipherSuites: [UInt16]
    public let compressionMethods: [UInt8]
    public let extensions: [TLSExtension]

    public var isRetryRequest: Bool { random == TLSServerHello.helloRetryRequestRandom }
    public subscript(_ type: UInt16) -> TLSExtension? { extensions.first { $0.type == type } }
    /// The version that the server chose.
    public var chosenVersion: UInt16 {
        if case .chosenVersion(let version)? = self[43]?.content { version } else { legacyVersion }
    }
}

public struct TLSSessionTicket: Sendable, Equatable {
    /// Seconds.
    public let lifetime: UInt32
    /// Version 1.3 hides the age of a ticket with this number.
    public let ageMask: UInt32?
    public let nonce: Data
    public let ticket: Data
    public let extensions: [TLSExtension]
}

public struct TLSCertificateEntry: Sendable, Equatable {
    public let der: Data
    /// Version 1.3 adds the status and the timestamps of a certificate here.
    public let extensions: [TLSExtension]
    public var certificate: X509Certificate? { try? X509Certificate(der: der) }
}

public struct TLSCertificateRequest: Sendable, Equatable {
    public let context: Data
    /// Only before version 1.3, as ``authorities``. Later versions use extensions.
    public let certificateTypes: [UInt8]
    public let signatureSchemes: [UInt16]
    /// Encoded names of the accepted issuers.
    public let authorities: [Data]
    public let extensions: [TLSExtension]
}

public struct TLSServerKeyExchange: Sendable, Equatable {
    public enum Parameters: Sendable, Equatable {
        case ellipticCurve(group: UInt16, key: Data)
        case finiteField(prime: Data, generator: Data, key: Data)
        case sharedKey(hint: String)
        case other(Data)
    }
    public let parameters: Parameters
    /// `nil` if the version has no such field.
    public let scheme: UInt16?
    public let signature: Data
}

/// The outer layer of an OCSP answer (RFC 6960 §4.2.1).
public struct TLSCertificateStatus: Sendable, Equatable {
    /// Zero for success.
    public let status: UInt8
    /// The answer with its signature.
    public let answer: Data
    /// The whole message.
    public let der: Data
    /// The message with its fields.
    public var response: OCSPResponse? { OCSPResponse(der: der) }

    init?(_ data: Data) {
        guard let element = try? ASN1Element.parse(data), let parts = try? element.children(), let first = parts.first,
            first.isUniversal(ASN1Element.tagEnumerated), let status = first.content.first
        else { return nil }
        self.status = status
        der = data
        let answer = try? parts.dropFirst().first?.children().first?.children()
        self.answer = answer?.count == 2 ? answer![1].content : Data()
    }
}

/// A promise of a log to publish the certificate (RFC 6962 §3.2).
public struct TLSCertificateTimestamp: Sendable, Equatable {
    public let logID: Data
    public let time: Date
    public let scheme: UInt16
    public let signature: Data
}

public struct TLSKeyShare: Sendable, Equatable {
    public let group: UInt16
    public let key: Data
}

public struct TLSExtension: Sendable, Equatable {
    /// The message that holds the extension, which decides its format.
    public enum Place: Sendable { case clientHello, serverHello, retryRequest, encryptedExtensions, certificate, certificateRequest, ticket }

    public enum Content: Sendable, Equatable {
        case serverName(String?)
        /// 1 asks for an OCSP answer.
        case statusRequest(type: UInt8)
        case status(TLSCertificateStatus)
        case supportedGroups([UInt16])
        case pointFormats([UInt8])
        case signatureSchemes([UInt16])
        case applicationProtocols([String])
        case certificateTimestamps([TLSCertificateTimestamp])
        case padding(Int)
        /// An extension without a value, such as `encrypt_then_mac`.
        case flag
        case compressionAlgorithms([UInt16])
        case recordSizeLimit(UInt16)
        case sessionTicket(Data)
        case offeredKeys([(identity: Data, age: UInt32)], binders: [Data])
        case chosenKey(index: UInt16)
        case earlyDataLimit(UInt32)
        case supportedVersions([UInt16])
        case chosenVersion(UInt16)
        case cookie(Data)
        /// 0 for the known key alone and 1 with a new key exchange.
        case keyExchangeModes([UInt8])
        case authorities([Data])
        case keyShares([TLSKeyShare])
        /// The server asks for a key of this group.
        case wantedGroup(UInt16)
        case renegotiation(Data)
        /// The real hello is encrypted with a key that the client found in DNS.
        case encryptedHello(configuration: UInt8, encapsulatedKey: Data, payload: Data)
        case quicParameters(QUICTransportParameters)
        /// Reserved so that servers stay tolerant.
        case grease
        case other(Data)

        public static func == (left: Content, right: Content) -> Bool {
            switch (left, right) {
            case (.serverName(let a), .serverName(let b)): a == b
            case (.statusRequest(let a), .statusRequest(let b)): a == b
            case (.status(let a), .status(let b)): a == b
            case (.pointFormats(let a), .pointFormats(let b)), (.keyExchangeModes(let a), .keyExchangeModes(let b)): a == b
            case (.supportedGroups(let a), .supportedGroups(let b)), (.signatureSchemes(let a), .signatureSchemes(let b)),
                (.compressionAlgorithms(let a), .compressionAlgorithms(let b)),
                (.supportedVersions(let a), .supportedVersions(let b)):
                a == b
            case (.applicationProtocols(let a), .applicationProtocols(let b)): a == b
            case (.certificateTimestamps(let a), .certificateTimestamps(let b)): a == b
            case (.padding(let a), .padding(let b)): a == b
            case (.recordSizeLimit(let a), .recordSizeLimit(let b)), (.chosenKey(let a), .chosenKey(let b)),
                (.chosenVersion(let a), .chosenVersion(let b)), (.wantedGroup(let a), .wantedGroup(let b)):
                a == b
            case (.sessionTicket(let a), .sessionTicket(let b)), (.cookie(let a), .cookie(let b)),
                (.renegotiation(let a), .renegotiation(let b)), (.other(let a), .other(let b)):
                a == b
            case (.offeredKeys(let a, let b), .offeredKeys(let c, let d)):
                b == d && a.elementsEqual(c) { $0.identity == $1.identity && $0.age == $1.age }
            case (.earlyDataLimit(let a), .earlyDataLimit(let b)): a == b
            case (.authorities(let a), .authorities(let b)): a == b
            case (.keyShares(let a), .keyShares(let b)): a == b
            case (.encryptedHello(let a, let b, let c), .encryptedHello(let d, let e, let f)): a == d && b == e && c == f
            case (.quicParameters(let a), .quicParameters(let b)): a == b
            case (.flag, .flag), (.grease, .grease): true
            default: false
            }
        }
    }

    public let type: UInt16
    public let value: Data
    public let content: Content

    private static let names: [UInt16: String] = [
        0: "server_name", 1: "max_fragment_length", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
        13: "signature_algorithms", 14: "use_srtp", 15: "heartbeat", 16: "alpn", 18: "signed_certificate_timestamp",
        19: "client_certificate_type", 20: "server_certificate_type", 21: "padding", 22: "encrypt_then_mac",
        23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit", 34: "delegated_credential",
        35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
        45: "psk_key_exchange_modes", 47: "certificate_authorities", 48: "oid_filters", 49: "post_handshake_auth",
        50: "signature_algorithms_cert", 51: "key_share", 57: "quic_transport_parameters",
        0xFE0D: "encrypted_client_hello", 0xFF01: "renegotiation_info",
    ]
    /// The registered name, or `grease` for the values of RFC 8701.
    public var name: String? { isGREASE(type) ? "grease" : Self.names[type] }

    init(type: UInt16, value: Data, in place: Place) {
        (self.type, self.value) = (type, value)
        content = (try? Self.parse(type, value, place)) ?? .other(value)
    }

    private static func parse(_ type: UInt16, _ value: Data, _ place: Place) throws -> Content? {
        if isGREASE(type) { return .grease }
        var reader = ByteReader(value)
        func numbers(_ list: Data) throws -> [UInt16] {
            var reader = ByteReader(list)
            return try readList(list.count / 2) { _ in try reader.readUInt16() }
        }
        func lists(_ all: Data, wide: Bool) throws -> [Data] {
            var (reader, result) = (ByteReader(all), [Data]())
            while !reader.isAtEnd { result.append(wide ? try reader.readVector16() : try reader.readVector8()) }
            return result
        }
        let fromClient = place == .clientHello
        switch type {
        case 0:
            if value.isEmpty { return .serverName(nil) }
            var list = ByteReader(try reader.readVector16())
            guard try list.readUInt8() == 0 else { return nil }
            return .serverName(String(decoding: try list.readVector16(), as: UTF8.self))
        case 5:
            if value.isEmpty { return .flag }
            let kind = try reader.readUInt8()
            if place == .certificate { return TLSCertificateStatus(try reader.readVector24()).map(Content.status) }
            return .statusRequest(type: kind)
        case 10: return .supportedGroups(try numbers(try reader.readVector16()))
        case 11: return .pointFormats(Array(try reader.readVector8()))
        case 13, 50: return .signatureSchemes(try numbers(try reader.readVector16()))
        case 16:
            return .applicationProtocols(try lists(try reader.readVector16(), wide: false).map { String(decoding: $0, as: UTF8.self) })
        case 18:
            if value.isEmpty { return .flag }
            return .certificateTimestamps(
                try lists(try reader.readVector16(), wide: true).map {
                    var entry = ByteReader($0)
                    guard try entry.readUInt8() == 0 else { throw DecodingError.malformed("An unknown certificate timestamp") }
                    let (log, time) = (try entry.readBytes(32), try entry.readUInt64())
                    _ = try entry.readVector16()
                    return TLSCertificateTimestamp(
                        logID: log, time: Date(timeIntervalSince1970: Double(time) / 1000), scheme: try entry.readUInt16(),
                        signature: try entry.readVector16())
                })
        case 21: return .padding(value.count)
        case 22, 23, 49: return value.isEmpty ? .flag : nil
        case 27: return .compressionAlgorithms(try numbers(try reader.readVector8()))
        case 28: return .recordSizeLimit(try reader.readUInt16())
        case 35: return .sessionTicket(value)
        case 41:
            if !fromClient { return .chosenKey(index: try reader.readUInt16()) }
            var (keys, list) = ([(identity: Data, age: UInt32)](), ByteReader(try reader.readVector16()))
            while !list.isAtEnd { keys.append((try list.readVector16(), try list.readUInt32())) }
            return .offeredKeys(keys, binders: try lists(try reader.readVector16(), wide: false))
        case 42: return place == .ticket ? .earlyDataLimit(try reader.readUInt32()) : value.isEmpty ? .flag : nil
        case 43:
            return fromClient ? .supportedVersions(try numbers(try reader.readVector8())) : .chosenVersion(try reader.readUInt16())
        case 44: return .cookie(try reader.readVector16())
        case 45: return .keyExchangeModes(Array(try reader.readVector8()))
        case 47: return .authorities(try lists(try reader.readVector16(), wide: true))
        case 51:
            if place == .retryRequest { return .wantedGroup(try reader.readUInt16()) }
            if !fromClient { return .keyShares([TLSKeyShare(group: try reader.readUInt16(), key: try reader.readVector16())]) }
            var (shares, list) = ([TLSKeyShare](), ByteReader(try reader.readVector16()))
            while !list.isAtEnd { shares.append(TLSKeyShare(group: try list.readUInt16(), key: try list.readVector16())) }
            return .keyShares(shares)
        case 57, 0xFFA5: return .quicParameters(QUICTransportParameters.parse(value))
        case 0xFF01: return .renegotiation(try reader.readVector8())
        case 0xFE0D where fromClient:
            guard try reader.readUInt8() == 0 else { return nil }
            try reader.skip(4)
            return .encryptedHello(
                configuration: try reader.readUInt8(), encapsulatedKey: try reader.readVector16(), payload: try reader.readVector16())
        default: return nil
        }
    }

    static func list(_ data: Data, in place: Place) throws -> [TLSExtension] {
        var (result, reader) = ([TLSExtension](), ByteReader(data))
        while !reader.isAtEnd {
            let type = try reader.readUInt16()
            result.append(TLSExtension(type: type, value: try reader.readVector16(), in: place))
        }
        return result
    }
}

extension ByteReader {
    /// Bytes behind their count of one byte.
    mutating func readVector8() throws -> Data { try readBytes(Int(readUInt8())) }
    mutating func readVector16() throws -> Data { try readBytes(Int(readUInt16())) }
    mutating func readVector24() throws -> Data { try readBytes(Int(readUInt24())) }
}

/// Joins the handshake records of one side of a connection into messages.
///
/// Give both readers of a connection the version and the suite from the ServerHello, since the
/// formats depend on them.
public struct TLSHandshakeReader: Sendable {
    public var version: UInt16?
    public var cipherSuite: UInt16?
    /// The most that a compressed certificate may grow to.
    public var maximumCertificateLength = 1 << 20
    private var rest = Data()

    public init(version: UInt16? = nil, cipherSuite: UInt16? = nil) { (self.version, self.cipherSuite) = (version, cipherSuite) }

    /// The bytes of a message that is not complete yet.
    public var pendingBytes: Int { rest.count }

    /// The messages that end in the content of the next record. ``TLSHandshakeMessage/other(type:_:)``
    /// holds one that breaks its format.
    public mutating func receive(_ bytes: Data) -> [TLSHandshakeMessage] {
        var result = [TLSHandshakeMessage]()
        rest += bytes
        while rest.count >= 4 {
            var reader = ByteReader(rest)
            guard let type = try? reader.readUInt8(), let body = try? reader.readVector24() else { break }
            let message = (try? parse(type, body)) ?? .other(type: type, body)
            if case .serverHello(let hello) = message {
                version = hello.chosenVersion
                cipherSuite = hello.cipherSuites.first
            }
            result.append(message)
            rest = rest.dropFirst(4 + body.count)
        }
        // A slice would keep all earlier bytes alive.
        rest = Data(rest)
        return result
    }

    private var isModern: Bool { version == 0x0304 }

    private func parse(_ type: UInt8, _ body: Data) throws -> TLSHandshakeMessage? {
        var reader = ByteReader(body)
        switch type {
        case 0: return .helloRequest
        case 1: return .clientHello(try hello(&reader, fromClient: true))
        case 2: return .serverHello(try hello(&reader, fromClient: false))
        case 4:
            let lifetime = try reader.readUInt32()
            if !isModern {
                return .newSessionTicket(
                    TLSSessionTicket(lifetime: lifetime, ageMask: nil, nonce: Data(), ticket: try reader.readVector16(), extensions: []))
            }
            return .newSessionTicket(
                TLSSessionTicket(
                    lifetime: lifetime, ageMask: try reader.readUInt32(), nonce: try reader.readVector8(),
                    ticket: try reader.readVector16(), extensions: try TLSExtension.list(try reader.readVector16(), in: .ticket)))
        case 5: return .endOfEarlyData
        case 8: return .encryptedExtensions(try TLSExtension.list(try reader.readVector16(), in: .encryptedExtensions))
        case 11:
            let (context, entries) = try certificate(&reader)
            return .certificate(context: context, entries)
        case 12: return .serverKeyExchange(try keyExchange(&reader))
        case 13: return .certificateRequest(try request(&reader))
        case 14: return .serverHelloDone
        case 15:
            let scheme = (version ?? 0x0303) >= 0x0303 ? try reader.readUInt16() : nil
            return .certificateVerify(scheme: scheme, signature: try reader.readVector16())
        case 16: return .clientKeyExchange(body)
        case 20: return .finished(body)
        case 22:
            guard try reader.readUInt8() == 1 else { return nil }
            return TLSCertificateStatus(try reader.readVector24()).map(TLSHandshakeMessage.certificateStatus)
        case 24: return .keyUpdate(asksForUpdate: try reader.readUInt8() == 1)
        case 25:
            // Only zlib is here, and not Brotli and Zstandard.
            guard try reader.readUInt16() == 1 else { return nil }
            let length = Int(try reader.readUInt24())
            guard length <= maximumCertificateLength,
                let plain = Inflate.expand(try reader.readVector24(), .zlib, maximumLength: length), plain.count == length
            else { return nil }
            var inner = ByteReader(plain)
            let (context, entries) = try certificate(&inner)
            return .compressedCertificate(algorithm: 1, context: context, entries)
        default: return nil
        }
    }

    private func hello(_ reader: inout ByteReader, fromClient: Bool) throws -> TLSHandshakeHello {
        let (version, random, session) = (try reader.readUInt16(), try reader.readBytes(32), try reader.readVector8())
        let suites: [UInt16]
        let methods: [UInt8]
        if fromClient {
            var list = ByteReader(try reader.readVector16())
            suites = try readList(list.count / 2) { _ in try list.readUInt16() }
            methods = Array(try reader.readVector8())
        } else {
            (suites, methods) = ([try reader.readUInt16()], [try reader.readUInt8()])
        }
        let place = fromClient ? TLSExtension.Place.clientHello : random == TLSServerHello.helloRetryRequestRandom ? .retryRequest : .serverHello
        return TLSHandshakeHello(
            legacyVersion: version, random: random, sessionID: session, cipherSuites: suites, compressionMethods: methods,
            extensions: reader.isAtEnd ? [] : try TLSExtension.list(try reader.readVector16(), in: place))
    }

    private func certificate(_ reader: inout ByteReader) throws -> (context: Data, [TLSCertificateEntry]) {
        let context = isModern ? try reader.readVector8() : Data()
        var (list, entries) = (ByteReader(try reader.readVector24()), [TLSCertificateEntry]())
        while !list.isAtEnd {
            let der = try list.readVector24()
            entries.append(
                TLSCertificateEntry(der: der, extensions: isModern ? try TLSExtension.list(try list.readVector16(), in: .certificate) : []))
        }
        return (context, entries)
    }

    private func request(_ reader: inout ByteReader) throws -> TLSCertificateRequest {
        if isModern {
            let context = try reader.readVector8()
            let extensions = try TLSExtension.list(try reader.readVector16(), in: .certificateRequest)
            var (schemes, authorities) = ([UInt16](), [Data]())
            for item in extensions {
                if case .signatureSchemes(let list) = item.content, item.type == 13 { schemes = list }
                if case .authorities(let list) = item.content { authorities = list }
            }
            return TLSCertificateRequest(
                context: context, certificateTypes: [], signatureSchemes: schemes, authorities: authorities, extensions: extensions)
        }
        let types = Array(try reader.readVector8())
        var schemes = [UInt16]()
        if (version ?? 0x0303) == 0x0303 {
            var list = ByteReader(try reader.readVector16())
            schemes = try readList(list.count / 2) { _ in try list.readUInt16() }
        }
        var (list, authorities) = (ByteReader(try reader.readVector16()), [Data]())
        while !list.isAtEnd { authorities.append(try list.readVector16()) }
        return TLSCertificateRequest(
            context: Data(), certificateTypes: types, signatureSchemes: schemes, authorities: authorities, extensions: [])
    }

    private func keyExchange(_ reader: inout ByteReader) throws -> TLSServerKeyExchange {
        let kind = cipherSuite.map(TLSCipherSuite.keyExchange) ?? .other
        let parameters: TLSServerKeyExchange.Parameters
        switch kind {
        case .ecdhe:
            guard try reader.readUInt8() == 3 else { throw DecodingError.malformed("A curve without a name") }
            parameters = .ellipticCurve(group: try reader.readUInt16(), key: try reader.readVector8())
        case .dhe:
            parameters = .finiteField(prime: try reader.readVector16(), generator: try reader.readVector16(), key: try reader.readVector16())
        case .psk:
            return TLSServerKeyExchange(
                parameters: .sharedKey(hint: String(decoding: try reader.readVector16(), as: UTF8.self)), scheme: nil, signature: Data())
        case .rsa, .any, .other: return TLSServerKeyExchange(parameters: .other(reader.readRemaining()), scheme: nil, signature: Data())
        }
        if reader.isAtEnd { return TLSServerKeyExchange(parameters: parameters, scheme: nil, signature: Data()) }
        let scheme = (version ?? 0x0303) >= 0x0303 ? try reader.readUInt16() : nil
        return TLSServerKeyExchange(parameters: parameters, scheme: scheme, signature: try reader.readVector16())
    }
}

/// How the two sides of a connection agree on a secret.
public enum TLSKeyExchange: Sendable, Hashable {
    case rsa, dhe, ecdhe, psk
    /// The suites of version 1.3 go with every kind.
    case any
    case other
}

extension TLSCipherSuite {
    /// The kind that a known suite uses.
    public static func keyExchange(for suite: UInt16) -> TLSKeyExchange {
        let name = name(for: suite)
        if suite >> 8 == 0x13 { return .any }
        if name.hasPrefix("TLS_ECDHE_") && !name.contains("PSK") { return .ecdhe }
        if name.hasPrefix("TLS_DHE_") && !name.contains("PSK") { return .dhe }
        if name.hasPrefix("TLS_RSA_WITH") { return .rsa }
        return name.hasPrefix("TLS_PSK_") ? .psk : .other
    }
}
