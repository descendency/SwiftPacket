import Foundation

/// What the data of a DNS record means, for all types in common use.
public enum DNSRecordContent: Sendable, Hashable {
    case address(IPv4Address)
    case ipv6Address(IPv6Address)
    /// The name in an NS, CNAME, PTR or DNAME record.
    case name(String)
    case soa(DNSSOARecord)
    case mx(DNSMXRecord)
    case texts([String])
    case srv(DNSSRVRecord)
    case caa(DNSCAARecord)
    /// SVCB or HTTPS.
    case service(DNSSVCBRecord)
    case hostInformation(cpu: String, system: String)
    case responsiblePerson(mailbox: String, textName: String)
    case afsDatabase(subtype: UInt16, host: String)
    /// Degrees, and metres above the reference ellipsoid (RFC 1876).
    case location(latitude: Double, longitude: Double, altitude: Double, size: Double, horizontalPrecision: Double, verticalPrecision: Double)
    case namingAuthority(NamingAuthority)
    case keyExchanger(preference: UInt16, host: String)
    case certificate(type: UInt16, keyTag: UInt16, algorithm: UInt8, Data)
    /// DS or CDS.
    case delegationSigner(keyTag: UInt16, algorithm: UInt8, digestType: UInt8, digest: Data)
    /// DNSKEY or CDNSKEY.
    case publicKey(PublicKey)
    case signature(Signature)
    /// The next name of the zone, and the types that this one has.
    case nextSecure(next: String, types: [UInt16])
    case nextSecure3(NextSecure3)
    case nextSecure3Parameters(algorithm: UInt8, flags: UInt8, iterations: UInt16, salt: Data)
    case sshFingerprint(algorithm: UInt8, type: UInt8, Data)
    case dhcpIdentifier(type: UInt16, digestType: UInt8, digest: Data)
    /// TLSA or SMIMEA.
    case certificateAssociation(usage: UInt8, selector: UInt8, matchingType: UInt8, Data)
    case openPGPKey(Data)
    case childSynchronization(serial: UInt32, flags: UInt16, types: [UInt16])
    case zoneDigest(serial: UInt32, scheme: UInt8, algorithm: UInt8, digest: Data)
    case hardwareAddress(Data)
    case uri(priority: UInt16, weight: UInt16, target: String)
    case addressPrefixes([AddressPrefix])
    case transactionSignature(TransactionSignature)
    /// A record of another type, or one that breaks its format.
    case other(Data)

    public struct NamingAuthority: Sendable, Hashable {
        public let order: UInt16
        public let preference: UInt16
        public let flags: String
        public let services: String
        public let regularExpression: String
        public let replacement: String
    }
    public struct PublicKey: Sendable, Hashable {
        /// 256 for a zone key and 257 for one that signs keys.
        public let flags: UInt16
        public let `protocol`: UInt8
        public let algorithm: UInt8
        public let key: Data
        /// The number by which signatures name the key (RFC 4034 appendix B).
        public var keyTag: UInt16 {
            let bytes = [UInt8(flags >> 8), UInt8(flags & 255), self.protocol, algorithm] + key
            let sum = bytes.enumerated().reduce(UInt32(0)) { $0 + UInt32($1.element) << ($1.offset % 2 == 0 ? 8 : 0) }
            return UInt16(truncatingIfNeeded: sum + sum >> 16)
        }
    }
    public struct Signature: Sendable, Hashable {
        public let typeCovered: UInt16
        public let algorithm: UInt8
        public let labels: UInt8
        public let originalTTL: UInt32
        /// Seconds since 1970, as is ``inception``.
        public let expiration: UInt32
        public let inception: UInt32
        public let keyTag: UInt16
        public let signer: String
        public let signature: Data
    }
    public struct NextSecure3: Sendable, Hashable {
        public let algorithm: UInt8
        public let flags: UInt8
        public let iterations: UInt16
        public let salt: Data
        public let nextHash: Data
        public let types: [UInt16]
    }
    public struct AddressPrefix: Sendable, Hashable {
        /// 1 for IPv4 and 2 for IPv6.
        public let family: UInt16
        public let length: UInt8
        public let isNegated: Bool
        /// Without zero bytes at the end.
        public let address: Data
    }
    public struct TransactionSignature: Sendable, Hashable {
        public let algorithm: String
        /// Seconds since 1970.
        public let time: UInt64
        public let fudge: UInt16
        public let code: Data
        public let originalID: UInt16
        public let error: UInt16
        public let otherData: Data
    }
}

/// An option of the OPT record.
public enum DNSEDNSOption: Sendable, Hashable {
    case nameServerIdentifier(Data)
    /// `address` has as many bytes as `sourcePrefix` needs. The family is 1 for IPv4 and 2 for IPv6.
    case clientSubnet(family: UInt16, sourcePrefix: UInt8, scopePrefix: UInt8, address: Data)
    case cookie(client: Data, server: Data)
    /// The idle time that a server allows, in units of 100 ms. A client sends none.
    case keepalive(timeout: UInt16?)
    case padding(Int)
    case extendedError(code: UInt16, text: String)
    case other(code: UInt16, Data)

    init(code: UInt16, _ bytes: Data) {
        var reader = ByteReader(bytes)
        switch code {
        case 3: self = .nameServerIdentifier(bytes)
        case 8:
            guard let family = try? reader.readUInt16(), let source = try? reader.readUInt8(), let scope = try? reader.readUInt8()
            else { self = .other(code: code, bytes); return }
            self = .clientSubnet(family: family, sourcePrefix: source, scopePrefix: scope, address: reader.readRemaining())
        case 10 where bytes.count >= 8:
            self = .cookie(client: bytes.prefix(8), server: bytes.dropFirst(8))
        case 11 where bytes.isEmpty || bytes.count == 2: self = .keepalive(timeout: try? reader.readUInt16())
        case 12: self = .padding(bytes.count)
        case 15 where bytes.count >= 2:
            let number = (try? reader.readUInt16()) ?? 0
            self = .extendedError(code: number, text: String(decoding: reader.readRemaining().prefix { $0 != 0 }, as: UTF8.self))
        default: self = .other(code: code, bytes)
        }
    }

    static func list(_ bytes: Data) -> [DNSEDNSOption] {
        var reader = ByteReader(bytes)
        var list: [DNSEDNSOption] = []
        while let code = try? reader.readUInt16(), let length = try? reader.readUInt16(),
            let value = try? reader.readBytes(Int(length)) {
            list.append(DNSEDNSOption(code: code, value))
        }
        return list
    }
}

extension DNSResourceRecord {
    /// The meaning of ``rdata``.
    ///
    /// The few old types that may shorten names with pointers into the message need
    /// ``DNS/content(of:)`` for that.
    public var content: DNSRecordContent { content(in: nil) }

    func content(in message: Data?) -> DNSRecordContent {
        (try? parse(message)) ?? .other(rdata)
    }

    private func parse(_ message: Data?) throws -> DNSRecordContent? {
        if let ipv4 { return .address(ipv4) }
        if let ipv6 { return .ipv6Address(ipv6) }
        if let targetName { return .name(targetName) }
        if let soa { return .soa(soa) }
        if let mx { return .mx(mx) }
        if let txtStrings { return .texts(txtStrings) }
        if let srv { return .srv(srv) }
        if let caa { return .caa(caa) }
        if let svcb { return .service(svcb) }

        var reader = ByteReader(rdata)
        func name() throws -> String {
            var labels: [String] = []
            while true {
                let length = try reader.readUInt8()
                if length == 0 { return labels.joined(separator: ".") }
                if length >= 0xc0 {
                    let place = Int(length & 0x3f) << 8 | Int(try reader.readUInt8())
                    guard let message else { throw DecodingError.malformed("A name points outside its record") }
                    labels.append(try DNSDecoder.parseName(message, at: message.startIndex + place).name)
                    return labels.joined(separator: ".")
                }
                labels.append(String(decoding: try reader.readBytes(Int(length)), as: UTF8.self))
            }
        }
        func text() throws -> String { String(decoding: try reader.readBytes(Int(reader.readUInt8())), as: UTF8.self) }
        func types() throws -> [UInt16] {
            var list: [UInt16] = []
            while !reader.isAtEnd {
                let window = UInt16(try reader.readUInt8())
                let bitmap = try reader.readBytes(Int(reader.readUInt8()))
                for (index, byte) in bitmap.enumerated() {
                    for bit in 0..<8 where byte & (0x80 >> UInt8(bit)) != 0 { list.append(window << 8 | UInt16(index * 8 + bit)) }
                }
            }
            return list
        }

        switch type {
        case 13: return .hostInformation(cpu: try text(), system: try text())
        case 17: return .responsiblePerson(mailbox: try name(), textName: try name())
        case 18: return .afsDatabase(subtype: try reader.readUInt16(), host: try name())
        case 29:
            guard try reader.readUInt8() == 0 else { return nil }
            /// A digit and a power of ten, in centimetres.
            func metres() throws -> Double {
                let byte = try reader.readUInt8()
                return (0..<(byte & 15)).reduce(Double(byte >> 4)) { value, _ in value * 10 } / 100
            }
            let (size, horizontal, vertical) = (try metres(), try metres(), try metres())
            /// Thousandths of a second of arc from 2^31.
            func degrees() throws -> Double { (Double(try reader.readUInt32()) - 2_147_483_648) / 3_600_000 }
            return .location(
                latitude: try degrees(), longitude: try degrees(), altitude: Double(try reader.readUInt32()) / 100 - 100_000,
                size: size, horizontalPrecision: horizontal, verticalPrecision: vertical)
        case 35:
            return .namingAuthority(
                .init(
                    order: try reader.readUInt16(), preference: try reader.readUInt16(), flags: try text(),
                    services: try text(), regularExpression: try text(), replacement: try name()))
        case 36: return .keyExchanger(preference: try reader.readUInt16(), host: try name())
        case 37:
            return .certificate(
                type: try reader.readUInt16(), keyTag: try reader.readUInt16(), algorithm: try reader.readUInt8(),
                reader.readRemaining())
        case 39: return .name(try name())
        case 42:
            var list: [DNSRecordContent.AddressPrefix] = []
            while !reader.isAtEnd {
                let (family, length, size) = (try reader.readUInt16(), try reader.readUInt8(), try reader.readUInt8())
                list.append(
                    .init(
                        family: family, length: length, isNegated: size & 0x80 != 0,
                        address: try reader.readBytes(Int(size & 0x7f))))
            }
            return .addressPrefixes(list)
        case 43, 59:
            return .delegationSigner(
                keyTag: try reader.readUInt16(), algorithm: try reader.readUInt8(), digestType: try reader.readUInt8(),
                digest: reader.readRemaining())
        case 44:
            return .sshFingerprint(algorithm: try reader.readUInt8(), type: try reader.readUInt8(), reader.readRemaining())
        case 46:
            return .signature(
                .init(
                    typeCovered: try reader.readUInt16(), algorithm: try reader.readUInt8(), labels: try reader.readUInt8(),
                    originalTTL: try reader.readUInt32(), expiration: try reader.readUInt32(),
                    inception: try reader.readUInt32(), keyTag: try reader.readUInt16(), signer: try name(),
                    signature: reader.readRemaining()))
        case 47: return .nextSecure(next: try name(), types: try types())
        case 48, 60:
            return .publicKey(
                .init(
                    flags: try reader.readUInt16(), protocol: try reader.readUInt8(), algorithm: try reader.readUInt8(),
                    key: reader.readRemaining()))
        case 49:
            return .dhcpIdentifier(
                type: try reader.readUInt16(), digestType: try reader.readUInt8(), digest: reader.readRemaining())
        case 50:
            return .nextSecure3(
                .init(
                    algorithm: try reader.readUInt8(), flags: try reader.readUInt8(), iterations: try reader.readUInt16(),
                    salt: try reader.readBytes(Int(reader.readUInt8())), nextHash: try reader.readBytes(Int(reader.readUInt8())),
                    types: try types()))
        case 51:
            return .nextSecure3Parameters(
                algorithm: try reader.readUInt8(), flags: try reader.readUInt8(), iterations: try reader.readUInt16(),
                salt: try reader.readBytes(Int(reader.readUInt8())))
        case 52, 53:
            return .certificateAssociation(
                usage: try reader.readUInt8(), selector: try reader.readUInt8(), matchingType: try reader.readUInt8(),
                reader.readRemaining())
        case 61: return .openPGPKey(rdata)
        case 62:
            return .childSynchronization(serial: try reader.readUInt32(), flags: try reader.readUInt16(), types: try types())
        case 63:
            return .zoneDigest(
                serial: try reader.readUInt32(), scheme: try reader.readUInt8(), algorithm: try reader.readUInt8(),
                digest: reader.readRemaining())
        case 108 where rdata.count == 6, 109 where rdata.count == 8: return .hardwareAddress(rdata)
        case 250:
            let algorithm = try name()
            let time = try reader.readUnsigned(6)
            return .transactionSignature(
                .init(
                    algorithm: algorithm, time: time, fudge: try reader.readUInt16(),
                    code: try reader.readBytes(Int(reader.readUInt16())), originalID: try reader.readUInt16(),
                    error: try reader.readUInt16(), otherData: try reader.readBytes(Int(reader.readUInt16()))))
        case 256:
            return .uri(
                priority: try reader.readUInt16(), weight: try reader.readUInt16(),
                target: String(decoding: reader.readRemaining(), as: UTF8.self))
        default: return nil
        }
    }
}

extension DNS {
    /// The meaning of the data of one of the records of this message.
    public func content(of record: DNSResourceRecord) -> DNSRecordContent {
        record.content(in: layerContents.isEmpty ? nil : layerContents)
    }
}
