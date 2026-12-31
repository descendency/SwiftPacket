import Foundation

/// A DNS question entry.
public struct DNSQuestion: Sendable, Hashable {
    public let name: String
    public let type: UInt16
    public let recordClass: UInt16

    public init(name: String, type: UInt16 = 1, recordClass: UInt16 = 1) {
        self.name = name
        self.type = type
        self.recordClass = recordClass
    }

    /// The mnemonic for ``type`` (`"A"`, `"AAAA"`, `"MX"`, …); unrecognized
    /// types render in the RFC 3597 style, e.g. `"TYPE4711"`.
    public var typeName: String { dnsRecordTypeName(type) }
}

/// The decoded RDATA of an `MX` record (type 15).
public struct DNSMXRecord: Sendable, Hashable {
    public let preference: UInt16
    public let exchange: String
}

/// The decoded RDATA of an `SRV` record (type 33, RFC 2782).
public struct DNSSRVRecord: Sendable, Hashable {
    public let priority: UInt16
    public let weight: UInt16
    public let port: UInt16
    public let target: String
}

/// The decoded RDATA of an `SOA` record (type 6).
public struct DNSSOARecord: Sendable, Hashable {
    public let primaryNameServer: String
    public let responsibleMailbox: String
    public let serial: UInt32
    public let refresh: UInt32
    public let retry: UInt32
    public let expire: UInt32
    public let minimumTTL: UInt32
}

/// The decoded RDATA of a `CAA` record (type 257, RFC 8659).
public struct DNSCAARecord: Sendable, Hashable {
    public let flags: UInt8
    public let tag: String
    public let value: String
    public var isIssuerCritical: Bool { (flags & 0x80) != 0 }
}

/// The decoded RDATA of an `SVCB` (type 64) or `HTTPS` (type 65) record (RFC 9460).
public struct DNSSVCBRecord: Sendable, Hashable {
    /// 0 = AliasMode, >0 = ServiceMode priority.
    public let priority: UInt16
    public let targetName: String
    /// Offered ALPN protocols (SvcParamKey 1), e.g. `["h3", "h2"]`.
    public let alpn: [String]
    /// Explicit port (SvcParamKey 3), if present.
    public let port: UInt16?
    /// IPv4 address hints (SvcParamKey 4).
    public let ipv4Hints: [IPv4Address]
    /// IPv6 address hints (SvcParamKey 6).
    public let ipv6Hints: [IPv6Address]
    /// Encrypted Client Hello config list (SvcParamKey 5), if present.
    public let echConfig: Data?
}

/// EDNS0 metadata extracted from an `OPT` pseudo-record (type 41, RFC 6891).
public struct DNSOPTInfo: Sendable, Hashable {
    /// Requestor's UDP payload size (stored in the OPT record's CLASS field).
    public let udpPayloadSize: UInt16
    /// Upper 8 bits of the extended 12-bit RCODE.
    public let extendedRcodeUpper: UInt8
    /// EDNS version (0 for EDNS0).
    public let version: UInt8
    /// DNSSEC OK (DO) bit.
    public let dnssecOK: Bool
    /// The options, in order.
    public let options: [DNSEDNSOption]
}

/// A DNS resource record, with common record data decoded where possible.
///
/// ``rdata`` always holds the raw bytes, so record types this library does not
/// decode structurally remain fully accessible.
public struct DNSResourceRecord: Sendable, Hashable {
    public let name: String
    public let type: UInt16
    public let recordClass: UInt16
    public let ttl: UInt32
    /// The raw record data (RDATA).
    public let rdata: Data

    /// The address for an `A` record (type 1).
    public let ipv4: IPv4Address?
    /// The address for an `AAAA` record (type 28).
    public let ipv6: IPv6Address?
    /// The target name for `CNAME`/`NS`/`PTR` records (types 5/2/12).
    public let targetName: String?
    /// The character strings of a `TXT` record (type 16).
    public let txtStrings: [String]?
    /// The decoded `MX` record data (type 15).
    public let mx: DNSMXRecord?
    /// The decoded `SRV` record data (type 33).
    public let srv: DNSSRVRecord?
    /// The decoded `SOA` record data (type 6).
    public let soa: DNSSOARecord?
    /// The decoded `CAA` record data (type 257).
    public let caa: DNSCAARecord?
    /// The decoded `SVCB`/`HTTPS` record data (types 64/65).
    public let svcb: DNSSVCBRecord?

    public init(
        name: String,
        type: UInt16,
        recordClass: UInt16 = 1,
        ttl: UInt32 = 60,
        rdata: Data
    ) {
        self.name = name
        self.type = type
        self.recordClass = recordClass
        self.ttl = ttl
        self.rdata = rdata
        self.ipv4 = type == 1 ? IPv4Address(rdata) : nil
        self.ipv6 = type == 28 ? IPv6Address(rdata) : nil
        self.targetName = nil
        self.txtStrings = type == 16 ? DNSDecoder.parseTXT(rdata) : nil
        self.mx = nil
        self.srv = nil
        self.soa = nil
        self.caa = type == 257 ? DNSDecoder.parseCAA(rdata) : nil
        self.svcb = nil
    }

    init(
        name: String, type: UInt16, recordClass: UInt16, ttl: UInt32, rdata: Data,
        ipv4: IPv4Address?, ipv6: IPv6Address?, targetName: String?, txtStrings: [String]?,
        mx: DNSMXRecord?, srv: DNSSRVRecord?, soa: DNSSOARecord?, caa: DNSCAARecord?,
        svcb: DNSSVCBRecord?
    ) {
        self.name = name
        self.type = type
        self.recordClass = recordClass
        self.ttl = ttl
        self.rdata = rdata
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.targetName = targetName
        self.txtStrings = txtStrings
        self.mx = mx
        self.srv = srv
        self.soa = soa
        self.caa = caa
        self.svcb = svcb
    }

    /// The mnemonic for ``type`` (`"A"`, `"AAAA"`, `"MX"`, …); unrecognized
    /// types render in the RFC 3597 style, e.g. `"TYPE4711"`.
    public var typeName: String { dnsRecordTypeName(type) }

    /// A display form of the record data: the decoded value for known types,
    /// or the RDATA length for unknown ones.
    public var rdataDescription: String {
        if let ipv4 { return ipv4.description }
        if let ipv6 { return ipv6.description }
        if let targetName { return targetName }
        if let txtStrings { return txtStrings.joined(separator: " ") }
        if let mx { return "\(mx.preference) \(mx.exchange)" }
        if let srv { return "\(srv.priority) \(srv.weight) \(srv.port) \(srv.target)" }
        if let soa { return "\(soa.primaryNameServer) \(soa.responsibleMailbox) \(soa.serial)" }
        if let caa { return "\(caa.flags) \(caa.tag) \"\(caa.value)\"" }
        if let svcb { return "\(svcb.priority) \(svcb.targetName.isEmpty ? "." : svcb.targetName)" }
        return "\(rdata.count) bytes"
    }
}

/// The mnemonic for a DNS record type number, per the IANA registry;
/// unrecognized types render in the RFC 3597 style, e.g. `"TYPE4711"`.
func dnsRecordTypeName(_ type: UInt16) -> String {
    switch type {
    case 1: return "A"
    case 2: return "NS"
    case 5: return "CNAME"
    case 6: return "SOA"
    case 12: return "PTR"
    case 13: return "HINFO"
    case 15: return "MX"
    case 16: return "TXT"
    case 17: return "RP"
    case 18: return "AFSDB"
    case 24: return "SIG"
    case 25: return "KEY"
    case 28: return "AAAA"
    case 29: return "LOC"
    case 30: return "NXT"
    case 33: return "SRV"
    case 35: return "NAPTR"
    case 36: return "KX"
    case 37: return "CERT"
    case 39: return "DNAME"
    case 41: return "OPT"
    case 42: return "APL"
    case 43: return "DS"
    case 44: return "SSHFP"
    case 45: return "IPSECKEY"
    case 46: return "RRSIG"
    case 47: return "NSEC"
    case 48: return "DNSKEY"
    case 49: return "DHCID"
    case 50: return "NSEC3"
    case 51: return "NSEC3PARAM"
    case 52: return "TLSA"
    case 53: return "SMIMEA"
    case 55: return "HIP"
    case 59: return "CDS"
    case 60: return "CDNSKEY"
    case 61: return "OPENPGPKEY"
    case 62: return "CSYNC"
    case 63: return "ZONEMD"
    case 64: return "SVCB"
    case 65: return "HTTPS"
    case 99: return "SPF"
    case 108: return "EUI48"
    case 109: return "EUI64"
    case 249: return "TKEY"
    case 250: return "TSIG"
    case 251: return "IXFR"
    case 252: return "AXFR"
    case 255: return "ANY"
    case 256: return "URI"
    case 257: return "CAA"
    case 32768: return "TA"
    case 32769: return "DLV"
    default: return "TYPE\(type)"
    }
}

/// A DNS message (RFC 1035). Terminal — carries no payload layer.
public struct DNS: Layer {
    public static let layerType = LayerType.dns

    public let id: UInt16
    public let isResponse: Bool
    public let opcode: UInt8
    public let authoritativeAnswer: Bool
    public let truncated: Bool
    public let recursionDesired: Bool
    public let recursionAvailable: Bool
    /// The server checked the signatures (AD, RFC 4035).
    public let authenticData: Bool
    /// The client accepts data that fails the check (CD, RFC 4035).
    public let checkingDisabled: Bool
    public let responseCode: UInt8

    public let questions: [DNSQuestion]
    public let answers: [DNSResourceRecord]
    public let authorities: [DNSResourceRecord]
    public let additionals: [DNSResourceRecord]

    fileprivate let message: Data
    public var layerContents: Data { message }
    public var layerPayload: Data { Data() }

    /// Creates a DNS message for packet crafting / serialization.
    public init(
        id: UInt16,
        isResponse: Bool = false,
        opcode: UInt8 = 0,
        authoritativeAnswer: Bool = false,
        truncated: Bool = false,
        recursionDesired: Bool = true,
        recursionAvailable: Bool = false,
        responseCode: UInt8 = 0,
        questions: [DNSQuestion] = [],
        answers: [DNSResourceRecord] = [],
        authorities: [DNSResourceRecord] = [],
        additionals: [DNSResourceRecord] = [],
        authenticData: Bool = false,
        checkingDisabled: Bool = false
    ) {
        self.authenticData = authenticData
        self.checkingDisabled = checkingDisabled
        self.id = id
        self.isResponse = isResponse
        self.opcode = opcode
        self.authoritativeAnswer = authoritativeAnswer
        self.truncated = truncated
        self.recursionDesired = recursionDesired
        self.recursionAvailable = recursionAvailable
        self.responseCode = responseCode
        self.questions = questions
        self.answers = answers
        self.authorities = authorities
        self.additionals = additionals
        self.message = Data()
    }

    fileprivate init(
        id: UInt16, isResponse: Bool, opcode: UInt8, authoritativeAnswer: Bool,
        truncated: Bool, recursionDesired: Bool, recursionAvailable: Bool, responseCode: UInt8,
        questions: [DNSQuestion], answers: [DNSResourceRecord], authorities: [DNSResourceRecord],
        additionals: [DNSResourceRecord], authenticData: Bool, checkingDisabled: Bool, message: Data
    ) {
        self.authenticData = authenticData
        self.checkingDisabled = checkingDisabled
        self.id = id
        self.isResponse = isResponse
        self.opcode = opcode
        self.authoritativeAnswer = authoritativeAnswer
        self.truncated = truncated
        self.recursionDesired = recursionDesired
        self.recursionAvailable = recursionAvailable
        self.responseCode = responseCode
        self.questions = questions
        self.answers = answers
        self.authorities = authorities
        self.additionals = additionals
        self.message = message
    }

    /// EDNS0 metadata from the `OPT` record in `additionals` (RFC 6891), if present.
    public var edns0: DNSOPTInfo? {
        guard let opt = additionals.first(where: { $0.type == 41 }) else { return nil }
        return DNSOPTInfo(
            udpPayloadSize: opt.recordClass,
            extendedRcodeUpper: UInt8((opt.ttl >> 24) & 0xFF),
            version: UInt8((opt.ttl >> 16) & 0xFF),
            dnssecOK: (opt.ttl & 0x8000) != 0,
            options: DNSEDNSOption.list(opt.rdata)
        )
    }

    /// The mnemonic for ``opcode``; unassigned ones render as `"OPCODE-N"`.
    public var opcodeName: String {
        switch opcode {
        case 0: return "QUERY"
        case 1: return "IQUERY"
        case 2: return "STATUS"
        case 4: return "NOTIFY"
        case 5: return "UPDATE"
        case 6: return "DSO"
        default: return "OPCODE-\(opcode)"
        }
    }

    /// The full 12-bit RCODE combining the header's 4-bit ``responseCode`` with
    /// EDNS0's upper 8 bits when an OPT record is present.
    public var extendedResponseCode: UInt16 {
        let upper = UInt16(edns0?.extendedRcodeUpper ?? 0) << 4
        return upper | UInt16(responseCode)
    }

    /// The mnemonic for ``extendedResponseCode`` (`"NOERROR"`, `"NXDOMAIN"`,
    /// `"BADVERS"`, …); unrecognized codes render as `"RCODE-N"`.
    public var responseCodeName: String {
        switch extendedResponseCode {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        case 6: return "YXDOMAIN"
        case 7: return "YXRRSET"
        case 8: return "NXRRSET"
        case 9: return "NOTAUTH"
        case 10: return "NOTZONE"
        case 11: return "DSOTYPENI"
        case 16: return "BADVERS"
        case 17: return "BADKEY"
        case 18: return "BADTIME"
        case 19: return "BADMODE"
        case 20: return "BADNAME"
        case 21: return "BADALG"
        case 22: return "BADTRUNC"
        case 23: return "BADCOOKIE"
        default: return "RCODE-\(extendedResponseCode)"
        }
    }
}

/// Frames length-prefixed DNS-over-TCP messages (RFC 1035 §4.2.2: 2-byte
/// big-endian length prefix followed by the DNS message).
public enum DNSTCPFramer {
    public enum FrameResult: Sendable {
        /// Not enough bytes yet for the full message.
        case incomplete
        /// A complete DNS message and the total bytes consumed (including the 2-byte prefix).
        case message(DNS, bytesConsumed: Int)
    }

    /// Parses the next DNS message from a reassembled TCP stream buffer.
    public static func parse(_ data: Data) throws -> FrameResult {
        guard data.count >= 2 else { return .incomplete }
        let b = data.startIndex
        let length = Int(data[b]) << 8 | Int(data[b + 1])
        guard data.count >= 2 + length else { return .incomplete }
        let messageData = data[(b + 2)..<(b + 2 + length)]
        let message = try DNSDecoder().decodeValue(messageData)
        return .message(message, bytesConsumed: 2 + length)
    }
}

/// Decodes a DNS message, including compressed names.
public struct DNSDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        DecodeResult(layer: try decodeValue(data), next: .done)
    }

    /// Decodes `data` as a concrete ``DNS`` value (no boxing, no cast).
    func decodeValue(_ data: Data) throws -> DNS {
        try data.withUnsafeBytes { try Self.decode($0, of: data) }
    }

    /// Decodes `bytes`, which are those of `data`. Offsets count from the start
    /// of the message.
    private static func decode(_ bytes: UnsafeRawBufferPointer, of data: Data) throws -> DNS {
        let id = try readUInt16(bytes, 0)
        let flags = try readUInt16(bytes, 2)
        let questionCount = Int(try readUInt16(bytes, 4))
        let answerCount = Int(try readUInt16(bytes, 6))
        let authorityCount = Int(try readUInt16(bytes, 8))
        let additionalCount = Int(try readUInt16(bytes, 10))

        let base = data.startIndex
        let questionsStart = 12
        var offset = questionsStart

        var questions: [DNSQuestion] = []
        questions.reserveCapacity(min(questionCount, 4))  // the count is not trusted
        for _ in 0..<questionCount {
            let (name, afterName) = try parseName(bytes, at: offset)
            let type = try readUInt16(bytes, afterName)
            let recordClass = try readUInt16(bytes, afterName + 2)
            offset = afterName + 4
            questions.append(DNSQuestion(name: name, type: type, recordClass: recordClass))
        }

        func parseRecords(_ count: Int) throws -> [DNSResourceRecord] {
            guard count > 0 else { return [] }
            var records: [DNSResourceRecord] = []
            records.reserveCapacity(min(count, 16))
            for _ in 0..<count {
                let name: String
                if let question = questions.first, offset + 2 <= bytes.count, bytes[offset] == 0xC0,
                    Int(bytes[offset + 1]) == questionsStart
                {
                    // Nearly every answer points back to the question's name.
                    name = question.name
                    offset += 2
                } else {
                    (name, offset) = try parseName(bytes, at: offset)
                }
                let type = try readUInt16(bytes, offset)
                let recordClass = try readUInt16(bytes, offset + 2)
                let ttl = try readUInt32(bytes, offset + 4)
                let rdlength = Int(try readUInt16(bytes, offset + 8))
                offset += 10

                guard rdlength <= bytes.count - offset else {
                    throw DecodingError.insufficientBytes(needed: rdlength, available: bytes.count - offset)
                }
                let rdataOffset = offset
                let rdataStart = base + offset
                let rdataEnd = rdataStart + rdlength
                let rdata = data[rdataStart..<rdataEnd]
                offset += rdlength

                records.append(
                    DNSResourceRecord(
                        name: name,
                        type: type,
                        recordClass: recordClass,
                        ttl: ttl,
                        rdata: rdata,
                        ipv4: type == 1 && rdlength == 4
                            ? IPv4Address(
                                rawValue: UInt32(
                                    bigEndian: bytes.loadUnaligned(fromByteOffset: rdataOffset, as: UInt32.self)))
                            : nil,
                        ipv6: type == 28 && rdlength == 16
                            ? IPv6Address(
                                high: UInt64(
                                    bigEndian: bytes.loadUnaligned(fromByteOffset: rdataOffset, as: UInt64.self)),
                                low: UInt64(
                                    bigEndian: bytes.loadUnaligned(fromByteOffset: rdataOffset + 8, as: UInt64.self)))
                            : nil,
                        targetName: (type == 5 || type == 2 || type == 12)
                            ? parseBoundedName(data, start: rdataStart, end: rdataEnd) : nil,
                        txtStrings: type == 16 ? parseTXT(rdata) : nil,
                        // Names inside RDATA may point back into the whole
                        // message via compression, while the un-jumped bytes
                        // must remain inside `rdataStart..<rdataEnd`.
                        mx: type == 15 ? parseMX(data, rdataStart: rdataStart, rdataEnd: rdataEnd) : nil,
                        srv: type == 33 ? parseSRV(data, rdataStart: rdataStart, rdataEnd: rdataEnd) : nil,
                        soa: type == 6 ? parseSOA(data, rdataStart: rdataStart, rdataEnd: rdataEnd) : nil,
                        caa: type == 257 ? parseCAA(rdata) : nil,
                        svcb: (type == 64 || type == 65)
                            ? parseSVCB(data, rdataStart: rdataStart, rdataEnd: rdataEnd) : nil
                    )
                )
            }
            return records
        }

        let answers = try parseRecords(answerCount)
        let authorities = try parseRecords(authorityCount)
        let additionals = try parseRecords(additionalCount)

        return DNS(
            id: id,
            isResponse: flags & 0x8000 != 0,
            opcode: UInt8((flags >> 11) & 0x0F),
            authoritativeAnswer: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursionDesired: flags & 0x0100 != 0,
            recursionAvailable: flags & 0x0080 != 0,
            responseCode: UInt8(flags & 0x000F),
            questions: questions,
            answers: answers,
            authorities: authorities,
            additionals: additionals,
            authenticData: flags & 0x0020 != 0,
            checkingDisabled: flags & 0x0010 != 0,
            message: data
        )
    }

    // MARK: - RDATA decoding

    /// Parses TXT record data: a sequence of length-prefixed character strings.
    static func parseTXT(_ rdata: Data) -> [String] {
        var strings: [String] = []
        var reader = ByteReader(rdata)
        while let length = try? reader.readUInt8() {
            guard let bytes = try? reader.readBytes(Int(length)) else { break }
            strings.append(String(decoding: bytes, as: UTF8.self))
        }
        return strings
    }

    static func parseBoundedName(_ data: Data, start: Int, end: Int) -> String? {
        guard start < end, let parsed = try? parseName(data, at: start), parsed.next <= end else {
            return nil
        }
        return parsed.name
    }

    static func parseMX(_ data: Data, rdataStart: Int, rdataEnd: Int) -> DNSMXRecord? {
        guard rdataStart + 2 < rdataEnd,
            let preference = try? readUInt16(data, rdataStart),
            let parsed = try? parseName(data, at: rdataStart + 2),
            parsed.next <= rdataEnd
        else { return nil }
        return DNSMXRecord(preference: preference, exchange: parsed.name)
    }

    static func parseSRV(_ data: Data, rdataStart: Int, rdataEnd: Int) -> DNSSRVRecord? {
        guard rdataStart + 6 < rdataEnd,
            let priority = try? readUInt16(data, rdataStart),
            let weight = try? readUInt16(data, rdataStart + 2),
            let port = try? readUInt16(data, rdataStart + 4),
            let parsed = try? parseName(data, at: rdataStart + 6),
            parsed.next <= rdataEnd
        else { return nil }
        return DNSSRVRecord(priority: priority, weight: weight, port: port, target: parsed.name)
    }

    static func parseSOA(_ data: Data, rdataStart: Int, rdataEnd: Int) -> DNSSOARecord? {
        guard
            let (mname, afterMName) = try? parseName(data, at: rdataStart),
            afterMName < rdataEnd,
            let (rname, afterRName) = try? parseName(data, at: afterMName),
            afterRName + 20 <= rdataEnd,
            let serial = try? readUInt32(data, afterRName),
            let refresh = try? readUInt32(data, afterRName + 4),
            let retry = try? readUInt32(data, afterRName + 8),
            let expire = try? readUInt32(data, afterRName + 12),
            let minimum = try? readUInt32(data, afterRName + 16)
        else { return nil }
        return DNSSOARecord(
            primaryNameServer: mname,
            responsibleMailbox: rname,
            serial: serial,
            refresh: refresh,
            retry: retry,
            expire: expire,
            minimumTTL: minimum
        )
    }

    static func parseCAA(_ rdata: Data) -> DNSCAARecord? {
        var reader = ByteReader(rdata)
        guard let flags = try? reader.readUInt8(),
            let tagLength = try? reader.readUInt8(),
            tagLength > 0,
            let tagBytes = try? reader.readBytes(Int(tagLength))
        else { return nil }
        let valueBytes = reader.readRemaining()
        return DNSCAARecord(
            flags: flags,
            tag: String(decoding: tagBytes, as: UTF8.self),
            value: String(decoding: valueBytes, as: UTF8.self))
    }

    static func parseSVCB(_ data: Data, rdataStart: Int, rdataEnd: Int) -> DNSSVCBRecord? {
        guard rdataStart + 2 < rdataEnd,
            let priority = try? readUInt16(data, rdataStart),
            let (targetName, afterTarget) = try? parseName(data, at: rdataStart + 2),
            afterTarget <= rdataEnd
        else { return nil }

        var alpn: [String] = []
        var port: UInt16?
        var ipv4Hints: [IPv4Address] = []
        var ipv6Hints: [IPv6Address] = []
        var echConfig: Data?

        var reader = ByteReader(data[afterTarget..<rdataEnd])
        while reader.remaining >= 4 {
            guard let key = try? reader.readUInt16(),
                let length = try? reader.readUInt16(),
                let value = try? reader.readBytes(Int(length))
            else { break }
            switch key {
            case 1:  // alpn: length(1)-prefixed strings
                var r = ByteReader(value)
                while let n = try? r.readUInt8(), let s = try? r.readBytes(Int(n)) {
                    alpn.append(String(decoding: s, as: UTF8.self))
                }
            case 3:  // port
                if value.count == 2 {
                    var r = ByteReader(value)
                    port = try? r.readUInt16()
                }
            case 4:  // ipv4hint
                var r = ByteReader(value)
                while r.remaining >= 4, let ip = try? r.readIPv4Address() {
                    ipv4Hints.append(ip)
                }
            case 5:  // ech
                echConfig = Data(value)
            case 6:  // ipv6hint
                var r = ByteReader(value)
                while r.remaining >= 16, let ip = try? r.readIPv6Address() {
                    ipv6Hints.append(ip)
                }
            default:
                break
            }
        }
        return DNSSVCBRecord(
            priority: priority, targetName: targetName, alpn: alpn, port: port,
            ipv4Hints: ipv4Hints, ipv6Hints: ipv6Hints, echConfig: echConfig)
    }

    // MARK: - Name parsing with compression

    /// Parses a (possibly compressed) DNS name starting at absolute index
    /// `position`. Enforces RFC 1035's 255-octet name length cap and jump
    /// bound to prevent compression-pointer amplification bombs.
    static func parseName(
        _ data: Data,
        at position: Int,
        maxJumps: Int = 64
    ) throws -> (name: String, next: Int) {
        let base = data.startIndex
        let (name, next) = try data.withUnsafeBytes {
            try parseName($0, at: position - base, maxJumps: maxJumps)
        }
        return (name, base + next)
    }

    /// The same on raw bytes, with offsets counted from the start of the message.
    private static func parseName(
        _ bytes: UnsafeRawBufferPointer, at position: Int, maxJumps: Int = 64
    ) throws -> (name: String, next: Int) {
        // The labels' bytes joined by dots: shorter than the wire form.
        try withUnsafeTemporaryAllocation(byteCount: 256, alignment: 1) { text in
            var textLength = 0
            var totalWireLength = 0
            var offset = position
            var continuation: Int?
            var jumps = 0

            while true {
                guard offset >= 0, offset < bytes.count else {
                    throw DecodingError.malformed("DNS name ran past end of message")
                }
                let length = Int(bytes[offset])
                let kind = length & 0xC0

                if length == 0 {
                    offset += 1
                    if continuation == nil { continuation = offset }
                    break
                } else if kind == 0xC0 {
                    guard offset + 1 < bytes.count else {
                        throw DecodingError.malformed("truncated DNS compression pointer")
                    }
                    let pointer = ((length & 0x3F) << 8) | Int(bytes[offset + 1])
                    if continuation == nil { continuation = offset + 2 }
                    jumps += 1
                    guard jumps <= maxJumps else {
                        throw DecodingError.malformed("DNS name compression loop")
                    }
                    offset = pointer
                } else if kind == 0 {
                    totalWireLength += 1 + length
                    // The root label, not counted here, takes the last octet.
                    guard totalWireLength <= 254 else {
                        throw DecodingError.malformed("DNS name exceeds 255 octets")
                    }
                    let start = offset + 1
                    let labelEnd = start + length
                    guard labelEnd <= bytes.count else {
                        throw DecodingError.malformed("DNS label runs past end of message")
                    }
                    if textLength > 0 {
                        text[textLength] = UInt8(ascii: ".")
                        textLength += 1
                    }
                    if length > 0 {
                        text.baseAddress!.advanced(by: textLength)
                            .copyMemory(from: bytes.baseAddress!.advanced(by: start), byteCount: length)
                        textLength += length
                    }
                    offset = labelEnd
                } else {
                    throw DecodingError.malformed("unsupported DNS label type")
                }
            }

            let name = String(decoding: UnsafeRawBufferPointer(text)[..<textLength], as: UTF8.self)
            return (name, continuation ?? offset)
        }
    }

    static func readUInt16(_ data: Data, _ offset: Int) throws -> UInt16 {
        try data.withUnsafeBytes { try readUInt16($0, offset - data.startIndex) }
    }

    static func readUInt32(_ data: Data, _ offset: Int) throws -> UInt32 {
        try data.withUnsafeBytes { try readUInt32($0, offset - data.startIndex) }
    }

    @inline(__always)
    private static func readUInt16(_ bytes: UnsafeRawBufferPointer, _ offset: Int) throws -> UInt16 {
        guard offset >= 0, offset + 2 <= bytes.count else {
            throw DecodingError.insufficientBytes(needed: 2, available: max(0, bytes.count - offset))
        }
        return UInt16(bigEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
    }

    @inline(__always)
    private static func readUInt32(_ bytes: UnsafeRawBufferPointer, _ offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= bytes.count else {
            throw DecodingError.insufficientBytes(needed: 4, available: max(0, bytes.count - offset))
        }
        return UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
    }
}

// MARK: - Serialization

extension DNS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 64)
        writer.writeUInt16(id)
        var flags: UInt16 = 0
        if isResponse { flags |= 0x8000 }
        flags |= UInt16(opcode & 0x0F) << 11
        if authoritativeAnswer { flags |= 0x0400 }
        if truncated { flags |= 0x0200 }
        if recursionDesired { flags |= 0x0100 }
        if recursionAvailable { flags |= 0x0080 }
        if authenticData { flags |= 0x0020 }
        if checkingDisabled { flags |= 0x0010 }
        flags |= UInt16(responseCode & 0x0F)
        writer.writeUInt16(flags)
        writer.writeUInt16(UInt16(truncatingIfNeeded: questions.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: answers.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: authorities.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: additionals.count))

        func writeName(_ name: String, to writer: inout ByteWriter) {
            if !name.isEmpty {
                for label in name.split(separator: ".") {
                    let bytes = Data(label.utf8.prefix(63))
                    writer.writeUInt8(UInt8(bytes.count))
                    writer.writeBytes(bytes)
                }
            }
            writer.writeUInt8(0)
        }

        /// The record's RDATA with compressed names written out: a pointer is
        /// an offset into the message the record was decoded from.
        func uncompressedRDATA(of record: DNSResourceRecord) -> Data {
            let rdata = record.rdata
            var names: [String] = []
            var offset = rdata.startIndex
            if let name = record.targetName {
                names = [name]
            } else if let mx = record.mx {
                names = [mx.exchange]
                offset += 2
            } else if let srv = record.srv {
                names = [srv.target]
                offset += 6
            } else if let soa = record.soa {
                names = [soa.primaryNameServer, soa.responsibleMailbox]
            }
            guard !names.isEmpty else { return rdata }

            var result = ByteWriter(capacity: 64)
            result.writeBytes(rdata[..<offset])
            for name in names {
                let start = offset
                while (1..<0x40).contains(rdata[offset]) { offset += 1 + Int(rdata[offset]) }
                if rdata[offset] == 0 {
                    offset += 1
                    result.writeBytes(rdata[start..<offset])
                } else {
                    offset += 2
                    writeName(name, to: &result)
                }
            }
            result.writeBytes(rdata[offset...])
            return result.data
        }

        for q in questions {
            writeName(q.name, to: &writer)
            writer.writeUInt16(q.type)
            writer.writeUInt16(q.recordClass)
        }
        for section in [answers, authorities, additionals] {
            for rr in section {
                let rdata = uncompressedRDATA(of: rr)
                writeName(rr.name, to: &writer)
                writer.writeUInt16(rr.type)
                writer.writeUInt16(rr.recordClass)
                writer.writeUInt32(rr.ttl)
                writer.writeUInt16(UInt16(truncatingIfNeeded: rdata.count))
                writer.writeBytes(rdata)
            }
        }
        buffer.prepend(writer.data)
    }
}
