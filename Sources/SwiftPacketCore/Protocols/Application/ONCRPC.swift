import Foundation

// MARK: - ONC RPC version 2 (RFC 5531)

/// A call or a reply of ONC RPC, the remote procedure calls of NFS, MOUNT and the port mapper.
///
/// A reply does not say what it answers. Only the call with the same ``transactionID`` does.
public struct RPCMessage: Sendable, Hashable {
    public enum Body: Sendable, Hashable {
        case call(RPCCall)
        case reply(RPCReply)
    }

    public let transactionID: UInt32
    public let body: Body

    public var call: RPCCall? { if case .call(let call) = body { call } else { nil } }
    public var reply: RPCReply? { if case .reply(let reply) = body { reply } else { nil } }

    /// Reads a message without the record mark of TCP. `nil` for other bytes.
    public static func parse(_ data: Data) -> RPCMessage? {
        var reader = ByteReader(data)
        return try? RPCMessage(&reader)
    }

    private init(_ reader: inout ByteReader) throws {
        transactionID = try reader.readUInt32()
        switch try reader.readUInt32() {
        case 0:
            let version = try reader.readUInt32()
            guard version == 2 else { throw DecodingError.invalidValue(field: "RPC version", value: UInt64(version)) }
            body = .call(
                RPCCall(
                    program: try reader.readUInt32(), version: try reader.readUInt32(), procedure: try reader.readUInt32(),
                    credential: try RPCAuthentication(&reader), verifier: try RPCAuthentication(&reader),
                    arguments: reader.readRemaining()))
        case 1: body = .reply(try RPCReply(&reader))
        case let type: throw DecodingError.invalidValue(field: "RPC message type", value: UInt64(type))
        }
    }

    /// Whether bytes can only be a call. All of its first 28 bytes have few possible values.
    public static func looksLikeCall(_ data: Data) -> Bool {
        var reader = ByteReader(data)
        guard (try? reader.skip(4)) != nil, (try? reader.readUInt32()) == 0, (try? reader.readUInt32()) == 2,
            let program = try? reader.readUInt32(), (100_000..<0x6000_0000).contains(program),
            let version = try? reader.readUInt32(), version < 64,
            let procedure = try? reader.readUInt32(), procedure < 1024,
            let flavor = try? reader.readUInt32(), flavor < 8 || (390_000..<400_000).contains(flavor),
            let length = try? reader.readUInt32(), length <= RPCAuthentication.maxLength
        else { return false }
        return true
    }
}

/// What a client asks.
public struct RPCCall: Sendable, Hashable {
    /// The number of the service, such as 100003 for NFS.
    public let program: UInt32
    public let version: UInt32
    public let procedure: UInt32
    public let credential: RPCAuthentication
    public let verifier: RPCAuthentication
    /// What the program defines.
    public let arguments: Data

    /// The name of the service in the list of most Unix systems, or its number.
    public var programName: String { Self.name(ofProgram: program) }

    public static func name(ofProgram number: UInt32) -> String { programs[number] ?? String(number) }

    private static let programs: [UInt32: String] = [
        100_000: "portmapper", 100_001: "rstatd", 100_002: "rusersd", 100_003: "nfs", 100_004: "ypserv",
        100_005: "mountd", 100_007: "ypbind", 100_008: "walld", 100_009: "yppasswdd", 100_010: "etherstatd",
        100_011: "rquotad", 100_012: "sprayd", 100_017: "rexd", 100_020: "llockmgr", 100_021: "nlockmgr",
        100_023: "statmon", 100_024: "status", 100_026: "bootparam", 100_028: "ypupdated", 100_029: "keyserv",
        100_037: "tfsd", 100_068: "cmsd", 100_069: "ypxfrd", 100_083: "ttdbserverd", 100_099: "autofs",
        100_133: "nsm_addrand", 100_155: "smserverd", 100_227: "nfs_acl", 100_232: "sadmind", 100_249: "snmpXdmid",
        100_300: "nisd", 150_001: "pcnfsd", 300_019: "amd", 300_598: "dmispd", 391_002: "sgi_fam",
    ]
}

/// Who asks, or a proof of it.
public struct RPCAuthentication: Sendable, Hashable {
    /// What an `AUTH_SYS` credential says. Nothing proves it.
    public struct System: Sendable, Hashable {
        public let stamp: UInt32
        public let machineName: String
        public let userID, groupID: UInt32
        public let otherGroups: [UInt32]
    }
    /// What an `RPCSEC_GSS` credential says (RFC 2203).
    public struct Security: Sendable, Hashable {
        /// 0 for data, 1 and 2 for the setup of a context, and 3 for its end.
        public let procedure: UInt32
        public let sequence: UInt32
        /// 1 without protection of the contents, 2 with a checksum and 3 with encryption.
        public let service: UInt32
        public let handle: Data
    }

    /// Longer ones are not allowed.
    public static let maxLength: UInt32 = 400

    public let flavor: UInt32
    public let content: Data

    init(_ reader: inout ByteReader) throws {
        flavor = try reader.readUInt32()
        content = try reader.readXDROpaque(limit: Self.maxLength)
    }

    public var flavorName: String { Self.name(ofFlavor: flavor) }

    public static func name(ofFlavor flavor: UInt32) -> String {
        switch flavor {
        case 0: "AUTH_NONE"
        case 1: "AUTH_SYS"
        case 2: "AUTH_SHORT"
        case 3: "AUTH_DH"
        case 4: "AUTH_KERB"
        case 5: "AUTH_RSA"
        case 6: "RPCSEC_GSS"
        case 7: "AUTH_TLS"
        case 390_003: "krb5"
        case 390_004: "krb5i"
        case 390_005: "krb5p"
        default: "AUTH_\(flavor)"
        }
    }

    public var system: System? {
        guard flavor == 1 else { return nil }
        var reader = ByteReader(content)
        guard let stamp = try? reader.readUInt32(), let name = try? reader.readXDRText(limit: 255),
            let user = try? reader.readUInt32(), let group = try? reader.readUInt32(),
            let count = try? reader.readUInt32(), count <= 64,
            let groups = try? readList(count, { _ in try reader.readUInt32() })
        else { return nil }
        return System(stamp: stamp, machineName: name, userID: user, groupID: group, otherGroups: groups)
    }

    public var security: Security? {
        guard flavor == 6 else { return nil }
        var reader = ByteReader(content)
        guard (try? reader.readUInt32()) == 1, let procedure = try? reader.readUInt32(),
            let sequence = try? reader.readUInt32(), let service = try? reader.readUInt32(),
            let handle = try? reader.readXDROpaque()
        else { return nil }
        return Security(procedure: procedure, sequence: sequence, service: service, handle: handle)
    }
}

/// What a server answers.
public enum RPCReply: Sendable, Hashable {
    /// The procedure ran. What its results say depends on the program.
    case success(results: Data)
    /// The server has other versions of the program.
    case programMismatch(low: UInt32, high: UInt32)
    /// The procedure did not run: 1 for an unknown program, 3 for an unknown procedure, 4 for
    /// arguments that cannot be read and 5 for an error of the server.
    case failure(UInt32)
    /// The server has another version of RPC.
    case versionMismatch(low: UInt32, high: UInt32)
    /// The server does not accept the credential, for a reason of RFC 5531 §9.
    case authenticationError(UInt32)

    init(_ reader: inout ByteReader) throws {
        switch try reader.readUInt32() {
        case 0:
            _ = try RPCAuthentication(&reader)
            switch try reader.readUInt32() {
            case 0: self = .success(results: reader.readRemaining())
            case 2: self = .programMismatch(low: try reader.readUInt32(), high: try reader.readUInt32())
            case let code where code < 6: self = .failure(code)
            case let code: throw DecodingError.invalidValue(field: "RPC accept state", value: UInt64(code))
            }
        case 1:
            switch try reader.readUInt32() {
            case 0: self = .versionMismatch(low: try reader.readUInt32(), high: try reader.readUInt32())
            case 1: self = .authenticationError(try reader.readUInt32())
            case let code: throw DecodingError.invalidValue(field: "RPC reject state", value: UInt64(code))
            }
        case let code: throw DecodingError.invalidValue(field: "RPC reply state", value: UInt64(code))
        }
    }

    public var results: Data? { if case .success(let results) = self { results } else { nil } }

    /// The name of an error in RFC 5531, `nil` for success.
    public var errorName: String? {
        switch self {
        case .success: nil
        case .programMismatch: "PROG_MISMATCH"
        case .failure(let code): [1: "PROG_UNAVAIL", 3: "PROC_UNAVAIL", 4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"][code] ?? "ERROR_\(code)"
        case .versionMismatch: "RPC_MISMATCH"
        case .authenticationError(let code): Self.authenticationErrors[code] ?? "AUTH_ERROR_\(code)"
        }
    }

    private static let authenticationErrors: [UInt32: String] = [
        0: "AUTH_OK", 1: "AUTH_BADCRED", 2: "AUTH_REJECTEDCRED", 3: "AUTH_BADVERF", 4: "AUTH_REJECTEDVERF",
        5: "AUTH_TOOWEAK", 6: "AUTH_INVALIDRESP", 7: "AUTH_FAILED", 8: "AUTH_KERB_GENERIC", 9: "AUTH_TIMEEXPIRE",
        10: "AUTH_TKT_FILE", 11: "AUTH_DECODE", 12: "AUTH_NET_ADDR", 13: "RPCSEC_GSS_CREDPROBLEM",
        14: "RPCSEC_GSS_CTXPROBLEM",
    ]
}

/// The mark before each part of a message in a TCP stream (RFC 5531 §11).
public struct RPCRecordMark: Sendable, Hashable {
    public static let size = 4

    /// Whether the message ends with this part.
    public let isLast: Bool
    public let length: Int

    /// Reads the mark at the start of a stream. `nil` if its four bytes have not all arrived.
    public init?(_ data: Data) {
        var reader = ByteReader(data)
        guard let word = try? reader.readUInt32() else { return nil }
        isLast = word >> 31 == 1
        length = Int(word & 0x7FFF_FFFF)
    }
}

// MARK: - XDR (RFC 4506)

/// The forms of XDR, where everything fills words of four bytes.
extension ByteReader {
    /// Bytes with their length in front.
    mutating func readXDROpaque(limit: UInt32 = .max) throws -> Data {
        let count = try readUInt32()
        guard count <= limit else { throw DecodingError.invalidLength(Int(count)) }
        return try readXDRFixed(Int(count))
    }

    /// Bytes whose length is known.
    mutating func readXDRFixed(_ count: Int) throws -> Data {
        let bytes = try readBytes(count)
        // The last one of a message can lack its padding.
        try skip(min((4 - count % 4) % 4, remaining))
        return bytes
    }

    /// Bytes that can be cut off, with the length that they should have.
    mutating func readXDRCut() throws -> (bytes: Data, length: UInt32) {
        let count = try readUInt32()
        guard Int(count) > remaining else { return (try readXDRFixed(Int(count)), count) }
        return (readRemaining(), count)
    }

    mutating func readXDRText(limit: UInt32 = .max) throws -> String {
        String(decoding: try readXDROpaque(limit: limit), as: UTF8.self)
    }

    mutating func readXDRBool() throws -> Bool { try readUInt32() != 0 }

    /// A value that can be absent.
    mutating func readXDROptional<T>(_ read: (inout ByteReader) throws -> T) throws -> T? {
        try readXDRBool() ? try read(&self) : nil
    }

    /// A list in which every element says whether another one follows.
    mutating func readXDRList<T>(_ read: (inout ByteReader) throws -> T) throws -> [T] {
        var list: [T] = []
        while try readXDRBool() { list.append(try read(&self)) }
        return list
    }
}
