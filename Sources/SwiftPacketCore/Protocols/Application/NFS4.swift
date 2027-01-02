import Foundation

// MARK: - NFS version 4 (RFC 7530, RFC 8881, RFC 7862)

/// NFS version 4, whose only procedure besides `NULL` is a list of operations.
///
/// Each operation has arguments of its own, and the next one starts behind them. This reads
/// the operations of a call up to the first one with a layout that it does not know.
public struct NFS4Compound: Sendable, Hashable {
    public struct Operation: Sendable, Hashable {
        public let code: UInt32
        /// The names of files in its arguments: one, or two for `RENAME`.
        public var names: [String] = []
        /// For `READ` and `WRITE`.
        public var offset: UInt64?
        public var count: UInt32?

        public var name: String { NFS4Compound.name(operation: code) }
    }

    public let tag: String
    /// 0, 1 or 2.
    public let minorVersion: UInt32
    /// How many operations the call says it has.
    public let count: UInt32
    public let operations: [Operation]
    /// Whether ``operations`` has all of them.
    public var isComplete: Bool { operations.count == Int(count) }

    public init(call arguments: Data) throws {
        var reader = ByteReader(arguments)
        tag = try reader.readXDRText(limit: 1024)
        minorVersion = try reader.readUInt32()
        count = try reader.readUInt32()
        var list: [Operation] = []
        // Each one needs four bytes, so the length of the message bounds the list.
        while list.count < count, let code = try? reader.readUInt32() {
            var operation = Operation(code: code)
            guard let layout = Self.layouts[code] else {
                list.append(operation)
                break
            }
            let isRead = (try? Self.read(layout[...], &reader, &operation)) != nil
            list.append(operation)
            guard isRead else { break }
        }
        operations = list
    }

    /// The first words of a reply: the result of the last operation that ran, and the tag.
    public struct Reply: Sendable, Hashable {
        public let status: NFSStatus
        public let tag: String
        /// How many operations ran.
        public let count: UInt32

        public init(_ results: Data) throws {
            var reader = ByteReader(results)
            status = NFSStatus(rawValue: try reader.readUInt32())
            tag = try reader.readXDRText(limit: 1024)
            count = try reader.readUInt32()
        }
    }

    public static func name(operation code: UInt32) -> String {
        code >= 3 && Int(code) - 3 < names.count ? names[Int(code) - 3] : code == 10044 ? "ILLEGAL" : "OP_\(code)"
    }

    private static let names = """
        ACCESS CLOSE COMMIT CREATE DELEGPURGE DELEGRETURN GETATTR GETFH LINK LOCK LOCKT LOCKU LOOKUP LOOKUPP NVERIFY
        OPEN OPENATTR OPEN_CONFIRM OPEN_DOWNGRADE PUTFH PUTPUBFH PUTROOTFH READ READDIR READLINK REMOVE RENAME RENEW
        RESTOREFH SAVEFH SECINFO SETATTR SETCLIENTID SETCLIENTID_CONFIRM VERIFY WRITE RELEASE_LOCKOWNER
        BACKCHANNEL_CTL BIND_CONN_TO_SESSION EXCHANGE_ID CREATE_SESSION DESTROY_SESSION FREE_STATEID GET_DIR_DELEGATION
        GETDEVICEINFO GETDEVICELIST LAYOUTCOMMIT LAYOUTGET LAYOUTRETURN SECINFO_NO_NAME SEQUENCE SET_SSV TEST_STATEID
        WANT_DELEGATION DESTROY_CLIENTID RECLAIM_COMPLETE ALLOCATE COPY COPY_NOTIFY DEALLOCATE IO_ADVISE LAYOUTERROR
        LAYOUTSTATS OFFLOAD_CANCEL OFFLOAD_STATUS READ_PLUS SEEK WRITE_SAME CLONE
        """.split(whereSeparator: \.isWhitespace).map(String.init)

    /// The arguments of an operation: `w` is a word, `d` a double word, `i` the 16 bytes of an
    /// identifier, `o` bytes with a length, `b` a list of words, `l` a list of identifiers and
    /// `n` a name. `O` and `C` are an offset and a count. `K`, `P` and `T` stand for a choice
    /// that decides what follows.
    private static let layouts: [UInt32: String] = [
        3: "w", 4: "wi", 5: "dw", 6: "Tnbo", 7: "d", 8: "i", 9: "b", 10: "", 11: "n", 12: "wwddK", 13: "wdddo",
        14: "wwidd", 15: "n", 16: "", 17: "bo", 18: "wwwdoP", 19: "w", 20: "iw", 21: "iwww", 22: "o", 23: "", 24: "",
        25: "iOC", 26: "ddwwb", 27: "", 28: "n", 29: "nn", 30: "d", 31: "", 32: "", 33: "n", 34: "ibo", 35: "dowoow",
        36: "dd", 37: "bo", 38: "iOwD", 39: "do", 44: "i", 45: "i", 52: "w", 53: "iwwww", 55: "l", 57: "d", 58: "w",
        59: "idd", 62: "idd", 69: "idw",
    ]

    private static func read(
        _ layout: Substring, _ reader: inout ByteReader, _ operation: inout Operation
    ) throws {
        for field in layout {
            switch field {
            case "w": try reader.skip(4)
            case "d": try reader.skip(8)
            case "i": try reader.skip(16)
            case "o": _ = try reader.readXDROpaque()
            case "n": operation.names.append(try reader.readXDRText())
            case "O": operation.offset = try reader.readUInt64()
            case "C": operation.count = try reader.readUInt32()
            case "D":
                // The contents of a file, which can be cut off.
                operation.count = try reader.readXDRCut().length
            case "b", "l":
                let count = Int(try reader.readUInt32())
                guard count <= reader.remaining else { throw DecodingError.invalidLength(count) }
                try reader.skip(count * (field == "b" ? 4 : 16))
            case "K":
                // A new owner of locks, or a known one.
                try read(try reader.readXDRBool() ? "wiwdo" : "iw", &reader, &operation)
            case "T":
                switch try reader.readUInt32() {
                case 3, 4: try reader.skip(8)  // the numbers of a device
                case 5: _ = try reader.readXDROpaque()  // the target of a link
                default: break
                }
            case "P":
                if try reader.readUInt32() == 1 {
                    switch try reader.readUInt32() {
                    case 0, 1: try read("bo", &reader, &operation)
                    case 2: try reader.skip(8)
                    case 3: try read("dbo", &reader, &operation)
                    case let mode: throw DecodingError.invalidValue(field: "NFS creation mode", value: UInt64(mode))
                    }
                }
                let claims = ["n", "w", "in", "n", "", "i", ""]
                let claim = Int(try reader.readUInt32())
                guard claims.indices.contains(claim) else {
                    throw DecodingError.invalidValue(field: "NFS claim", value: UInt64(claim))
                }
                try read(claims[claim][...], &reader, &operation)
            default: break
            }
        }
    }
}
