import Foundation

// MARK: - NFS (RFC 1094, RFC 1813, RFC 7530, RFC 8881; program 100003)

/// Names a file or a directory on one server. Only the server knows how.
public struct NFSFileHandle: Sendable, Hashable {
    public let bytes: Data
    public init(_ bytes: Data) { self.bytes = bytes }
}

/// The result of a procedure of NFS or MOUNT. The numbers mean the same in all versions.
public struct NFSStatus: RawRepresentable, Sendable, Hashable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    /// The name without the prefix of its version, such as `NOENT`.
    public var name: String? { rawValue == 0 ? "OK" : Self.names[rawValue] }

    /// The name in the standard of a version of NFS: `NFS3ERR_NOENT`.
    public func name(version: UInt32) -> String {
        let prefix = version == 2 ? "NFS" : "NFS\(version)"
        if rawValue == 0 { return "\(prefix)_OK" }
        // Version 4 renamed two of them.
        let renamed = version == 4 ? [13: "ACCESS", 10008: "DELAY"][rawValue] : nil
        let name = renamed ?? self.name ?? String(rawValue)
        return "\(prefix)ERR_\(name)"
    }

    /// The name in the standard of MOUNT: `MNT3ERR_ACCES`. Versions 1 and 2 use the errors of Unix.
    public func name(mountVersion version: UInt32) -> String {
        if version < 3 { return rawValue == 0 ? "OK" : "E\(name ?? String(rawValue))" }
        return rawValue == 0 ? "MNT3_OK" : "MNT3ERR_\(name ?? String(rawValue))"
    }

    private static let names: [UInt32: String] = {
        var names: [UInt32: String] = [
            1: "PERM", 2: "NOENT", 5: "IO", 6: "NXIO", 13: "ACCES", 17: "EXIST", 18: "XDEV", 19: "NODEV", 20: "NOTDIR",
            21: "ISDIR", 22: "INVAL", 27: "FBIG", 28: "NOSPC", 30: "ROFS", 31: "MLINK", 63: "NAMETOOLONG",
            66: "NOTEMPTY", 69: "DQUOT", 70: "STALE", 71: "REMOTE", 99: "WFLUSH",
        ]
        let later = """
            BADHANDLE NOT_SYNC BAD_COOKIE NOTSUPP TOOSMALL SERVERFAULT BADTYPE JUKEBOX SAME DENIED EXPIRED LOCKED GRACE
            FHEXPIRED SHARE_DENIED WRONGSEC CLID_INUSE RESOURCE MOVED NOFILEHANDLE MINOR_VERS_MISMATCH STALE_CLIENTID
            STALE_STATEID OLD_STATEID BAD_STATEID BAD_SEQID NOT_SAME LOCK_RANGE SYMLINK RESTOREFH LEASE_MOVED
            ATTRNOTSUPP NO_GRACE RECLAIM_BAD RECLAIM_CONFLICT BADXDR LOCKS_HELD OPENMODE BADOWNER BADCHAR BADNAME
            BAD_RANGE LOCK_NOTSUPP OP_ILLEGAL DEADLOCK FILE_OPEN ADMIN_REVOKED CB_PATH_DOWN BADIOMODE BADLAYOUT
            BAD_SESSION_DIGEST BADSESSION BADSLOT COMPLETE_ALREADY CONN_NOT_BOUND_TO_SESSION DELEG_ALREADY_WANTED
            BACK_CHAN_BUSY LAYOUTTRYLATER LAYOUTUNAVAILABLE NOMATCHING_LAYOUT RECALLCONFLICT UNKNOWN_LAYOUTTYPE
            SEQ_MISORDERED SEQUENCE_POS REQ_TOO_BIG REP_TOO_BIG REP_TOO_BIG_TO_CACHE RETRY_UNCACHED_REP UNSAFE_COMPOUND
            TOO_MANY_OPS OP_NOT_IN_SESSION HASH_ALG_UNSUPP
            """
        for (index, name) in later.split(whereSeparator: \.isWhitespace).enumerated() {
            names[10001 + UInt32(index)] = String(name)
        }
        // The number before these has no meaning.
        let last = """
            CLIENTID_BUSY PNFS_IO_HOLE SEQ_FALSE_RETRY BAD_HIGH_SLOT DEADSESSION ENCR_ALG_UNSUPP PNFS_NO_LAYOUT NOT_ONLY_OP
            WRONG_CRED WRONG_TYPE DIRDELEG_UNAVAIL REJECT_DELEG RETURNCONFLICT DELEG_REVOKED PARTNER_NOTSUPP
            PARTNER_NO_AUTH UNION_NOTSUPP OFFLOAD_DENIED WRONG_LFS BADLABEL OFFLOAD_NO_REQS NOXATTR XATTR2BIG
            """
        for (index, name) in last.split(whereSeparator: \.isWhitespace).enumerated() {
            names[10074 + UInt32(index)] = String(name)
        }
        return names
    }()
}

/// NFS version 3 (RFC 1813).
public enum NFS3 {
    /// The name of a procedure, `nil` for an unknown one.
    public static func name(procedure: UInt32) -> String? {
        names.indices.contains(Int(procedure)) ? names[Int(procedure)] : nil
    }
    private static let names = [
        "NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE", "CREATE", "MKDIR", "SYMLINK",
        "MKNOD", "REMOVE", "RMDIR", "RENAME", "LINK", "READDIR", "READDIRPLUS", "FSSTAT", "FSINFO", "PATHCONF", "COMMIT",
    ]

    public struct FileType: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public var description: String {
            let names = ["file", "directory", "block device", "character device", "link", "socket", "pipe"]
            return (1...7).contains(rawValue) ? names[Int(rawValue) - 1] : "type \(rawValue)"
        }
    }

    public struct Time: Sendable, Hashable {
        /// Since 1970.
        public let seconds, nanoseconds: UInt32
    }

    /// The numbers of a device.
    public struct Device: Sendable, Hashable {
        public let major, minor: UInt32
    }

    public struct Attributes: Sendable, Hashable {
        public let type: FileType
        public let mode, links, userID, groupID: UInt32
        public let size, usedBytes: UInt64
        public let device: Device
        public let fileSystemID, fileID: UInt64
        public let accessed, modified, changed: Time
    }

    /// What a file was like before a change, and what it is like after it.
    public struct Change: Sendable, Hashable {
        public struct Before: Sendable, Hashable {
            public let size: UInt64
            public let modified, changed: Time
        }
        public let before: Before?
        public let after: Attributes?
    }

    /// The attributes that a client wants to change.
    public struct NewAttributes: Sendable, Hashable {
        public enum NewTime: Sendable, Hashable {
            case keep
            case now
            case set(Time)
        }
        public let mode, userID, groupID: UInt32?
        public let size: UInt64?
        public let accessed, modified: NewTime
    }

    /// A name in a directory.
    public struct Place: Sendable, Hashable {
        public let directory: NFSFileHandle
        public let name: String
    }

    public enum Creation: Sendable, Hashable {
        case unchecked(NewAttributes)
        /// Fails if the file exists.
        case guarded(NewAttributes)
        /// The same, and a repeated call with this number does not fail.
        case exclusive(Data)
    }

    /// When written bytes must be on the disk of the server.
    public enum Stability: UInt32, Sendable, Hashable {
        case unstable = 0, data, file
        public var name: String { ["UNSTABLE", "DATA_SYNC", "FILE_SYNC"][Int(rawValue)] }
    }

    public enum Call: Sendable, Hashable {
        case null
        case getAttributes(NFSFileHandle)
        /// The change happens only if the file was last changed at `guardedBy`.
        case setAttributes(NFSFileHandle, NewAttributes, guardedBy: Time?)
        case lookup(Place)
        case access(NFSFileHandle, UInt32)
        case readLink(NFSFileHandle)
        case read(NFSFileHandle, offset: UInt64, count: UInt32)
        /// `bytes` can be shorter than `count`, if the message was cut off.
        case write(NFSFileHandle, offset: UInt64, count: UInt32, Stability?, bytes: Data)
        case create(Place, Creation)
        case makeDirectory(Place, NewAttributes)
        case makeLink(Place, NewAttributes, target: String)
        case makeNode(Place, FileType, NewAttributes?, Device?)
        case remove(Place)
        case removeDirectory(Place)
        case rename(Place, to: Place)
        case link(NFSFileHandle, Place)
        case readDirectory(NFSFileHandle, cookie: UInt64, verifier: Data, count: UInt32)
        case readDirectoryPlus(
            NFSFileHandle, cookie: UInt64, verifier: Data, directoryCount: UInt32, maximumCount: UInt32)
        case fileSystemStatus(NFSFileHandle)
        case fileSystemInformation(NFSFileHandle)
        case pathConfiguration(NFSFileHandle)
        case commit(NFSFileHandle, offset: UInt64, count: UInt32)
        case other(Data)

        public init(procedure: UInt32, _ arguments: Data) throws {
            var reader = ByteReader(arguments)
            switch procedure {
            case 0: self = .null
            case 1: self = .getAttributes(try reader.readHandle())
            case 2:
                self = .setAttributes(
                    try reader.readHandle(), try reader.readNewAttributes(),
                    guardedBy: try reader.readXDROptional { try $0.readNFSTime() })
            case 3: self = .lookup(try reader.readPlace())
            case 4: self = .access(try reader.readHandle(), try reader.readUInt32())
            case 5: self = .readLink(try reader.readHandle())
            case 6: self = .read(try reader.readHandle(), offset: try reader.readUInt64(), count: try reader.readUInt32())
            case 7:
                let (handle, offset, count) = (try reader.readHandle(), try reader.readUInt64(), try reader.readUInt32())
                let stability = Stability(rawValue: try reader.readUInt32())
                self = .write(handle, offset: offset, count: count, stability, bytes: try reader.readXDRCut().bytes)
            case 8:
                let place = try reader.readPlace()
                switch try reader.readUInt32() {
                case 0: self = .create(place, .unchecked(try reader.readNewAttributes()))
                case 1: self = .create(place, .guarded(try reader.readNewAttributes()))
                case 2: self = .create(place, .exclusive(try reader.readBytes(8)))
                case let mode: throw DecodingError.invalidValue(field: "NFS creation mode", value: UInt64(mode))
                }
            case 9: self = .makeDirectory(try reader.readPlace(), try reader.readNewAttributes())
            case 10:
                self = .makeLink(
                    try reader.readPlace(), try reader.readNewAttributes(), target: try reader.readXDRText())
            case 11:
                let (place, type) = (try reader.readPlace(), FileType(rawValue: try reader.readUInt32()))
                let attributes = [3, 4, 6, 7].contains(type.rawValue) ? try reader.readNewAttributes() : nil
                let hasDevice = type.rawValue == 3 || type.rawValue == 4
                self = .makeNode(
                    place, type, attributes,
                    hasDevice ? Device(major: try reader.readUInt32(), minor: try reader.readUInt32()) : nil)
            case 12: self = .remove(try reader.readPlace())
            case 13: self = .removeDirectory(try reader.readPlace())
            case 14: self = .rename(try reader.readPlace(), to: try reader.readPlace())
            case 15: self = .link(try reader.readHandle(), try reader.readPlace())
            case 16:
                self = .readDirectory(
                    try reader.readHandle(), cookie: try reader.readUInt64(), verifier: try reader.readBytes(8),
                    count: try reader.readUInt32())
            case 17:
                self = .readDirectoryPlus(
                    try reader.readHandle(), cookie: try reader.readUInt64(), verifier: try reader.readBytes(8),
                    directoryCount: try reader.readUInt32(), maximumCount: try reader.readUInt32())
            case 18: self = .fileSystemStatus(try reader.readHandle())
            case 19: self = .fileSystemInformation(try reader.readHandle())
            case 20: self = .pathConfiguration(try reader.readHandle())
            case 21: self = .commit(try reader.readHandle(), offset: try reader.readUInt64(), count: try reader.readUInt32())
            default: self = .other(reader.readRemaining())
            }
        }

        /// The file or directory that the call is about. For a name, that is its directory.
        public var handle: NFSFileHandle? {
            switch self {
            case .null, .other: nil
            case .getAttributes(let file), .setAttributes(let file, _, _), .access(let file, _), .readLink(let file),
                .read(let file, _, _), .write(let file, _, _, _, _), .link(let file, _), .readDirectory(let file, _, _, _),
                .readDirectoryPlus(let file, _, _, _, _), .fileSystemStatus(let file), .fileSystemInformation(let file),
                .pathConfiguration(let file), .commit(let file, _, _):
                file
            case .lookup(let place), .create(let place, _), .makeDirectory(let place, _), .makeLink(let place, _, _),
                .makeNode(let place, _, _, _), .remove(let place), .removeDirectory(let place), .rename(let place, _):
                place.directory
            }
        }

        /// The name that the call is about.
        public var name: String? {
            switch self {
            case .lookup(let place), .create(let place, _), .makeDirectory(let place, _), .makeLink(let place, _, _),
                .makeNode(let place, _, _, _), .remove(let place), .removeDirectory(let place), .rename(let place, _),
                .link(_, let place):
                place.name
            default: nil
            }
        }
    }

    /// An entry of a directory.
    public struct Entry: Sendable, Hashable {
        public let fileID: UInt64
        public let name: String
        /// Where the next call goes on.
        public let cookie: UInt64
        /// Only `READDIRPLUS` tells these.
        public var attributes: Attributes?
        public var handle: NFSFileHandle?
    }

    public struct FileSystemStatus: Sendable, Hashable {
        public let totalBytes, freeBytes, availableBytes, totalFiles, freeFiles, availableFiles: UInt64
        /// Seconds for which the numbers are likely to stay the same.
        public let validSeconds: UInt32
    }

    public struct FileSystemInformation: Sendable, Hashable {
        public let maximumRead, preferredRead, readMultiple: UInt32
        public let maximumWrite, preferredWrite, writeMultiple, preferredDirectoryRead: UInt32
        public let maximumFileSize: UInt64
        public let timeStep: Time
        public let properties: UInt32
    }

    public struct PathConfiguration: Sendable, Hashable {
        public let maximumLinks, maximumName: UInt32
        public let rejectsLongNames, restrictsOwnerChange, ignoresCase, keepsCase: Bool
    }

    /// What a procedure returns if it succeeds.
    public enum Result: Sendable, Hashable {
        case null
        case attributes(Attributes)
        case changed(Change)
        case found(NFSFileHandle, Attributes?, directory: Attributes?)
        case access(Attributes?, UInt32)
        case link(Attributes?, target: String)
        /// `bytes` can be shorter than `count`, if the message was cut off.
        case contents(Attributes?, count: UInt32, isEnd: Bool, bytes: Data)
        case written(Change, count: UInt32, Stability?, verifier: Data)
        case created(NFSFileHandle?, Attributes?, directory: Change)
        case renamed(from: Change, to: Change)
        case linked(Attributes?, directory: Change)
        /// `isComplete` is false if the message was cut off.
        case entries(Attributes?, verifier: Data, [Entry], isEnd: Bool, isComplete: Bool)
        case fileSystemStatus(Attributes?, FileSystemStatus)
        case fileSystemInformation(Attributes?, FileSystemInformation)
        case pathConfiguration(Attributes?, PathConfiguration)
        case committed(Change, verifier: Data)
        case other(Data)
    }

    public struct Reply: Sendable, Hashable {
        public let status: NFSStatus
        /// `nil` after an error.
        public let result: Result?

        public init(procedure: UInt32, _ results: Data) throws {
            var reader = ByteReader(results)
            guard procedure != 0 else {
                (status, result) = (NFSStatus(rawValue: 0), .null)
                return
            }
            status = NFSStatus(rawValue: try reader.readUInt32())
            result = status.rawValue == 0 ? try Self.read(procedure, &reader) : nil
        }

        private static func read(_ procedure: UInt32, _ reader: inout ByteReader) throws -> Result {
            switch procedure {
            case 1: return .attributes(try reader.readAttributes())
            case 2, 12, 13: return .changed(try reader.readChange())
            case 3:
                return .found(
                    try reader.readHandle(), try reader.readOptionalAttributes(), directory: try reader.readOptionalAttributes())
            case 4: return .access(try reader.readOptionalAttributes(), try reader.readUInt32())
            case 5: return .link(try reader.readOptionalAttributes(), target: try reader.readXDRText())
            case 6:
                let attributes = try reader.readOptionalAttributes()
                let (count, isEnd) = (try reader.readUInt32(), try reader.readXDRBool())
                return .contents(attributes, count: count, isEnd: isEnd, bytes: try reader.readXDRCut().bytes)
            case 7:
                return .written(
                    try reader.readChange(), count: try reader.readUInt32(), Stability(rawValue: try reader.readUInt32()),
                    verifier: try reader.readBytes(8))
            case 8...11:
                return .created(
                    try reader.readXDROptional { try $0.readHandle() }, try reader.readOptionalAttributes(),
                    directory: try reader.readChange())
            case 14: return .renamed(from: try reader.readChange(), to: try reader.readChange())
            case 15: return .linked(try reader.readOptionalAttributes(), directory: try reader.readChange())
            case 16, 17:
                let (attributes, verifier) = (try reader.readOptionalAttributes(), try reader.readBytes(8))
                var entries: [Entry] = []
                do {
                    while try reader.readXDRBool() {
                        var entry = Entry(
                            fileID: try reader.readUInt64(), name: try reader.readXDRText(), cookie: try reader.readUInt64())
                        if procedure == 17 {
                            entry.attributes = try reader.readOptionalAttributes()
                            entry.handle = try reader.readXDROptional { try $0.readHandle() }
                        }
                        entries.append(entry)
                    }
                    return .entries(
                        attributes, verifier: verifier, entries, isEnd: try reader.readXDRBool(), isComplete: true)
                } catch {
                    return .entries(attributes, verifier: verifier, entries, isEnd: false, isComplete: false)
                }
            case 18:
                let attributes = try reader.readOptionalAttributes()
                return .fileSystemStatus(
                    attributes,
                    FileSystemStatus(
                        totalBytes: try reader.readUInt64(), freeBytes: try reader.readUInt64(),
                        availableBytes: try reader.readUInt64(), totalFiles: try reader.readUInt64(),
                        freeFiles: try reader.readUInt64(), availableFiles: try reader.readUInt64(),
                        validSeconds: try reader.readUInt32()))
            case 19:
                let attributes = try reader.readOptionalAttributes()
                return .fileSystemInformation(
                    attributes,
                    FileSystemInformation(
                        maximumRead: try reader.readUInt32(), preferredRead: try reader.readUInt32(),
                        readMultiple: try reader.readUInt32(), maximumWrite: try reader.readUInt32(),
                        preferredWrite: try reader.readUInt32(), writeMultiple: try reader.readUInt32(),
                        preferredDirectoryRead: try reader.readUInt32(), maximumFileSize: try reader.readUInt64(),
                        timeStep: try reader.readNFSTime(), properties: try reader.readUInt32()))
            case 20:
                let attributes = try reader.readOptionalAttributes()
                return .pathConfiguration(
                    attributes,
                    PathConfiguration(
                        maximumLinks: try reader.readUInt32(), maximumName: try reader.readUInt32(),
                        rejectsLongNames: try reader.readXDRBool(), restrictsOwnerChange: try reader.readXDRBool(),
                        ignoresCase: try reader.readXDRBool(), keepsCase: try reader.readXDRBool()))
            case 21: return .committed(try reader.readChange(), verifier: try reader.readBytes(8))
            default: return .other(reader.readRemaining())
            }
        }
    }
}

extension ByteReader {
    fileprivate mutating func readHandle() throws -> NFSFileHandle { NFSFileHandle(try readXDROpaque(limit: 64)) }
    fileprivate mutating func readPlace() throws -> NFS3.Place {
        NFS3.Place(directory: try readHandle(), name: try readXDRText())
    }
    fileprivate mutating func readNFSTime() throws -> NFS3.Time {
        NFS3.Time(seconds: try readUInt32(), nanoseconds: try readUInt32())
    }
    fileprivate mutating func readAttributes() throws -> NFS3.Attributes {
        NFS3.Attributes(
            type: NFS3.FileType(rawValue: try readUInt32()), mode: try readUInt32(), links: try readUInt32(),
            userID: try readUInt32(), groupID: try readUInt32(), size: try readUInt64(), usedBytes: try readUInt64(),
            device: NFS3.Device(major: try readUInt32(), minor: try readUInt32()), fileSystemID: try readUInt64(),
            fileID: try readUInt64(), accessed: try readNFSTime(), modified: try readNFSTime(), changed: try readNFSTime())
    }
    fileprivate mutating func readOptionalAttributes() throws -> NFS3.Attributes? {
        try readXDROptional { try $0.readAttributes() }
    }
    fileprivate mutating func readChange() throws -> NFS3.Change {
        NFS3.Change(
            before: try readXDROptional {
                NFS3.Change.Before(size: try $0.readUInt64(), modified: try $0.readNFSTime(), changed: try $0.readNFSTime())
            }, after: try readOptionalAttributes())
    }
    fileprivate mutating func readNewAttributes() throws -> NFS3.NewAttributes {
        func time(_ reader: inout ByteReader) throws -> NFS3.NewAttributes.NewTime {
            switch try reader.readUInt32() {
            case 0: return .keep
            case 1: return .now
            case 2: return .set(try reader.readNFSTime())
            case let how: throw DecodingError.invalidValue(field: "NFS time setting", value: UInt64(how))
            }
        }
        return NFS3.NewAttributes(
            mode: try readXDROptional { try $0.readUInt32() }, userID: try readXDROptional { try $0.readUInt32() },
            groupID: try readXDROptional { try $0.readUInt32() }, size: try readXDROptional { try $0.readUInt64() },
            accessed: try time(&self), modified: try time(&self))
    }
}

/// NFS version 2 (RFC 1094): what a call is about, and how it ended.
public enum NFS2 {
    public static func name(procedure: UInt32) -> String? {
        let names = [
            "NULL", "GETATTR", "SETATTR", "ROOT", "LOOKUP", "READLINK", "READ", "WRITECACHE", "WRITE", "CREATE", "REMOVE",
            "RENAME", "LINK", "SYMLINK", "MKDIR", "RMDIR", "READDIR", "STATFS",
        ]
        return names.indices.contains(Int(procedure)) ? names[Int(procedure)] : nil
    }

    /// The names in a call: one, or two for `RENAME`.
    public static func names(procedure: UInt32, _ arguments: Data) -> [String] {
        var reader = ByteReader(arguments)
        func name(_ reader: inout ByteReader) -> String? {
            guard (try? reader.skip(32)) != nil else { return nil }
            return try? reader.readXDRText(limit: 255)
        }
        switch procedure {
        case 4, 9, 10, 13, 14, 15: return [name(&reader)].compactMap { $0 }
        case 11: return [name(&reader), name(&reader)].compactMap { $0 }
        case 12:
            // The handle of the file comes first.
            return (try? reader.skip(32)) == nil ? [] : [name(&reader)].compactMap { $0 }
        default: return []
        }
    }

    /// `nil` for the procedures that return nothing.
    public static func status(procedure: UInt32, _ results: Data) -> NFSStatus? {
        guard ![0, 3, 7].contains(procedure) else { return nil }
        var reader = ByteReader(results)
        return (try? reader.readUInt32()).map(NFSStatus.init)
    }
}
