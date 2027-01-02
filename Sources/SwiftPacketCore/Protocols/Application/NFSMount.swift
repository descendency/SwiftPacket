import Foundation

// MARK: - MOUNT (RFC 1094 appendix A, RFC 1813 appendix I, program 100005)

/// What a client asks the server that hands out file systems.
public enum NFSMountCall: Sendable, Hashable {
    case null
    case mount(path: String)
    /// Who has mounted what.
    case dump
    case unmount(path: String)
    case unmountAll
    /// What can be mounted.
    case exports
    /// `PATHCONF` of version 2.
    case pathConfiguration(path: String)
    case other(Data)

    public init(procedure: UInt32, _ arguments: Data) throws {
        var reader = ByteReader(arguments)
        switch procedure {
        case 0: self = .null
        case 1: self = .mount(path: try reader.readXDRText(limit: 1024))
        case 2: self = .dump
        case 3: self = .unmount(path: try reader.readXDRText(limit: 1024))
        case 4: self = .unmountAll
        case 5, 6: self = .exports
        case 7: self = .pathConfiguration(path: try reader.readXDRText(limit: 1024))
        default: self = .other(reader.readRemaining())
        }
    }

    public static func name(procedure: UInt32) -> String? {
        let names = ["NULL", "MNT", "DUMP", "UMNT", "UMNTALL", "EXPORT", "EXPORTALL", "PATHCONF"]
        return names.indices.contains(Int(procedure)) ? names[Int(procedure)] : nil
    }
}

/// What that server answers.
public enum NFSMountReply: Sendable, Hashable {
    public struct Mount: Sendable, Hashable {
        public let host, path: String
    }
    public struct Export: Sendable, Hashable {
        public let path: String
        /// Who may mount it. Empty for everybody.
        public let groups: [String]
    }

    case null
    /// The handle of the directory, and the flavors of RPC credentials that the server takes.
    /// Versions 1 and 2 do not tell them.
    case mounted(NFSFileHandle, flavors: [UInt32])
    case failed(NFSStatus)
    case mounts([Mount])
    case exports([Export])
    case other(Data)

    public init(version: UInt32, procedure: UInt32, _ results: Data) throws {
        var reader = ByteReader(results)
        switch procedure {
        case 0, 3, 4: self = .null
        case 1:
            let status = NFSStatus(rawValue: try reader.readUInt32())
            if status.rawValue != 0 {
                self = .failed(status)
            } else if version < 3 {
                self = .mounted(NFSFileHandle(try reader.readXDRFixed(32)), flavors: [])
            } else {
                let handle = NFSFileHandle(try reader.readXDROpaque(limit: 64))
                self = .mounted(handle, flavors: try readList(try reader.readUInt32()) { _ in try reader.readUInt32() })
            }
        case 2:
            self = .mounts(
                try reader.readXDRList { Mount(host: try $0.readXDRText(), path: try $0.readXDRText()) })
        case 5, 6:
            self = .exports(
                try reader.readXDRList { reader in
                    Export(path: try reader.readXDRText(), groups: try reader.readXDRList { try $0.readXDRText() })
                })
        default: self = .other(reader.readRemaining())
        }
    }
}
