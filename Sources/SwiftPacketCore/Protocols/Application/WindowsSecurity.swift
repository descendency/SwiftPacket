import Foundation

/// The name of a user or group, such as `S-1-5-32-544` (MS-DTYP §2.4.2).
public struct WindowsSID: Sendable, Hashable, CustomStringConvertible {
    public let authority: UInt64
    public let parts: [UInt32]
    public var description: String { (["S-1", String(authority)] + parts.map(String.init)).joined(separator: "-") }

    init(_ reader: inout ByteReader) throws {
        let version = try reader.readUInt8()
        guard version == 1 else { throw DecodingError.invalidValue(field: "SID revision", value: UInt64(version)) }
        let count = try reader.readUInt8()
        authority = try reader.readUnsigned(6)
        parts = try (0..<count).map { _ in try reader.readUInt32LE() }
    }
}

/// Who owns an object and who may use it (MS-DTYP §2.4.6).
public struct WindowsSecurityDescriptor: Sendable, Equatable {
    public struct Entry: Sendable, Equatable {
        /// 0 allows, 1 denies and 2 audits. Higher types have more fields and no ``sid`` here.
        public let type: UInt8
        public let flags: UInt8
        public let mask: UInt32
        public let sid: WindowsSID?
    }
    public let control: UInt16
    public let owner: WindowsSID?
    public let group: WindowsSID?
    public let auditing: [Entry]?
    /// `nil` allows everyone, and an empty list no one.
    public let access: [Entry]?

    public static func parse(_ data: Data) -> WindowsSecurityDescriptor? { try? WindowsSecurityDescriptor(data) }

    init(_ data: Data) throws {
        var reader = ByteReader(data)
        guard try reader.readUInt8() == 1 else { throw DecodingError.malformed("An unknown security descriptor") }
        try reader.skip(1)
        control = try reader.readUInt16LE()
        let places = try (0..<4).map { _ in Int(try reader.readUInt32LE()) }
        func part(_ index: Int) throws -> ByteReader? {
            guard places[index] > 0 else { return nil }
            var reader = ByteReader(data)
            try reader.skip(places[index])
            return reader
        }
        func sid(_ index: Int) throws -> WindowsSID? {
            guard var reader = try part(index) else { return nil }
            return try WindowsSID(&reader)
        }
        func list(_ index: Int) throws -> [Entry]? {
            guard var reader = try part(index) else { return nil }
            try reader.skip(4)
            let count = try reader.readUInt16LE()
            try reader.skip(2)
            return try (0..<count).map { _ in
                let (type, flags, size) = (try reader.readUInt8(), try reader.readUInt8(), Int(try reader.readUInt16LE()))
                guard size >= 8 else { throw DecodingError.invalidLength(size) }
                let mask = try reader.readUInt32LE()
                var rest = ByteReader(try reader.readBytes(size - 8))
                return Entry(type: type, flags: flags, mask: mask, sid: type < 4 ? try WindowsSID(&rest) : nil)
            }
        }
        (owner, group, auditing, access) = (try sid(0), try sid(1), try list(2), try list(3))
    }
}
