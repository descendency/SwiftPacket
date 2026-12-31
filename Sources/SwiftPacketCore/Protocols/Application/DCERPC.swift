import Foundation

/// One fragment of a remote procedure call (C706 chapter 12, MS-RPCE), as named pipes over SMB and
/// TCP port 135 carry it.
public struct DCERPCMessage: Sendable, Equatable {
    /// An interface, or the encoding of its data.
    public struct Interface: Sendable, Equatable {
        public let uuid: UUID
        public let version: UInt32
        /// A short name of an interface in common use.
        public var name: String? { DCERPCMessage.names[uuid.uuidString] }
    }
    public struct Context: Sendable, Equatable {
        public let id: UInt16
        public let interface: Interface
        public let encodings: [Interface]
    }
    public struct Answer: Sendable, Equatable {
        /// Zero if the server accepts the context.
        public let result: UInt16
        public let reason: UInt16
        public let encoding: Interface
    }
    public enum Body: Sendable, Equatable {
        case bind([Context])
        case bindAnswer(address: String, [Answer])
        case request(contextID: UInt16, operation: UInt16, object: UUID?, data: Data)
        case response(contextID: UInt16, data: Data)
        case fault(status: UInt32)
        case other(Data)
    }

    public let type: UInt8
    /// Bit 0 marks the first fragment and bit 1 the last.
    public let flags: UInt8
    public let callID: UInt32
    public let fragmentLength: Int
    public let authentication: Data
    public let body: Body

    private static let names: [String: String] = [
        "4B324FC8-1670-01D3-1278-5A47BF6EE188": "srvsvc", "6BFFD098-A112-3610-9833-46C3F87E345A": "wkssvc",
        "367ABB81-9844-35F1-AD32-98F038001003": "svcctl", "12345778-1234-ABCD-EF00-0123456789AB": "lsarpc",
        "12345778-1234-ABCD-EF00-0123456789AC": "samr", "12345678-1234-ABCD-EF00-01234567CFFB": "netlogon",
        "338CD001-2244-31F1-AAAA-900038001003": "winreg", "86D35949-83C9-4044-B424-DB363231FD0C": "schedule",
        "E1AF8308-5D1F-11C9-91A4-08002B14A0FA": "epmapper", "E3514235-4B06-11D1-AB04-00C04FC2DCD2": "drsuapi",
        "12345678-1234-ABCD-EF00-0123456789AB": "spoolss", "8A885D04-1CEB-11C9-9FE8-08002B104860": "ndr",
    ]

    public static func parse(_ data: Data) -> DCERPCMessage? { try? read(data) }

    private static func read(_ data: Data) throws -> DCERPCMessage? {
        // The fifth byte gives the byte order. All systems in use have the lowest byte first.
        var reader = ByteReader(data)
        guard try reader.readUInt8() == 5, try reader.readUInt8() < 2 else { return nil }
        let (type, flags) = (try reader.readUInt8(), try reader.readUInt8())
        guard try reader.readUInt8() == 0x10 else { return nil }
        try reader.skip(3)
        let length = Int(try reader.readUInt16LE())
        let codeLength = Int(try reader.readUInt16LE())
        let call = try reader.readUInt32LE()
        // The login data has eight bytes of its own before the code.
        let ending = codeLength == 0 ? 0 : codeLength + 8
        guard length >= 16 + ending, length <= data.count else { return nil }
        let content = data[(data.startIndex + 16)..<(data.startIndex + length - ending)]
        let code = data[(data.startIndex + length - codeLength)..<(data.startIndex + length)]
        return DCERPCMessage(
            type: type, flags: flags, callID: call, fragmentLength: length, authentication: code,
            body: try body(type, flags, content))
    }

    private static func body(_ type: UInt8, _ flags: UInt8, _ data: Data) throws -> Body {
        var reader = ByteReader(data)
        func interface() throws -> Interface {
            Interface(uuid: try reader.readWindowsUUID(), version: try reader.readUInt32LE())
        }
        switch type {
        case 0:
            try reader.skip(4)
            let (context, operation) = (try reader.readUInt16LE(), try reader.readUInt16LE())
            let object = flags & 0x80 != 0 ? try reader.readWindowsUUID() : nil
            return .request(contextID: context, operation: operation, object: object, data: reader.readRemaining())
        case 2:
            try reader.skip(4)
            let context = try reader.readUInt16LE()
            try reader.skip(2)
            return .response(contextID: context, data: reader.readRemaining())
        case 3:
            try reader.skip(8)
            return .fault(status: try reader.readUInt32LE())
        case 11, 14:
            try reader.skip(8)
            let count = try reader.readUInt8()
            try reader.skip(3)
            return .bind(
                try readList(count) { _ in
                    let id = try reader.readUInt16LE()
                    let encodings = try reader.readUInt8()
                    try reader.skip(1)
                    return Context(id: id, interface: try interface(), encodings: try readList(encodings) { _ in try interface() })
                })
        case 12, 15:
            try reader.skip(8)
            let address = try reader.readBytes(Int(try reader.readUInt16LE()))
            // The header has sixteen bytes, so four-byte steps count the same from here.
            try reader.skip((4 - reader.bytesRead % 4) % 4)
            let count = try reader.readUInt8()
            try reader.skip(3)
            return .bindAnswer(
                address: String(decoding: address.prefix { $0 != 0 }, as: UTF8.self),
                try readList(count) { _ in
                    Answer(result: try reader.readUInt16LE(), reason: try reader.readUInt16LE(), encoding: try interface())
                })
        default: return .other(data)
        }
    }
}

extension ByteReader {
    /// A UUID whose first three parts have the lowest byte first, as Windows stores it.
    mutating func readWindowsUUID() throws -> UUID {
        let b = Array(try readBytes(16))
        return UUID(uuid: (b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    /// Text of `count` bytes in UTF-16 with the lowest byte first.
    mutating func readWideText(_ count: Int) throws -> String {
        let bytes = try readBytes(count)
        guard count % 2 == 0, let text = String(data: bytes, encoding: .utf16LittleEndian) else {
            throw DecodingError.malformed("Text is not UTF-16")
        }
        return text
    }

    /// A count of 100-nanosecond steps since 1601. `nil` for the values that mean no time.
    mutating func readWindowsTime() throws -> Date? {
        let value = try readUnsignedLE(8)
        guard value > 0, value < 1 << 63 else { return nil }
        return Date(timeIntervalSince1970: Double(value) / 10_000_000 - 11_644_473_600)
    }
}
