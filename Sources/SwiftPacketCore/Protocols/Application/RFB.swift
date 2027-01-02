import Foundation

// MARK: - RFB, the protocol of VNC (RFC 6143, TCP 5900)

/// The version that each side of an RFB connection names first.
public struct RFBVersion: Sendable, Hashable, CustomStringConvertible {
    /// `RFB 003.008` and a line feed.
    public static let size = 12

    public let major: Int
    public let minor: Int

    public init(major: Int, minor: Int) { (self.major, self.minor) = (major, minor) }

    public static func parse(_ data: Data) -> RFBVersion? {
        let bytes = Array(data.prefix(size))
        guard bytes.count == size, bytes.starts(with: Array("RFB ".utf8)), bytes[7] == UInt8(ascii: "."),
            bytes[11] == 0x0A, let major = number(bytes[4..<7]), let minor = number(bytes[8..<11])
        else { return nil }
        return RFBVersion(major: major, minor: minor)
    }

    private static func number(_ digits: ArraySlice<UInt8>) -> Int? {
        digits.reduce(Int?(0)) { value, digit in
            guard let value, 0x30...0x39 ~= digit else { return nil }
            return value * 10 + Int(digit - 0x30)
        }
    }

    /// As on the wire, such as `003.008`.
    public var description: String { "\(Self.padded(major)).\(Self.padded(minor))" }

    private static func padded(_ number: Int) -> String {
        let text = String(number)
        return String(repeating: "0", count: max(0, 3 - text.count)) + text
    }

    /// The server lists its security types, and the client chooses, since 3.7.
    /// Before, the server decides. Apple's 3.889 is like 3.8.
    public var listsSecurityTypes: Bool { major > 3 || minor >= 7 }

    /// A server of 3.8 also says how no authentication went, and gives the reason
    /// of a failure.
    public var explainsFailures: Bool { major > 3 || minor >= 8 }
}

/// How an RFB client proves who it is.
public struct RFBSecurityType: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    /// The server refuses the connection, and a reason follows.
    public static let invalid = RFBSecurityType(rawValue: 0)
    public static let none = RFBSecurityType(rawValue: 1)
    public static let vnc = RFBSecurityType(rawValue: 2)
    public static let tight = RFBSecurityType(rawValue: 16)
    public static let veNCrypt = RFBSecurityType(rawValue: 19)
    public static let appleRemoteDesktop = RFBSecurityType(rawValue: 30)

    /// As registered with IANA.
    public var description: String {
        switch rawValue {
        case 0: "Invalid"
        case 1: "None"
        case 2: "VNC Authentication"
        case 3...15, 128...255: "RealVNC"
        case 16: "Tight"
        case 17: "Ultra"
        case 18: "TLS"
        case 19: "VeNCrypt"
        case 20: "SASL"
        case 21: "MD5 hash authentication"
        case 22: "Colin Dean xvp"
        case 23: "Secure Tunnel"
        case 24: "Integrated SSH"
        case 30...35: "Apple Remote Desktop"
        default: "\(rawValue)"
        }
    }
}

/// The first message of Apple's authentication: the server's half of a
/// Diffie-Hellman exchange, which hides the name and the password.
public struct RFBAppleChallenge: Sendable, Hashable {
    public let generator: UInt16
    public let prime: Data
    public let publicKey: Data
    public var bytesConsumed: Int { 4 + prime.count + publicKey.count }

    public static func parse(_ data: Data) -> RFBAppleChallenge? {
        var reader = ByteReader(data)
        guard let generator = try? reader.readUInt16(), let length = try? reader.readUInt16(),
            let prime = try? reader.readBytes(Int(length)), let key = try? reader.readBytes(Int(length))
        else { return nil }
        return RFBAppleChallenge(generator: generator, prime: Data(prime), publicKey: Data(key))
    }
}

/// How the pixels of an RFB desktop look.
public struct RFBPixelFormat: Sendable, Hashable {
    public let bitsPerPixel: UInt8
    public let depth: UInt8
    public let isBigEndian: Bool
    public let isTrueColor: Bool
    public let redMax: UInt16
    public let greenMax: UInt16
    public let blueMax: UInt16
    public let redShift: UInt8
    public let greenShift: UInt8
    public let blueShift: UInt8
}

/// What an RFB server says before the first pixels.
public struct RFBServerInit: Sendable, Hashable {
    /// The bytes before the name.
    public static let headerSize = 24

    public let width: UInt16
    public let height: UInt16
    public let pixelFormat: RFBPixelFormat
    /// How long the name is, which may not have arrived.
    public let nameLength: Int
    /// The bytes of the name, as far as they are there.
    public let nameBytes: Data

    public var bytesConsumed: Int { Self.headerSize + nameLength }
    public var isComplete: Bool { nameBytes.count == nameLength }
    public var name: String { String(decoding: nameBytes, as: UTF8.self) }

    /// Reads the message, whose name may be incomplete.
    public static func parse(_ data: Data) -> RFBServerInit? {
        var reader = ByteReader(data)
        guard let width = try? reader.readUInt16(), let height = try? reader.readUInt16(),
            let format = try? reader.readBytes(16).map({ $0 }), let length = try? reader.readUInt32()
        else { return nil }
        func two(_ place: Int) -> UInt16 { UInt16(format[place]) << 8 | UInt16(format[place + 1]) }
        return RFBServerInit(
            width: width, height: height,
            pixelFormat: RFBPixelFormat(
                bitsPerPixel: format[0], depth: format[1], isBigEndian: format[2] != 0, isTrueColor: format[3] != 0,
                redMax: two(4), greenMax: two(6), blueMax: two(8), redShift: format[10], greenShift: format[11],
                blueShift: format[12]),
            nameLength: Int(length), nameBytes: Data(reader.readRemaining().prefix(Int(length))))
    }
}
