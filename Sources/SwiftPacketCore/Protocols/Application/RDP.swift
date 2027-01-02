import Foundation

// MARK: - Remote Desktop Protocol (MS-RDPBCGR, TCP 3389)

/// One message of an RDP connection.
public enum RDPMessage: Sendable, Equatable {
    /// The client asks for a connection (§2.2.1.1).
    case connectionRequest(RDPConnectionRequest)
    /// The server picks the protection, or refuses (§2.2.1.2).
    case connectionConfirm(RDPConnectionConfirm)
    /// What the client is and wants: MCS Connect-Initial (§2.2.1.3).
    case clientSettings(RDPClientSettings)
    /// What the server answers: MCS Connect-Response (§2.2.1.4).
    case serverSettings(RDPServerSettings)
    /// The content of a channel, from the client or from the server.
    case data(channel: UInt16, isFromClient: Bool, Data)
    /// A side ends the connection, with the reason of T.125.
    case disconnect(reason: UInt8)
    /// Another message of MCS or X.224, or one without TPKT: input and graphics.
    case other
}

/// Reads the messages of an RDP stream that is not encrypted, or after decryption.
public enum RDPFramer {
    public enum FrameResult: Sendable, Equatable {
        /// Not enough bytes yet for the whole message.
        case incomplete
        case malformed
        case message(RDPMessage, bytesConsumed: Int)
    }

    /// Whether a stream starts with a request for an RDP connection. Other protocols
    /// use TPKT and X.224 too, so a request that names no protection and has no
    /// cookie does not count.
    public static func looksLikeConnectionRequest(_ data: Data) -> Bool {
        guard data.count >= 19, data.starts(with: [3, 0]) else { return false }
        let bytes = [UInt8](data.prefix(19))
        guard bytes[5] == 0xE0, bytes[4] >= 14, bytes[10] == 0 else { return false }
        let length = Int(bytes[2]) << 8 | Int(bytes[3])
        guard length == Int(bytes[4]) + 5 else { return false }
        if bytes[11...].starts(with: Array("Cookie: ".utf8)) { return true }
        return bytes[11] == 1 && bytes[13] == 8 && bytes[14] == 0 && (length == 19 || length == 55)
    }

    /// Reads the message at the start of `data`.
    public static func parse(_ data: Data) -> FrameResult {
        guard let first = data.first else { return .incomplete }
        guard first == 3 else {
            // Fast path (§2.2.8.1.2): a length of one byte, or of two with the top bit set.
            guard first & 3 == 0 else { return .malformed }
            let head = [UInt8](data.prefix(3))
            guard head.count > 1 else { return .incomplete }
            let isLong = head[1] & 0x80 != 0
            guard !isLong || head.count > 2 else { return .incomplete }
            let length = isLong ? Int(head[1] & 0x7F) << 8 | Int(head[2]) : Int(head[1])
            guard length > (isLong ? 3 : 2) else { return .malformed }
            return data.count < length ? .incomplete : .message(.other, bytesConsumed: length)
        }
        guard data.count >= 4 else { return .incomplete }
        let b = data.startIndex
        let length = Int(data[b + 2]) << 8 | Int(data[b + 3])
        guard data[b + 1] == 0, length >= 7 else { return .malformed }
        guard data.count >= length else { return .incomplete }
        guard let message = try? message(data[(b + 4)..<(b + length)]) else { return .malformed }
        return .message(message, bytesConsumed: length)
    }

    /// Reads what TPKT carries: X.224 (RFC 905 §13).
    private static func message(_ data: Data) throws -> RDPMessage {
        var reader = ByteReader(data)
        let length = Int(try reader.readUInt8())
        let type = try reader.readUInt8()
        switch type {
        case 0xE0, 0xD0:
            guard length >= 6, length < data.count else { throw DecodingError.invalidLength(length) }
            try reader.skip(5)
            let rest = try reader.readBytes(length - 6)
            return type == 0xE0
                ? .connectionRequest(RDPConnectionRequest(rest)) : .connectionConfirm(try RDPConnectionConfirm(rest))
        case 0xF0:
            guard length >= 2 else { throw DecodingError.invalidLength(length) }
            try reader.skip(length - 1)
            return try domainMessage(&reader)
        default: return .other
        }
    }

    /// Reads a message of MCS (T.125 §7).
    private static func domainMessage(_ reader: inout ByteReader) throws -> RDPMessage {
        let type = try reader.readUInt8()
        switch type {
        case 0x7F:
            switch try reader.readUInt8() {
            case 0x65: return .clientSettings(try RDPClientSettings(connectInitial: &reader))
            case 0x66: return .serverSettings(try RDPServerSettings(connectResponse: &reader))
            default: return .other
            }
        case 0x64...0x67, 0x68...0x6B:
            _ = try reader.readUInt16()  // who sends it
            let channel = try reader.readUInt16()
            try reader.skip(1)
            let content = try reader.readBytes(try reader.readPERLength())
            return .data(channel: channel, isFromClient: type < 0x68, content)
        case 0x20...0x23:
            // The reason has the last two bits of the type and the first of the next byte.
            let rest = try reader.readUInt8()
            return .disconnect(reason: (type & 3) << 1 | rest >> 7)
        default: return .other
        }
    }
}

// MARK: - Connection request and confirm

/// Ways to protect an RDP connection (§2.2.1.1.1). In a request, those that the
/// client supports besides ``standard``; in an answer, one of them.
public struct RDPSecurityProtocols: OptionSet, Hashable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    /// The encryption of RDP itself.
    public static let standard: RDPSecurityProtocols = []
    public static let tls = RDPSecurityProtocols(rawValue: 1)
    /// A login with CredSSP inside TLS.
    public static let credSSP = RDPSecurityProtocols(rawValue: 2)
    public static let rdsTLS = RDPSecurityProtocols(rawValue: 4)
    /// CredSSP, after which the server tells whether the user may log in.
    public static let credSSPEarlyAuthorization = RDPSecurityProtocols(rawValue: 8)
    public static let rdsAAD = RDPSecurityProtocols(rawValue: 16)

    private static let known: [(RDPSecurityProtocols, String)] = [
        (.tls, "SSL"), (.credSSP, "HYBRID"), (.rdsTLS, "RDSTLS"), (.credSSPEarlyAuthorization, "HYBRID_EX"),
        (.rdsAAD, "RDSAAD"),
    ]
    /// The names of MS-RDPBCGR without `PROTOCOL_`, such as `HYBRID`.
    public var names: [String] {
        rawValue == 0 ? ["RDP"] : Self.known.compactMap { contains($0.0) ? $0.1 : nil }
    }
}

public struct RDPConnectionRequest: Sendable, Equatable {
    /// The name in `Cookie: mstshash=`, which is often that of the user, cut to 9
    /// characters. `nil` without such a cookie.
    public let cookie: String?
    /// Another line in its place, which tells a load balancer where to go.
    public let routingToken: String?
    /// `nil` from old clients, which only know RDP's own encryption.
    public let protocols: RDPSecurityProtocols?
    public let flags: UInt8

    /// Reads what follows the fixed fields of X.224.
    init(_ data: Data) {
        var rest = data
        var line: String?
        if let end = data.range(of: Data([0x0D, 0x0A])) {
            line = String(decoding: data[..<end.lowerBound], as: UTF8.self)
            rest = data[end.upperBound...]
        }
        let prefix = "Cookie: mstshash="
        let isCookie = line?.hasPrefix(prefix) == true
        cookie = isCookie ? line.map { String($0.dropFirst(prefix.count)) } : nil
        routingToken = isCookie ? nil : line
        var reader = ByteReader(rest)
        guard let type = try? reader.readUInt8(), type == 1, let flags = try? reader.readUInt8(),
            (try? reader.readUInt16LE()) == 8, let protocols = try? reader.readUInt32LE()
        else {
            (self.protocols, self.flags) = (nil, 0)
            return
        }
        (self.protocols, self.flags) = (RDPSecurityProtocols(rawValue: protocols), flags)
    }
}

public enum RDPConnectionConfirm: Sendable, Equatable {
    /// An old server, which only knows RDP's own encryption.
    case accepted
    case selected(RDPSecurityProtocols, flags: UInt8)
    case failure(RDPNegotiationFailure)

    init(_ data: Data) throws {
        var reader = ByteReader(data)
        guard !reader.isAtEnd else {
            self = .accepted
            return
        }
        let type = try reader.readUInt8()
        let flags = try reader.readUInt8()
        let length = try reader.readUInt16LE()
        let value = try reader.readUInt32LE()
        guard length == 8 else { throw DecodingError.invalidLength(Int(length)) }
        switch type {
        case 2: self = .selected(RDPSecurityProtocols(rawValue: value), flags: flags)
        case 3: self = .failure(RDPNegotiationFailure(rawValue: value))
        default: throw DecodingError.malformed("RDP negotiation type \(type)")
        }
    }
}

/// Why a server refuses the protection that a client offers (§2.2.1.2.2).
public struct RDPNegotiationFailure: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    private static let names: [UInt32: String] = [
        1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
        4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
    ]
    public var name: String? { Self.names[rawValue] }
    public var description: String { name ?? "FAILURE_\(rawValue)" }
}

// MARK: - Settings of the client

public struct RDPClientSettings: Sendable, Equatable {
    /// Who the client is, and its screen and keyboard (§2.2.1.3.2).
    public struct Core: Sendable, Equatable {
        public var version: UInt32 = 0
        public var desktopWidth: UInt16 = 0, desktopHeight: UInt16 = 0
        public var keyboardLayout: UInt32 = 0
        public var build: UInt32 = 0
        public var name = ""
        public var keyboardType: UInt32 = 0
        /// The bits of a pixel that the client prefers. `nil` from old clients.
        public var highColorDepth: UInt16?
        /// The `RNS_UD_CS` flags.
        public var earlyCapabilities: UInt16?
        /// A number of the installation. Often empty.
        public var productID: String?
        /// What the client believes the server selected.
        public var selectedProtocol: RDPSecurityProtocols?

        /// The client wants 32 bits for a pixel.
        public var wants32Bits: Bool { (earlyCapabilities ?? 0) & 2 != 0 }
    }
    /// A virtual channel that the client asks for, such as `cliprdr` for the clipboard.
    public struct Channel: Sendable, Equatable {
        public let name: String
        public let options: UInt32
    }

    public private(set) var core: Core?
    /// The encryption methods that the client supports, as in ``RDPServerSettings/encryptionMethod``.
    public private(set) var encryptionMethods: UInt32?
    public private(set) var channels: [Channel] = []
    /// The client wants a session that exists on the server, or the console.
    public private(set) var redirectedSession: UInt32?
    public private(set) var clusterFlags: UInt32?
    /// The screens of the client, if it tells them.
    public private(set) var monitorCount: UInt32?

    /// The most channels that a client may ask for.
    static let maximumChannels = 31

    init(connectInitial reader: inout ByteReader) throws {
        _ = try reader.readBERLength()
        // The selectors, a flag and three sets of domain parameters.
        for tag: UInt8 in [4, 4, 1, 0x30, 0x30, 0x30] { _ = try reader.readBER(tag) }
        var content = ByteReader(try reader.readBER(4))
        try content.readConferenceHeader()
        try content.find(Array("Duca".utf8))
        for (type, block) in try content.readBlocks() {
            var block = ByteReader(block)
            switch type {
            case 0xC001: core = try? Core(&block)
            case 0xC002: encryptionMethods = try? block.readUInt32LE()
            case 0xC003: channels = (try? Self.channels(&block)) ?? []
            case 0xC004:
                clusterFlags = try? block.readUInt32LE()
                if let flags = clusterFlags, flags & 2 != 0 { redirectedSession = try? block.readUInt32LE() }
            case 0xC005:
                guard (try? block.skip(4)) != nil else { break }
                monitorCount = try? block.readUInt32LE()
            default: break
            }
        }
    }

    private static func channels(_ reader: inout ByteReader) throws -> [Channel] {
        let count = try reader.readUInt32LE()
        guard count <= maximumChannels else { throw DecodingError.malformed("\(count) RDP channels") }
        return try (0..<count).map { _ in
            let name = try reader.readBytes(8).prefix { $0 != 0 }
            return Channel(name: String(decoding: name, as: UTF8.self), options: try reader.readUInt32LE())
        }
    }
}

extension RDPClientSettings.Core {
    fileprivate init(_ reader: inout ByteReader) throws {
        version = try reader.readUInt32LE()
        desktopWidth = try reader.readUInt16LE()
        desktopHeight = try reader.readUInt16LE()
        try reader.skip(4)  // a color depth and a key sequence that nothing uses any more
        keyboardLayout = try reader.readUInt32LE()
        build = try reader.readUInt32LE()
        name = try reader.readBytes(32).textUTF16
        keyboardType = try reader.readUInt32LE()
        // The subtype and the function keys of the keyboard, and the input method.
        try reader.skip(8 + 64)
        // What follows came with later versions. Each can end the block.
        guard (try? reader.skip(8)) != nil, let depth = try? reader.readUInt16LE() else { return }
        highColorDepth = depth
        guard (try? reader.skip(2)) != nil, let flags = try? reader.readUInt16LE() else { return }
        earlyCapabilities = flags
        guard let product = try? reader.readBytes(64) else { return }
        productID = product.textUTF16
        guard (try? reader.skip(2)) != nil, let chosen = try? reader.readUInt32LE() else { return }
        selectedProtocol = RDPSecurityProtocols(rawValue: chosen)
    }
}

// MARK: - Settings of the server

public struct RDPServerSettings: Sendable, Equatable {
    /// The key with which RDP's own encryption begins.
    public enum Certificate: Sendable, Equatable {
        /// An RSA key with a signature that only Microsoft's software checks.
        case proprietary(keyBits: Int, exponent: UInt32)
        /// A chain from the authority to the server, as DER.
        case x509([Data])
        case other(version: UInt32)
    }

    /// The result of MCS, zero for success (T.125 §11).
    public let result: UInt8
    /// The result of GCC, zero for success (T.124 §8.7). `nil` if the answer ends before.
    public private(set) var conferenceResult: UInt8?
    public private(set) var version: UInt32?
    /// 1 for 40 bits, 2 for 128, 8 for 56 and 16 for FIPS. Zero for none, as inside TLS.
    public private(set) var encryptionMethod: UInt32?
    /// 1 is low, 2 is what the client supports, 3 is high and 4 is FIPS.
    public private(set) var encryptionLevel: UInt32?
    public private(set) var certificate: Certificate?
    /// The server made the certificate for a short time.
    public private(set) var isCertificateTemporary = false
    /// The channel for input and graphics, and those that the client asked for.
    public private(set) var mainChannel: UInt16?
    public private(set) var channels: [UInt16] = []

    public static func methodName(_ method: UInt32) -> String {
        [0: "none", 1: "40bit", 2: "128bit", 8: "56bit", 16: "FIPS"][method] ?? "method-\(method)"
    }
    public static func levelName(_ level: UInt32) -> String {
        [0: "none", 1: "low", 2: "client-compatible", 3: "high", 4: "FIPS"][level] ?? "level-\(level)"
    }

    init(connectResponse reader: inout ByteReader) throws {
        _ = try reader.readBERLength()
        result = try reader.readBER(0x0A).last ?? 0
        guard (try? reader.readBER(2)) != nil, (try? reader.readBER(0x30)) != nil,
            let content = try? reader.readBER(4), !content.isEmpty
        else {
            // A server that refuses need not say more.
            guard result != 0 else { throw DecodingError.malformed("RDP server settings") }
            return
        }
        var rest = ByteReader(content)
        try rest.readConferenceHeader()
        try rest.skip(3)  // the choice, and the number of the node
        try rest.skip(Int(try rest.readUInt8()))
        // Packed encoding puts the number in the upper half. Some servers write it as a whole byte.
        let number = try rest.readUInt8()
        conferenceResult = number > 15 ? number >> 4 : number
        do { try rest.find(Array("McDn".utf8)) } catch {
            guard result != 0 || conferenceResult != 0 else { throw error }
            return
        }
        for (type, block) in try rest.readBlocks() {
            var block = ByteReader(block)
            switch type {
            case 0x0C01: version = try? block.readUInt32LE()
            case 0x0C02: try? readSecurity(&block)
            case 0x0C03:
                mainChannel = try? block.readUInt16LE()
                let count = (try? block.readUInt16LE()) ?? 0
                for _ in 0..<min(Int(count), RDPClientSettings.maximumChannels) {
                    guard let channel = try? block.readUInt16LE() else { break }
                    channels.append(channel)
                }
            default: break
            }
        }
    }

    private mutating func readSecurity(_ reader: inout ByteReader) throws {
        encryptionMethod = try reader.readUInt32LE()
        encryptionLevel = try reader.readUInt32LE()
        guard encryptionMethod != 0 || encryptionLevel != 0 else { return }
        let randomLength = try reader.readLength32()
        let certificateLength = try reader.readLength32()
        guard randomLength == 32 else { throw DecodingError.invalidLength(randomLength) }
        try reader.skip(randomLength)
        var bytes = ByteReader(try reader.readBytes(certificateLength))
        let kind = try bytes.readUInt32LE()
        isCertificateTemporary = kind >> 31 != 0
        switch kind & 0x7FFF_FFFF {
        case 1:
            // Two algorithms, then the type and the length of the key (§2.2.1.4.3.1.1).
            try bytes.skip(12)
            guard try bytes.readBytes(4).elementsEqual("RSA1".utf8) else { throw DecodingError.malformed("RDP key") }
            try bytes.skip(4)
            let bits = try bytes.readLength32()
            try bytes.skip(4)
            certificate = .proprietary(keyBits: bits, exponent: try bytes.readUInt32LE())
        case 2:
            let count = try bytes.readLength32()
            guard count <= 200 else { throw DecodingError.invalidLength(count) }
            var chain: [Data] = []
            for _ in 0..<count {
                guard let length = try? bytes.readLength32(), let der = try? bytes.readBytes(length) else { break }
                chain.append(der)
            }
            certificate = .x509(chain)
        default: certificate = .other(version: kind & 0x7FFF_FFFF)
        }
    }
}

// MARK: - The user

/// Who logs in (§2.2.1.11). The client sends it in the main channel once that is open.
public struct RDPClientInfo: Sendable, Equatable {
    public let domain: String
    public let user: String
    /// The password itself is not kept.
    public let hasPassword: Bool
    /// The client asks to log in without a dialog.
    public let isAutomaticLogin: Bool
    /// A program to start in place of the desktop.
    public let shell: String
    /// The address of the client as it knows it itself, in front of any NAT.
    public let clientAddress: String?

    /// Reads the content of a channel, or returns `nil` if it is something else or is encrypted.
    public init?(_ data: Data) {
        var reader = ByteReader(data)
        guard let flags = try? reader.readUInt16LE(), flags & 0x40 != 0, flags & 8 == 0,
            (try? reader.skip(2 + 4)) != nil, let options = try? reader.readUInt32LE()
        else { return nil }
        let isUnicode = options & 0x10 != 0
        let end = isUnicode ? 2 : 1
        func text(_ data: Data) -> String {
            isUnicode ? data.textUTF16 : String(decoding: data.prefix { $0 != 0 }, as: UTF8.self)
        }
        do {
            let lengths = try (0..<5).map { _ in Int(try reader.readUInt16LE()) }
            domain = text(try reader.readBytes(lengths[0] + end))
            user = text(try reader.readBytes(lengths[1] + end))
            try reader.skip(lengths[2] + end)
            shell = text(try reader.readBytes(lengths[3] + end))
            try reader.skip(lengths[4] + end)
            hasPassword = lengths[2] > 0
            isAutomaticLogin = options & 8 != 0
        } catch { return nil }
        // Windows 2000 and older end here.
        guard (try? reader.skip(2)) != nil, let length = try? reader.readUInt16LE(),
            let address = try? reader.readBytes(Int(length))
        else {
            clientAddress = nil
            return
        }
        clientAddress = address.textUTF16
    }
}

// MARK: - Reading

extension Data {
    /// UTF-16 up to the first zero.
    fileprivate var textUTF16: String {
        var units: [UInt16] = []
        var index = startIndex
        while index + 1 < endIndex {
            let unit = UInt16(self[index]) | UInt16(self[index + 1]) << 8
            if unit == 0 { break }
            units.append(unit)
            index += 2
        }
        return String(decoding: units, as: UTF16.self)
    }
}

extension ByteReader {
    fileprivate mutating func readLength32() throws -> Int { Int(try readUInt32LE()) }

    fileprivate mutating func readBERLength() throws -> Int {
        let first = try readUInt8()
        guard first & 0x80 != 0 else { return Int(first) }
        let count = Int(first & 0x7F)
        guard (1...4).contains(count) else { throw DecodingError.malformed("BER length of \(count) octets") }
        var length = 0
        for _ in 0..<count { length = length << 8 | Int(try readUInt8()) }
        return length
    }

    /// The content of an element, which has to have the tag.
    fileprivate mutating func readBER(_ tag: UInt8) throws -> Data {
        let found = try readUInt8()
        guard found == tag else { throw DecodingError.malformed("BER tag \(found) in place of \(tag)") }
        return try readBytes(try readBERLength())
    }

    /// A length of packed encoding rules, in one byte or two.
    fileprivate mutating func readPERLength() throws -> Int {
        let first = try readUInt8()
        return first & 0x80 == 0 ? Int(first) : Int(first & 0x7F) << 8 | Int(try readUInt8())
    }

    /// Skips the name of T.124 and the length of the rest.
    fileprivate mutating func readConferenceHeader() throws {
        guard try readBytes(7).elementsEqual([0, 5, 0, 0x14, 0x7C, 0, 1]) else {
            throw DecodingError.malformed("not T.124")
        }
        _ = try readPERLength()
    }

    /// Skips to the end of the key that names whose data follow. The fields before it have
    /// no use here, and the name of the conference has no fixed length.
    fileprivate mutating func find(_ key: [UInt8]) throws {
        let ahead = try peekBytes(Swift.min(remaining, 300))
        guard let place = ahead.firstRange(of: key) else { throw DecodingError.malformed("no RDP settings") }
        try skip(place.upperBound - ahead.startIndex)
    }

    private func peekBytes(_ count: Int) throws -> Data {
        var copy = self
        return try copy.readBytes(count)
    }

    /// The blocks of settings, each with its type. One that is cut off ends the list.
    fileprivate mutating func readBlocks() throws -> [(UInt16, Data)] {
        _ = try readPERLength()
        var blocks: [(UInt16, Data)] = []
        while remaining >= 4, blocks.count < 64 {
            let type = try readUInt16LE()
            let length = Int(try readUInt16LE())
            guard length >= 4, let block = try? readBytes(length - 4) else { break }
            blocks.append((type, block))
        }
        return blocks
    }
}
