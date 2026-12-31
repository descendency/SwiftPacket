import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// MARK: - TACACS+ (RFC 8907, TCP 49)

/// One TACACS+ packet from a TCP stream. Its body is usually obfuscated with a
/// secret that both sides share; ``message(secret:)`` reads it.
public struct TACACSPlusPacket: Sendable, Equatable {
    public enum PacketType: UInt8, Sendable, Hashable {
        case authentication = 1
        case authorization = 2
        case accounting = 3
    }

    public enum FrameResult: Sendable, Equatable {
        /// Not enough bytes yet for the whole packet.
        case incomplete
        case malformed
        case packet(TACACSPlusPacket, bytesConsumed: Int)
    }

    /// The whole version byte: 12 and the minor version.
    public let version: UInt8
    public let type: PacketType
    /// Counts the packets of a session from one. Clients send the odd ones.
    public let sequenceNumber: UInt8
    public let flags: UInt8
    public let sessionID: UInt32
    /// The body as it was sent.
    public let body: Data

    public var minorVersion: UInt8 { version & 0x0F }
    /// Whether the body was sent without obfuscation.
    public var isUnencrypted: Bool { flags & 0x01 != 0 }
    /// Whether the sender offers to use the connection for several sessions.
    public var isSingleConnection: Bool { flags & 0x04 != 0 }
    public var isFromServer: Bool { sequenceNumber & 1 == 0 }

    /// No body can need more: two 16-bit lengths or 255 arguments of 255 bytes.
    static let maxBodyLength = 0x2_0000

    /// Reads the packet at the start of a reassembled TCP stream.
    public static func parse(_ data: Data) -> FrameResult {
        let head = [UInt8](data.prefix(12))
        // Reject other protocols before twelve bytes have arrived.
        if let version = head.first, version >> 4 != 0xC { return .malformed }
        if head.count > 1, PacketType(rawValue: head[1]) == nil { return .malformed }
        if head.count > 2, head[2] == 0 { return .malformed }
        guard head.count == 12, let type = PacketType(rawValue: head[1]) else { return .incomplete }
        let length = head[8...].reduce(0) { $0 << 8 | Int($1) }
        guard length <= maxBodyLength else { return .malformed }
        guard data.count >= 12 + length else { return .incomplete }
        let start = data.startIndex + 12
        let packet = TACACSPlusPacket(
            version: head[0], type: type, sequenceNumber: head[2], flags: head[3],
            sessionID: head[4..<8].reduce(0) { $0 << 8 | UInt32($1) }, body: Data(data[start..<(start + length)]))
        return .packet(packet, bytesConsumed: 12 + length)
    }

    /// The body without its obfuscation (RFC 8907 §4.5). `nil` if it needs a secret and
    /// `secret` is `nil`. A wrong secret gives meaningless bytes.
    public func clearBody(secret: Data?) -> Data? {
        if isUnencrypted { return body }
        guard let secret else { return nil }
        var seed = Data((0..<4).map { UInt8(truncatingIfNeeded: sessionID >> (24 - 8 * $0)) })
        seed += secret
        seed += [version, sequenceNumber]
        var clear = [UInt8](body)
        var pad: [UInt8] = []
        for index in clear.indices {
            if index % 16 == 0 { pad = Array(Insecure.MD5.hash(data: seed + pad)) }
            clear[index] ^= pad[index % 16]
        }
        return Data(clear)
    }

    /// The fields of the body. `nil` if the body needs a secret that is missing or wrong,
    /// which shows as lengths that do not add up to that of the body.
    public func message(secret: Data? = nil) -> TACACSPlusMessage? {
        guard let clear = clearBody(secret: secret) else { return nil }
        return try? TACACSPlusMessage(type: type, sequenceNumber: sequenceNumber, body: clear)
    }
}

/// How a user proves who they are.
public enum TACACSPlusAuthenticationType: UInt8, Sendable, Hashable {
    case notSet = 0
    case ascii = 1
    case pap = 2
    case chap = 3
    case arap = 4
    case msCHAP = 5
    case msCHAPv2 = 6
}

/// The user, and where they are.
public struct TACACSPlusOrigin: Sendable, Equatable {
    public let privilegeLevel: UInt8
    public let authenticationTypeCode: UInt8
    /// The service that asks: 1 login, 2 enable, 3 PPP, and so on.
    public let service: UInt8
    public let user: String
    public let port: String
    public let remoteAddress: String

    public var authenticationType: TACACSPlusAuthenticationType? { .init(rawValue: authenticationTypeCode) }
    /// Whether the user asks for more privileges.
    public var isEnable: Bool { service == 2 }
}

/// The body of a TACACS+ packet (RFC 8907 §5 to §7).
public enum TACACSPlusMessage: Sendable, Equatable {
    case authenticationStart(AuthenticationStart)
    case authenticationReply(AuthenticationReply)
    case authenticationContinue(AuthenticationContinue)
    case authorizationRequest(AuthorizationRequest)
    case authorizationReply(AuthorizationReply)
    case accountingRequest(AccountingRequest)
    case accountingReply(AccountingReply)

    public struct AuthenticationStart: Sendable, Equatable {
        public enum Action: UInt8, Sendable, Hashable {
            case login = 1
            case changePassword = 2
            case sendAuthentication = 4
        }
        public let actionCode: UInt8
        public let origin: TACACSPlusOrigin
        /// The password for PAP, or the challenge and its answer for CHAP and MS-CHAP.
        public let data: Data

        public var action: Action? { Action(rawValue: actionCode) }
    }

    public struct AuthenticationReply: Sendable, Equatable {
        public enum Status: UInt8, Sendable, Hashable {
            case pass = 1
            case fail = 2
            case getData = 3
            case getUser = 4
            case getPassword = 5
            case restart = 6
            case error = 7
            case follow = 0x21
        }
        public let statusCode: UInt8
        /// Whether the client must not show what the user types.
        public let isNoEcho: Bool
        public let serverMessage: String
        public let data: Data

        public var status: Status? { Status(rawValue: statusCode) }
    }

    public struct AuthenticationContinue: Sendable, Equatable {
        public let isAbort: Bool
        public let userMessage: String
        /// The reason, if the client gives up.
        public let data: Data
    }

    public struct AuthorizationRequest: Sendable, Equatable {
        public let authenticationMethod: UInt8
        public let origin: TACACSPlusOrigin
        /// Attributes with their values, such as `service=shell`.
        public let arguments: [String]

        /// The command to run. `nil` without one, as when a shell starts.
        public var command: String? { TACACSPlusMessage.command(in: arguments) }
    }

    public struct AuthorizationReply: Sendable, Equatable {
        public enum Status: UInt8, Sendable, Hashable {
            case passAdd = 1
            case passReplace = 2
            case fail = 0x10
            case error = 0x11
            case follow = 0x21
        }
        public let statusCode: UInt8
        public let serverMessage: String
        public let data: Data
        public let arguments: [String]

        public var status: Status? { Status(rawValue: statusCode) }
    }

    public struct AccountingRequest: Sendable, Equatable {
        public let flags: UInt8
        public let authenticationMethod: UInt8
        public let origin: TACACSPlusOrigin
        public let arguments: [String]

        public var isStart: Bool { flags & 0x02 != 0 }
        public var isStop: Bool { flags & 0x04 != 0 }
        /// An update while the task runs.
        public var isWatchdog: Bool { flags & 0x08 != 0 }
        public var command: String? { TACACSPlusMessage.command(in: arguments) }
    }

    public struct AccountingReply: Sendable, Equatable {
        public enum Status: UInt8, Sendable, Hashable {
            case success = 1
            case error = 2
            case follow = 0x21
        }
        public let statusCode: UInt8
        public let serverMessage: String
        public let data: Data

        public var status: Status? { Status(rawValue: statusCode) }
    }

    /// `cmd` and its arguments. `=` marks a required value and `*` an optional one.
    private static func command(in arguments: [String]) -> String? {
        func values(_ name: String) -> [Substring] {
            arguments.compactMap { text in
                guard let mark = text.firstIndex(where: { $0 == "=" || $0 == "*" }), text[..<mark] == name else {
                    return nil
                }
                return text[text.index(after: mark)...]
            }
        }
        guard let command = values("cmd").first, !command.isEmpty else { return nil }
        return ([command] + values("cmd-arg")).joined(separator: " ")
    }

    /// Reads a body without obfuscation. The parts must fill it.
    public init(type: TACACSPlusPacket.PacketType, sequenceNumber: UInt8, body: Data) throws {
        var reader = ByteReader(body)
        func text(_ count: Int) throws -> String { String(decoding: try reader.readBytes(count), as: UTF8.self) }
        func byte() throws -> UInt8 { try reader.readUInt8() }
        func size() throws -> Int { Int(try reader.readUInt8()) }
        func wideSize() throws -> Int { Int(try reader.readUInt16()) }

        switch (type, sequenceNumber & 1 == 0) {
        case (.authentication, true):
            let (status, flags) = (try byte(), try byte())
            let (message, data) = (try wideSize(), try wideSize())
            self = .authenticationReply(
                .init(
                    statusCode: status, isNoEcho: flags & 1 != 0, serverMessage: try text(message),
                    data: try reader.readBytes(data)))
        case (.authentication, false) where sequenceNumber == 1:
            let (action, level, kind, service) = (try byte(), try byte(), try byte(), try byte())
            let (user, port, address, data) = (try size(), try size(), try size(), try size())
            let origin = TACACSPlusOrigin(
                privilegeLevel: level, authenticationTypeCode: kind, service: service, user: try text(user),
                port: try text(port), remoteAddress: try text(address))
            self = .authenticationStart(
                .init(actionCode: action, origin: origin, data: try reader.readBytes(data)))
        case (.authentication, false):
            let (message, data, flags) = (try wideSize(), try wideSize(), try byte())
            self = .authenticationContinue(
                .init(isAbort: flags & 1 != 0, userMessage: try text(message), data: try reader.readBytes(data)))
        case (.authorization, false), (.accounting, false):
            let flags = type == .accounting ? try byte() : 0
            let (method, level, kind, service) = (try byte(), try byte(), try byte(), try byte())
            let (user, port, address, count) = (try size(), try size(), try size(), try size())
            let sizes = try reader.readBytes(count)
            let origin = TACACSPlusOrigin(
                privilegeLevel: level, authenticationTypeCode: kind, service: service, user: try text(user),
                port: try text(port), remoteAddress: try text(address))
            let arguments = try sizes.map { try text(Int($0)) }
            self =
                type == .authorization
                ? .authorizationRequest(.init(authenticationMethod: method, origin: origin, arguments: arguments))
                : .accountingRequest(
                    .init(flags: flags, authenticationMethod: method, origin: origin, arguments: arguments))
        case (.authorization, true):
            let (status, count, message, data) = (try byte(), try size(), try wideSize(), try wideSize())
            let sizes = try reader.readBytes(count)
            self = .authorizationReply(
                .init(
                    statusCode: status, serverMessage: try text(message), data: try reader.readBytes(data),
                    arguments: try sizes.map { try text(Int($0)) }))
        case (.accounting, true):
            let (message, data, status) = (try wideSize(), try wideSize(), try byte())
            self = .accountingReply(
                .init(statusCode: status, serverMessage: try text(message), data: try reader.readBytes(data)))
        }
        guard reader.isAtEnd else { throw DecodingError.malformed("bytes after a TACACS+ body") }
    }
}
