import Foundation

extension ByteReader {
    /// Bytes after a count of four bytes, which SSH calls a string (RFC 4251 section 5).
    mutating func readVector32() throws -> Data {
        let count = Int(try readUInt32())
        guard count <= remaining else { throw DecodingError.insufficientBytes(needed: count, available: remaining) }
        return try readBytes(count)
    }
    mutating func readText32() throws -> String { String(decoding: try readVector32(), as: UTF8.self) }
    mutating func readNames32() throws -> [String] { try readText32().split(separator: ",").map(String.init) }
    mutating func readFlag() throws -> Bool { try readUInt8() != 0 }
}

/// Why a side ends an SSH connection (RFC 4253 section 11.1).
public struct SSHDisconnectReason: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    private static let names = [
        "host-not-allowed-to-connect", "protocol-error", "key-exchange-failed", "reserved", "mac-error",
        "compression-error", "service-not-available", "protocol-version-not-supported", "host-key-not-verifiable",
        "connection-lost", "by-application", "too-many-connections", "auth-cancelled-by-user",
        "no-more-auth-methods-available", "illegal-user-name",
    ]
    public var description: String {
        1...UInt32(Self.names.count) ~= rawValue ? Self.names[Int(rawValue) - 1] : String(rawValue)
    }
}

/// How a user proves who they are (RFC 4252, RFC 4256).
public enum SSHAuthMethod: Sendable, Equatable {
    /// Asks which methods the server allows.
    case none
    case password(String)
    case passwordChange(old: String, new: String)
    /// Without a signature, the client only asks whether the key would do.
    case publicKey(algorithm: String, key: Data, signature: Data?)
    case hostBased(algorithm: String, key: Data, host: String, user: String, signature: Data)
    case keyboardInteractive(submethods: String)
    case other(name: String, Data)
}

/// What a channel is for (RFC 4254 and OpenSSH PROTOCOL).
public enum SSHChannelKind: Sendable, Equatable {
    case session
    case x11(originator: String, port: UInt32)
    /// The client connects through the server.
    case directTCPIP(host: String, port: UInt32, originator: String, originatorPort: UInt32)
    /// The server passes on a connection to a port that the client asked for.
    case forwardedTCPIP(address: String, port: UInt32, originator: String, originatorPort: UInt32)
    case directStreamLocal(path: String)
    case agent
    case other(name: String, Data)
}

/// What a channel request asks for (RFC 4254 section 6).
public enum SSHChannelRequest: Sendable, Equatable {
    public struct WindowSize: Sendable, Equatable {
        public let columns, rows, width, height: UInt32
    }
    /// The modes are pairs of an opcode and its value.
    case terminal(type: String, WindowSize, modes: [UInt8: UInt32])
    case x11(isSingleConnection: Bool, authentication: String, cookie: String, screen: UInt32)
    case agentForwarding
    case environment(name: String, value: String)
    case shell
    case execute(command: String)
    case subsystem(name: String)
    case windowChange(WindowSize)
    case flowControl(isAllowed: Bool)
    case signal(name: String)
    case exitStatus(UInt32)
    case exitSignal(name: String, dumpedCore: Bool, message: String)
    case other(Data)
}

/// A request that belongs to no channel.
public enum SSHGlobalRequest: Sendable, Equatable {
    case forward(address: String, port: UInt32)
    case cancelForward(address: String, port: UInt32)
    /// All host keys of the server, so that clients can learn new ones.
    case hostKeys([Data])
    case other(Data)
}

/// A message of SSH, without its packet.
public enum SSHMessage: Sendable {
    public struct Prompt: Sendable, Equatable {
        public let text: String
        /// Whether the client may show the answer.
        public let echoes: Bool
    }

    case disconnect(SSHDisconnectReason, description: String)
    case ignore(Data)
    /// The number of the packet that the sender does not know.
    case unimplemented(sequence: UInt32)
    case debug(String, isImportant: Bool)
    case serviceRequest(String)
    case serviceAccept(String)
    /// Names and values, such as `server-sig-algs` (RFC 8308).
    case extensions([(name: String, value: Data)])
    case keyExchangeInit(SSHKEXInit)
    case newKeys
    /// A message of the key exchange method, from 30 to 49.
    case keyExchange(type: UInt8, Data)

    case authRequest(user: String, service: String, SSHAuthMethod)
    case authFailure(remaining: [String], isPartialSuccess: Bool)
    case authSuccess
    case authBanner(String)
    /// The key of a request without a signature would do.
    case authKeyAccepted(algorithm: String, key: Data)
    case authPasswordExpired(prompt: String)
    case authPrompts(name: String, instruction: String, [Prompt])
    case authAnswers([String])

    case globalRequest(name: String, wantsReply: Bool, SSHGlobalRequest)
    case requestSuccess(Data)
    case requestFailure

    case channelOpen(SSHChannelKind, sender: UInt32, window: UInt32, maximumPacket: UInt32)
    case channelConfirmation(recipient: UInt32, sender: UInt32, window: UInt32, maximumPacket: UInt32)
    /// 1 is prohibited, 2 failed to connect, 3 an unknown kind, and 4 a lack of resources.
    case channelOpenFailure(recipient: UInt32, reason: UInt32, description: String)
    case channelWindowAdjust(recipient: UInt32, bytes: UInt32)
    case channelData(recipient: UInt32, Data)
    /// Type 1 is the standard error output.
    case channelExtendedData(recipient: UInt32, type: UInt32, Data)
    case channelEOF(recipient: UInt32)
    case channelClose(recipient: UInt32)
    case channelRequest(recipient: UInt32, name: String, wantsReply: Bool, SSHChannelRequest)
    case channelSuccess(recipient: UInt32)
    case channelFailure(recipient: UInt32)

    /// OpenSSH uses these against the analysis of timing.
    case ping(Data)
    case pong(Data)
    case other(type: UInt8, Data)

    /// Reads a message without padding. Messages 60 and up depend on the login method that the
    /// client asked for last.
    public static func parse(_ payload: Data, method: SSHAuthMethod? = nil) throws -> SSHMessage {
        var reader = ByteReader(payload)
        let type = try reader.readUInt8()
        switch type {
        case 1:
            let reason = SSHDisconnectReason(rawValue: try reader.readUInt32())
            return .disconnect(reason, description: try reader.readText32())
        case 2: return .ignore(try reader.readVector32())
        case 3: return .unimplemented(sequence: try reader.readUInt32())
        case 4:
            let isImportant = try reader.readFlag()
            return .debug(try reader.readText32(), isImportant: isImportant)
        case 5: return .serviceRequest(try reader.readText32())
        case 6: return .serviceAccept(try reader.readText32())
        case 7:
            let count = try reader.readUInt32()
            guard count <= 1024 else { throw DecodingError.malformed("SSH extension count \(count)") }
            return .extensions(try readList(count) { _ in (try reader.readText32(), try reader.readVector32()) })
        case 20:
            guard let offer = SSHKEXInit.parsePayload(payload) else { throw DecodingError.malformed("SSH KEXINIT") }
            return .keyExchangeInit(offer)
        case 21: return .newKeys
        case 30...49: return .keyExchange(type: type, reader.readRemaining())

        case 50:
            let (user, service) = (try reader.readText32(), try reader.readText32())
            return .authRequest(user: user, service: service, try authMethod(&reader))
        case 51:
            let methods = try reader.readNames32()
            return .authFailure(remaining: methods, isPartialSuccess: try reader.readFlag())
        case 52: return .authSuccess
        case 53: return .authBanner(try reader.readText32())
        case 60:
            switch method {
            case .publicKey: return .authKeyAccepted(algorithm: try reader.readText32(), key: try reader.readVector32())
            case .password, .passwordChange: return .authPasswordExpired(prompt: try reader.readText32())
            case .keyboardInteractive:
                let (name, instruction) = (try reader.readText32(), try reader.readText32())
                _ = try reader.readText32()
                let count = try reader.readUInt32()
                guard count <= 1024 else { throw DecodingError.malformed("SSH prompt count \(count)") }
                return .authPrompts(
                    name: name, instruction: instruction,
                    try readList(count) { _ in Prompt(text: try reader.readText32(), echoes: try reader.readFlag()) })
            default: return .other(type: type, reader.readRemaining())
            }
        case 61:
            guard case .keyboardInteractive = method else { return .other(type: type, reader.readRemaining()) }
            let count = try reader.readUInt32()
            guard count <= 1024 else { throw DecodingError.malformed("SSH answer count \(count)") }
            return .authAnswers(try readList(count) { _ in try reader.readText32() })

        case 80:
            let (name, wantsReply) = (try reader.readText32(), try reader.readFlag())
            let request: SSHGlobalRequest
            switch name {
            case "tcpip-forward": request = .forward(address: try reader.readText32(), port: try reader.readUInt32())
            case "cancel-tcpip-forward":
                request = .cancelForward(address: try reader.readText32(), port: try reader.readUInt32())
            case "hostkeys-00@openssh.com", "hostkeys-prove-00@openssh.com":
                var keys = [Data]()
                while reader.remaining > 0 { keys.append(try reader.readVector32()) }
                request = .hostKeys(keys)
            default: request = .other(reader.readRemaining())
            }
            return .globalRequest(name: name, wantsReply: wantsReply, request)
        case 81: return .requestSuccess(reader.readRemaining())
        case 82: return .requestFailure

        case 90:
            let name = try reader.readText32()
            let (sender, window, size) = (try reader.readUInt32(), try reader.readUInt32(), try reader.readUInt32())
            return .channelOpen(try channelKind(name, &reader), sender: sender, window: window, maximumPacket: size)
        case 91:
            return .channelConfirmation(
                recipient: try reader.readUInt32(), sender: try reader.readUInt32(), window: try reader.readUInt32(),
                maximumPacket: try reader.readUInt32())
        case 92:
            return .channelOpenFailure(
                recipient: try reader.readUInt32(), reason: try reader.readUInt32(), description: try reader.readText32())
        case 93: return .channelWindowAdjust(recipient: try reader.readUInt32(), bytes: try reader.readUInt32())
        case 94: return .channelData(recipient: try reader.readUInt32(), try reader.readVector32())
        case 95:
            return .channelExtendedData(
                recipient: try reader.readUInt32(), type: try reader.readUInt32(), try reader.readVector32())
        case 96: return .channelEOF(recipient: try reader.readUInt32())
        case 97: return .channelClose(recipient: try reader.readUInt32())
        case 98:
            let recipient = try reader.readUInt32()
            let (name, wantsReply) = (try reader.readText32(), try reader.readFlag())
            return .channelRequest(
                recipient: recipient, name: name, wantsReply: wantsReply, try channelRequest(name, &reader))
        case 99: return .channelSuccess(recipient: try reader.readUInt32())
        case 100: return .channelFailure(recipient: try reader.readUInt32())
        case 192: return .ping(try reader.readVector32())
        case 193: return .pong(try reader.readVector32())
        default: return .other(type: type, reader.readRemaining())
        }
    }

    private static func authMethod(_ reader: inout ByteReader) throws -> SSHAuthMethod {
        let name = try reader.readText32()
        switch name {
        case "none": return .none
        case "password":
            let isChange = try reader.readFlag()
            let password = try reader.readText32()
            return isChange ? .passwordChange(old: password, new: try reader.readText32()) : .password(password)
        case "publickey":
            let isSigned = try reader.readFlag()
            return .publicKey(
                algorithm: try reader.readText32(), key: try reader.readVector32(),
                signature: isSigned ? try reader.readVector32() : nil)
        case "hostbased":
            return .hostBased(
                algorithm: try reader.readText32(), key: try reader.readVector32(), host: try reader.readText32(),
                user: try reader.readText32(), signature: try reader.readVector32())
        case "keyboard-interactive":
            _ = try reader.readText32()
            return .keyboardInteractive(submethods: try reader.readText32())
        default: return .other(name: name, reader.readRemaining())
        }
    }

    private static func channelKind(_ name: String, _ reader: inout ByteReader) throws -> SSHChannelKind {
        switch name {
        case "session": return .session
        case "x11": return .x11(originator: try reader.readText32(), port: try reader.readUInt32())
        case "direct-tcpip":
            return .directTCPIP(
                host: try reader.readText32(), port: try reader.readUInt32(), originator: try reader.readText32(),
                originatorPort: try reader.readUInt32())
        case "forwarded-tcpip":
            return .forwardedTCPIP(
                address: try reader.readText32(), port: try reader.readUInt32(), originator: try reader.readText32(),
                originatorPort: try reader.readUInt32())
        case "direct-streamlocal@openssh.com": return .directStreamLocal(path: try reader.readText32())
        case "auth-agent@openssh.com": return .agent
        default: return .other(name: name, reader.readRemaining())
        }
    }

    private static func channelRequest(_ name: String, _ reader: inout ByteReader) throws -> SSHChannelRequest {
        func size(_ reader: inout ByteReader) throws -> SSHChannelRequest.WindowSize {
            .init(
                columns: try reader.readUInt32(), rows: try reader.readUInt32(), width: try reader.readUInt32(),
                height: try reader.readUInt32())
        }
        switch name {
        case "pty-req":
            let (type, size) = (try reader.readText32(), try size(&reader))
            var list = ByteReader(try reader.readVector32())
            var modes: [UInt8: UInt32] = [:]
            // Zero ends the list, and opcodes from 160 on have no defined value.
            while list.remaining > 0 {
                let mode = try list.readUInt8()
                guard 1..<160 ~= mode else { break }
                modes[mode] = try list.readUInt32()
            }
            return .terminal(type: type, size, modes: modes)
        case "x11-req":
            return .x11(
                isSingleConnection: try reader.readFlag(), authentication: try reader.readText32(),
                cookie: try reader.readText32(), screen: try reader.readUInt32())
        case "auth-agent-req@openssh.com": return .agentForwarding
        case "env": return .environment(name: try reader.readText32(), value: try reader.readText32())
        case "shell": return .shell
        case "exec": return .execute(command: try reader.readText32())
        case "subsystem": return .subsystem(name: try reader.readText32())
        case "window-change": return .windowChange(try size(&reader))
        case "xon-xoff": return .flowControl(isAllowed: try reader.readFlag())
        case "signal": return .signal(name: try reader.readText32())
        case "exit-status": return .exitStatus(try reader.readUInt32())
        case "exit-signal":
            return .exitSignal(
                name: try reader.readText32(), dumpedCore: try reader.readFlag(), message: try reader.readText32())
        default: return .other(reader.readRemaining())
        }
    }
}
