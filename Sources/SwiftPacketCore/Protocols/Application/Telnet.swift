import Foundation

// MARK: - Telnet (RFC 854, RFC 855)

/// What one side of a Telnet connection sends.
public enum TelnetItem: Sendable, Hashable {
    public enum Verb: UInt8, Sendable, Hashable {
        /// The sender uses the option, or wants to.
        case will = 251
        case wont = 252
        /// The receiver should use the option, or may.
        case `do` = 253
        case dont = 254
    }

    /// Text for the screen, or from the keyboard. A doubled 255 is one.
    case text(Data)
    /// A command without an option, such as 244 to interrupt a program.
    case command(UInt8)
    case negotiation(Verb, TelnetOption)
    /// The values of an option.
    case values(TelnetOption, Data)
}

/// Finds the commands in one side of a Telnet connection.
public struct TelnetReader: Sendable {
    /// Options with more bytes than this lose the rest.
    public static let maximumValues = 4096

    private enum State: Sendable {
        case text
        case command
        case option(TelnetItem.Verb)
        case valuesOption
        case values(TelnetOption)
        case valuesCommand(TelnetOption)
    }

    private var state = State.text
    private var values = Data()

    public init() {}

    /// Forgets a command that has only partly arrived, after bytes were lost.
    public mutating func reset() {
        state = .text
        values = Data()
    }

    /// Reads the bytes that follow those of the call before.
    public mutating func read(_ data: Data) -> [TelnetItem] {
        var items: [TelnetItem] = []
        var text = Data()
        func flush() {
            if !text.isEmpty { items.append(.text(text)) }
            text = Data()
        }
        for byte in data {
            switch state {
            case .text:
                if byte == 255 { state = .command } else { text.append(byte) }
            case .command:
                switch byte {
                case 255:
                    text.append(byte)
                    state = .text
                case 250:
                    flush()
                    state = .valuesOption
                case 251...254:
                    flush()
                    state = .option(TelnetItem.Verb(rawValue: byte)!)
                default:
                    flush()
                    items.append(.command(byte))
                    state = .text
                }
            case .option(let verb):
                items.append(.negotiation(verb, TelnetOption(rawValue: byte)))
                state = .text
            case .valuesOption:
                values = Data()
                state = .values(TelnetOption(rawValue: byte))
            case .values(let option):
                if byte == 255 {
                    state = .valuesCommand(option)
                } else if values.count < Self.maximumValues {
                    values.append(byte)
                }
            case .valuesCommand(let option):
                if byte == 255 {
                    if values.count < Self.maximumValues { values.append(byte) }
                    state = .values(option)
                } else {
                    // 240 ends the values. Any other command does so as well.
                    items.append(.values(option, values))
                    values = Data()
                    state = .text
                }
            }
        }
        flush()
        return items
    }

    /// Whether the first bytes of a connection are options of Telnet.
    public static func looksLikeTelnet(_ data: Data) -> Bool {
        let start = [UInt8](data.prefix(6))
        guard start.count == 6 else { return false }
        return [0, 3].allSatisfy { start[$0] == 255 && (251...254).contains(start[$0 + 1]) && start[$0 + 2] < 50 }
    }
}

public struct TelnetOption: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let terminalType = TelnetOption(rawValue: 24)
    public static let windowSize = TelnetOption(rawValue: 31)
    public static let terminalSpeed = TelnetOption(rawValue: 32)
    public static let display = TelnetOption(rawValue: 35)
    public static let oldEnvironment = TelnetOption(rawValue: 36)
    public static let authentication = TelnetOption(rawValue: 37)
    public static let encryption = TelnetOption(rawValue: 38)
    public static let environment = TelnetOption(rawValue: 39)

    /// The name in the registry of IANA.
    public var description: String { Self.names[rawValue] ?? "option \(rawValue)" }

    private static let names: [UInt8: String] = [
        0: "binary", 1: "echo", 2: "reconnection", 3: "suppress go ahead", 5: "status", 6: "timing mark", 7: "remote echo",
        8: "line width", 9: "page size", 17: "extended ASCII", 18: "logout", 19: "byte macro", 20: "data entry terminal",
        21: "SUPDUP", 22: "SUPDUP output", 23: "send location", 24: "terminal type", 25: "end of record", 26: "TACACS user",
        27: "output marking", 28: "terminal location", 29: "3270 regime", 30: "X.3 PAD", 31: "window size",
        32: "terminal speed", 33: "flow control", 34: "line mode", 35: "X display", 36: "environment (old)",
        37: "authentication", 38: "encryption", 39: "environment", 40: "TN3270E", 41: "XAUTH", 42: "charset",
        43: "remote serial port", 44: "COM port", 45: "suppress local echo", 46: "start TLS", 47: "Kermit", 48: "send URL",
        49: "forward X", 255: "extended options",
    ]
}

/// What the values of an option say.
public enum TelnetValues: Sendable, Hashable {
    public enum AuthenticationResult: Sendable, Hashable { case accepted, rejected, other(UInt8) }

    /// The name of a terminal, a speed or the display of X, which the client sends.
    case text(String)
    /// The sender wants to know the value.
    case request
    case windowSize(columns: UInt16, rows: UInt16)
    /// Names and values of variables. A value is `nil` for a name alone.
    case environment([Variable])
    /// A proof of the client, by the number of its method. 2 is Kerberos 5 and 15 is NTLM.
    case authentication(method: UInt8, Data)
    /// What the server says about it.
    case authenticationReply(method: UInt8, AuthenticationResult)
    /// The user that the client wants to be.
    case authenticationName(String)
    /// The rest of this direction is encrypted.
    case encryptionStart
    case other(Data)

    public struct Variable: Sendable, Hashable {
        public let name: String
        public let value: String?
    }

    public init(_ option: TelnetOption, _ data: Data) {
        let bytes = [UInt8](data)
        let first = bytes.first
        switch option {
        case .terminalType, .terminalSpeed, .display:
            switch first {
            case 0: self = .text(String(decoding: bytes.dropFirst(), as: UTF8.self))
            case 1: self = .request
            default: self = .other(data)
            }
        case .windowSize where bytes.count == 4:
            self = .windowSize(
                columns: UInt16(bytes[0]) << 8 | UInt16(bytes[1]), rows: UInt16(bytes[2]) << 8 | UInt16(bytes[3]))
        case .environment, .oldEnvironment:
            switch first {
            case 0, 2: self = .environment(Self.variables(bytes.dropFirst()))
            case 1: self = .request
            default: self = .other(data)
            }
        case .authentication:
            switch first {
            case 0 where bytes.count > 2: self = .authentication(method: bytes[1], Data(bytes[3...]))
            case 1: self = .request
            case 2 where bytes.count > 3:
                // NTLM has a message of its own before these two.
                let (accepted, rejected): (UInt8, UInt8) = bytes[1] == 15 ? (3, 4) : (2, 1)
                self = .authenticationReply(
                    method: bytes[1],
                    bytes[3] == accepted ? .accepted : bytes[3] == rejected ? .rejected : .other(bytes[3]))
            case 3: self = .authenticationName(String(decoding: bytes.dropFirst(), as: UTF8.self))
            default: self = .other(data)
            }
        case .encryption: self = first == 3 ? .encryptionStart : .other(data)
        default: self = .other(data)
        }
    }

    /// 0 and 3 start a name, 1 starts a value, and 2 comes before one of these as a character.
    private static func variables(_ bytes: ArraySlice<UInt8>) -> [Variable] {
        var list: [Variable] = []
        var (name, value): ([UInt8]?, [UInt8]?)
        var isEscaped = false
        func finish() {
            guard let name else { return }
            list.append(
                Variable(name: String(decoding: name, as: UTF8.self), value: value.map { String(decoding: $0, as: UTF8.self) }))
        }
        for byte in bytes {
            if !isEscaped {
                switch byte {
                case 0, 3:
                    finish()
                    (name, value) = ([], nil)
                    continue
                case 1:
                    value = []
                    continue
                case 2:
                    isEscaped = true
                    continue
                default: break
                }
            }
            isEscaped = false
            if value != nil { value!.append(byte) } else { name?.append(byte) }
        }
        finish()
        return list
    }

    public static func name(ofAuthentication method: UInt8) -> String {
        [1: "Kerberos 4", 2: "Kerberos 5", 3: "SPX", 5: "SRP", 6: "RSA", 7: "SSL", 15: "NTLM"][method] ?? "method \(method)"
    }
}
