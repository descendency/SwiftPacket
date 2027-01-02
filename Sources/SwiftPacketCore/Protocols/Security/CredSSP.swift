import Foundation

// MARK: - CredSSP (MS-CSSP)

/// A message of the Credential Security Support Provider protocol, which logs a user in
/// inside TLS before RDP or WinRM begins. What it seals, such as the password, stays sealed.
public struct CredSSPMessage: Sendable, Equatable {
    public let version: Int
    /// The messages of the login, in the form of SPNEGO or NTLM.
    public let tokens: [Data]
    /// The message has the sealed credentials of the user, so the login worked.
    public let hasCredentials: Bool
    /// Why the server ends the login, as an `NTSTATUS`.
    public let errorCode: UInt32?

    public enum FrameResult: Sendable, Equatable {
        /// Not enough bytes yet for the whole message.
        case incomplete
        case malformed
        case message(CredSSPMessage, bytesConsumed: Int)
    }

    /// Reads the message at the start of a stream.
    public static func parse(_ data: Data, maxLength: Int = 262_144) -> FrameResult {
        let head = [UInt8](data.prefix(6))
        guard let tag = head.first else { return .incomplete }
        guard tag == 0x30 else { return .malformed }
        guard head.count > 1 else { return .incomplete }
        var (length, start) = (Int(head[1]), 2)
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard (1...4).contains(count) else { return .malformed }
            guard head.count >= 2 + count else { return .incomplete }
            length = head[2..<(2 + count)].reduce(0) { $0 << 8 | Int($1) }
            start += count
        }
        guard length <= maxLength else { return .malformed }
        guard data.count >= start + length else { return .incomplete }
        guard let message = try? CredSSPMessage(data.prefix(start + length)) else { return .malformed }
        return .message(message, bytesConsumed: start + length)
    }

    private init(_ data: Data) throws {
        var (version, tokens, hasCredentials) = (0, [Data](), false)
        var errorCode: UInt32?
        let fields = try ASN1Element.parse(data).children()
        guard fields.first?.isContextSpecific(0) == true else { throw DecodingError.malformed("CredSSP") }
        for field in fields {
            guard let value = try field.children().first else { throw DecodingError.malformed("CredSSP field") }
            switch field.tagNumber {
            case 0: version = value.content.reduce(0) { ($0 << 8 | Int($1)) & 0xFFFF }
            case 1:
                for item in try value.children() {
                    if let token = try item.children().first?.children().first { tokens.append(Data(token.content)) }
                }
            case 2: hasCredentials = true
            case 4: errorCode = value.content.suffix(4).reduce(0) { $0 << 8 | UInt32($1) }
            default: break
            }
        }
        (self.version, self.tokens, self.hasCredentials, self.errorCode) = (version, tokens, hasCredentials, errorCode)
    }
}
