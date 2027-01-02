import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// What a client and a server agreed on with an NTLM login, for reading what they seal afterwards (MS-NLMP
/// §3.4). Only version 2 of the login is known.
public struct NTLMSecurityContext: Sendable {
    /// The key that both sides have after the login.
    public let sessionKey: Data
    private let signingKeys: [Data]
    private var streams: [RC4Stream]
    private let encryptsChecksum: Bool
    private let isSealed: Bool

    /// - Parameters:
    ///   - challenge: the server's message, from its signature on.
    ///   - authenticate: the client's last message, from its signature on.
    ///   - passwordHashes: the MD4 hashes of passwords that the login may use, of 16 bytes each.
    public init?(challenge: Data, authenticate: Data, passwordHashes: [Data]) {
        guard case .challenge(_, _, let random, _)? = NTLMMessage.parse(challenge),
            case .authenticate(let domain, let user, _, let flags, _, let answer)? = NTLMMessage.parse(authenticate),
            answer.count >= 44, flags & 0x0008_0000 != 0
        else { return nil }
        let name = Data(((user ?? "").uppercased() + (domain ?? "")).utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
        let proof = answer.prefix(16)
        let proven = random + answer.dropFirst(16)
        var base: Data?
        for hash in passwordHashes where base == nil {
            let key = KerberosOpener.code(name, hash, 5)
            if KerberosOpener.code(proven, key, 5) == proof { base = KerberosOpener.code(Data(proof), key, 5) }
        }
        guard var key = base else { return nil }
        encryptsChecksum = flags & 0x4000_0000 != 0
        isSealed = flags & 0x20 != 0
        if encryptsChecksum {
            // The client chose the key and sent it under the first one.
            var reader = ByteReader(authenticate)
            guard (try? reader.skip(52)) != nil, let size = try? reader.readUInt16LE(), (try? reader.skip(2)) != nil,
                let start = try? reader.readUInt32LE(), size == 16, Int(start) + 16 <= authenticate.count,
                var stream = RC4Stream(key)
            else { return nil }
            key = Data(stream.apply(authenticate.dropFirst(Int(start)).prefix(16)))
        }
        sessionKey = key
        let sides = ["client-to-server", "server-to-client"]
        signingKeys = sides.map { Self.derive(key, "session key to \($0) signing key magic constant\0") }
        let short = flags & 0x2000_0000 != 0 ? 16 : flags & 0x8000_0000 != 0 ? 7 : 5
        streams = sides.compactMap {
            RC4Stream(Self.derive(key.prefix(short), "session key to \($0) sealing key magic constant\0"))
        }
        guard streams.count == 2 else { return nil }
    }

    private static func derive(_ key: Data, _ text: String) -> Data { Data(Insecure.MD5.hash(data: key + Data(text.utf8))) }

    /// Opens a message behind its signature of 16 bytes. Give it every message of each side in order, since
    /// each depends on those before.
    ///
    /// Returns `nil` if the message does not fit. No later one of that side will fit then.
    public mutating func unwrap(_ token: Data, fromServer: Bool) -> Data? {
        let side = fromServer ? 1 : 0
        guard token.count >= 16, token.starts(with: [1, 0, 0, 0]) else { return nil }
        let content = token.dropFirst(16)
        let plain = isSealed ? Data(streams[side].apply(content)) : Data(content)
        var checksum = Data(token.dropFirst(4).prefix(8))
        if encryptsChecksum { checksum = Data(streams[side].apply(checksum)) }
        let number = token.dropFirst(12).prefix(4)
        return KerberosOpener.code(number + plain, signingKeys[side], 5).prefix(8) == checksum ? plain : nil
    }
}
