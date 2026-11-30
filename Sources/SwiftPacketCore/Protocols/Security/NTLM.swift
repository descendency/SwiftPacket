import Foundation

// MARK: - NTLM (MS-NLMP — SP-34)

/// One NTLM `AV_PAIR` target-info attribute (MS-NLMP §2.2.2.1).
public struct NTLMAVPair: Sendable, Equatable {
    /// Attribute ID: 1 NetBIOS Computer, 2 NetBIOS Domain, 3 DNS Computer,
    /// 4 DNS Domain, 5 DNS Tree, 6 Flags, 7 Timestamp, 9 TargetName, etc.
    public let id: UInt16
    public let value: Data

    /// Decodes UTF-16LE string attributes (IDs 1..5, 9).
    public var utf16String: String? {
        guard value.count % 2 == 0 else { return nil }
        return String(data: value, encoding: .utf16LittleEndian)
    }
}

/// A parsed NTLMSSP message (MS-NLMP): Type 1 Negotiate, Type 2 Challenge, or
/// Type 3 Authenticate.
///
/// Standalone parser usable directly on NTLM tokens extracted from SMB2/3
/// `SESSION_SETUP`, HTTP `Authorization: NTLM ...` / `WWW-Authenticate: NTLM ...`,
/// LDAP SASL, or SMTP/IMAP `AUTH NTLM`.
public enum NTLMMessage: Sendable, Equatable {
    /// Type 1 (`NEGOTIATE_MESSAGE`).
    case negotiate(flags: UInt32, domainName: String?, workstation: String?)
    /// Type 2 (`CHALLENGE_MESSAGE`).
    case challenge(
        targetName: String?,
        flags: UInt32,
        serverChallenge: Data,
        targetInfo: [NTLMAVPair]
    )
    /// Type 3 (`AUTHENTICATE_MESSAGE`).
    case authenticate(
        domainName: String?,
        userName: String?,
        workstation: String?,
        flags: UInt32,
        lmChallengeResponse: Data,
        ntChallengeResponse: Data
    )

    /// The 8-byte NTLMSSP signature `"NTLMSSP\0"`.
    public static let signature = Data([0x4E, 0x54, 0x4C, 0x4D, 0x53, 0x53, 0x50, 0x00])

    /// Locates the first `"NTLMSSP\0"` token inside a larger security blob
    /// (such as a SPNEGO / GSS-API wrapper in SMB2 `SESSION_SETUP`) and parses it.
    public static func findAndParse(in blob: Data) -> NTLMMessage? {
        guard let range = blob.range(of: signature) else { return nil }
        return parse(blob[range.lowerBound..<blob.endIndex])
    }

    /// Parses an NTLM message starting with `"NTLMSSP\0"`.
    public static func parse(_ data: Data) -> NTLMMessage? {
        guard data.count >= 12, data.starts(with: signature) else { return nil }
        let base = data.startIndex

        func u16LE(_ offset: Int) -> UInt16? {
            guard offset >= 0, offset + 2 <= data.count else { return nil }
            return UInt16(data[base + offset]) | UInt16(data[base + offset + 1]) << 8
        }
        func u32LE(_ offset: Int) -> UInt32? {
            guard offset >= 0, offset + 4 <= data.count else { return nil }
            return UInt32(data[base + offset])
                | UInt32(data[base + offset + 1]) << 8
                | UInt32(data[base + offset + 2]) << 16
                | UInt32(data[base + offset + 3]) << 24
        }
        func readSecurityBuffer(at fieldOffset: Int) -> Data? {
            guard let len = u16LE(fieldOffset),
                let _ = u16LE(fieldOffset + 2),  // maxLen
                let bufOffset = u32LE(fieldOffset + 4)
            else { return nil }
            let start = Int(bufOffset)
            let count = Int(len)
            guard count >= 0, start >= 0, start + count <= data.count else { return nil }
            return Data(data[(base + start)..<(base + start + count)])
        }
        func decodeString(_ raw: Data?, unicode: Bool) -> String? {
            guard let raw, !raw.isEmpty else { return nil }
            if unicode && raw.count % 2 == 0 {
                return String(data: raw, encoding: .utf16LittleEndian)
            }
            return String(decoding: raw, as: UTF8.self)
        }

        guard let msgType = u32LE(8) else { return nil }

        switch msgType {
        case 1:  // NEGOTIATE_MESSAGE
            guard let flags = u32LE(12) else { return nil }
            // Domain/Workstation security buffers are OEM (ASCII) in Type 1 per MS-NLMP §2.2.1.1.
            let domain = data.count >= 24 ? decodeString(readSecurityBuffer(at: 16), unicode: false) : nil
            let ws = data.count >= 32 ? decodeString(readSecurityBuffer(at: 24), unicode: false) : nil
            return .negotiate(flags: flags, domainName: domain, workstation: ws)

        case 2:  // CHALLENGE_MESSAGE
            guard data.count >= 32, let flags = u32LE(20) else { return nil }
            let unicode = (flags & 0x0000_0001) != 0
            let targetName = decodeString(readSecurityBuffer(at: 12), unicode: unicode)
            let serverChallenge = Data(data[(base + 24)..<(base + 32)])
            var avPairs: [NTLMAVPair] = []
            if data.count >= 48, let infoBlob = readSecurityBuffer(at: 40) {
                avPairs = parseAVPairs(infoBlob)
            }
            return .challenge(
                targetName: targetName,
                flags: flags,
                serverChallenge: serverChallenge,
                targetInfo: avPairs)

        case 3:  // AUTHENTICATE_MESSAGE
            guard data.count >= 64 else { return nil }
            let flags = u32LE(60) ?? 0
            let unicode = (flags & 0x0000_0001) != 0
            let lmResp = readSecurityBuffer(at: 12) ?? Data()
            let ntResp = readSecurityBuffer(at: 20) ?? Data()
            let domain = decodeString(readSecurityBuffer(at: 28), unicode: unicode)
            let user = decodeString(readSecurityBuffer(at: 36), unicode: unicode)
            let workstation = decodeString(readSecurityBuffer(at: 44), unicode: unicode)
            return .authenticate(
                domainName: domain,
                userName: user,
                workstation: workstation,
                flags: flags,
                lmChallengeResponse: lmResp,
                ntChallengeResponse: ntResp)

        default:
            return nil
        }
    }

    private static func parseAVPairs(_ blob: Data) -> [NTLMAVPair] {
        var pairs: [NTLMAVPair] = []
        let base = blob.startIndex
        var offset = 0
        while offset + 4 <= blob.count {
            let id = UInt16(blob[base + offset]) | UInt16(blob[base + offset + 1]) << 8
            let len = Int(UInt16(blob[base + offset + 2]) | UInt16(blob[base + offset + 3]) << 8)
            offset += 4
            if id == 0 { break }  // MsvAvEOL
            guard offset + len <= blob.count else { break }
            pairs.append(NTLMAVPair(id: id, value: Data(blob[(base + offset)..<(base + offset + len)])))
            offset += len
        }
        return pairs
    }
}
