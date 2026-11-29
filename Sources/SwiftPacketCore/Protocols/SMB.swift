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

// MARK: - SMB2 / SMB3 (MS-SMB2 — SP-31)

/// Well-known SMB2/SMB3 command numbers (MS-SMB2 §2.2.1).
public enum SMB2Command: UInt16, Sendable, Hashable {
    case negotiate = 0x0000
    case sessionSetup = 0x0001
    case logoff = 0x0002
    case treeConnect = 0x0003
    case treeDisconnect = 0x0004
    case create = 0x0005
    case close = 0x0006
    case flush = 0x0007
    case read = 0x0008
    case write = 0x0009
    case lock = 0x000A
    case ioctl = 0x000B
    case cancel = 0x000C
    case echo = 0x000D
    case queryDirectory = 0x000E
    case changeNotify = 0x000F
    case queryInfo = 0x0010
    case setInfo = 0x0011
    case oplockBreak = 0x0012
}

/// Typed SMB2/SMB3 command body metadata for high-value handshake/access commands.
public enum SMB2Body: Sendable, Equatable {
    /// `SMB2 NEGOTIATE` request: offered dialects (e.g. `0x0202`, `0x0300`, `0x0311`), security mode, client GUID.
    case negotiateRequest(dialects: [UInt16], securityMode: UInt16, clientGUID: Data)
    /// `SMB2 NEGOTIATE` response: chosen dialect revision, security mode, server GUID.
    case negotiateResponse(dialectRevision: UInt16, securityMode: UInt16, serverGUID: Data)
    /// `SMB2 SESSION_SETUP` request/response carrying raw security buffer and optional decoded ``NTLMMessage``.
    case sessionSetup(securityBuffer: Data, ntlm: NTLMMessage?)
    /// `SMB2 TREE_CONNECT` request with the UTF-16LE decoded UNC share path (e.g. `\\server\IPC$`).
    case treeConnectRequest(path: String)
    /// Unparsed or other command body bytes.
    case raw(Data)
}

/// A parsed SMB2/SMB3 message header and typed body (MS-SMB2 §2.2.1).
public struct SMB2Message: Sendable, Equatable {
    /// 4-byte SMB2 protocol magic (`0xFE 'S' 'M' 'B'`).
    public static let magic = Data([0xFE, 0x53, 0x4D, 0x42])

    public let creditCharge: UInt16
    /// NTSTATUS code (meaningful on responses).
    public let status: UInt32
    /// Raw 16-bit command code.
    public let commandRaw: UInt16
    public let command: SMB2Command?
    public let credits: UInt16
    /// SMB2 header flags (bit 0 = response, bit 1 = async, bit 2 = related, bit 3 = signed).
    public let flags: UInt32
    public let nextCommandOffset: UInt32
    public let messageID: UInt64
    public let treeID: UInt32
    public let sessionID: UInt64
    public let signature: Data
    public let body: SMB2Body

    /// True if `SMB2_FLAGS_SERVER_TO_REDIR` (bit 0) is set.
    public var isResponse: Bool { (flags & 0x0000_0001) != 0 }
    /// True if `SMB2_FLAGS_SIGNED` (bit 3) is set.
    public var isSigned: Bool { (flags & 0x0000_0008) != 0 }

    /// Fast prefix check for SMB2 messages (with or without a 4-byte NetBIOS
    /// Direct-TCP session header `\x00` + 24-bit length).
    public static func looksLikeSMB2(_ data: Data) -> Bool {
        if data.starts(with: magic) { return true }
        guard data.count >= 8, data[data.startIndex] == 0x00 else { return false }
        let b = data.startIndex
        return data[b + 4] == 0xFE && data[b + 5] == 0x53
            && data[b + 6] == 0x4D && data[b + 7] == 0x42
    }

    /// Strips a leading 4-byte NetBIOS Direct-TCP framing header (`0x00` + 24-bit
    /// length) if present, returning `(payload, totalConsumed)`, or `nil` if
    /// incomplete/malformed.
    public static func unframeNetBIOS(_ data: Data) -> (payload: Data, bytesConsumed: Int)? {
        guard data.count >= 4, data[data.startIndex] == 0x00 else { return nil }
        let b = data.startIndex
        let len = Int(data[b + 1]) << 16 | Int(data[b + 2]) << 8 | Int(data[b + 3])
        guard len >= 64, data.count >= 4 + len else { return nil }
        return (data[(b + 4)..<(b + 4 + len)], 4 + len)
    }

    /// Parses an SMB2/SMB3 message from `data` (starting directly at `\xFESMB`,
    /// or automatically skipping a leading 4-byte NetBIOS Direct-TCP header).
    public static func parse(_ data: Data) -> SMB2Message? {
        let smb: Data
        if data.starts(with: magic) {
            smb = data
        } else if let unframed = unframeNetBIOS(data), unframed.payload.starts(with: magic) {
            smb = unframed.payload
        } else {
            return nil
        }

        guard smb.count >= 64 else { return nil }
        let base = smb.startIndex

        func u16LE(_ off: Int) -> UInt16? {
            guard off >= 0, off + 2 <= smb.count else { return nil }
            return UInt16(smb[base + off]) | UInt16(smb[base + off + 1]) << 8
        }
        func u32LE(_ off: Int) -> UInt32? {
            guard off >= 0, off + 4 <= smb.count else { return nil }
            return UInt32(smb[base + off])
                | UInt32(smb[base + off + 1]) << 8
                | UInt32(smb[base + off + 2]) << 16
                | UInt32(smb[base + off + 3]) << 24
        }
        func u64LE(_ off: Int) -> UInt64? {
            guard let lo = u32LE(off), let hi = u32LE(off + 4) else { return nil }
            return UInt64(lo) | UInt64(hi) << 32
        }

        guard let structSize = u16LE(4), structSize == 64,
            let creditCharge = u16LE(6),
            let status = u32LE(8),
            let cmdRaw = u16LE(12),
            let credits = u16LE(14),
            let flags = u32LE(16),
            let nextCmd = u32LE(20),
            let msgID = u64LE(24),
            let treeID = u32LE(36),
            let sessionID = u64LE(40)
        else { return nil }

        let sig = Data(smb[(base + 48)..<(base + 64)])
        let command = SMB2Command(rawValue: cmdRaw)
        let isResponse = (flags & 0x0000_0001) != 0
        let msgEnd: Int
        if nextCmd > 0 && Int(nextCmd) >= 64 && Int(nextCmd) <= smb.count {
            msgEnd = Int(nextCmd)
        } else {
            msgEnd = smb.count
        }
        let bodySlice = smb[(base + 64)..<(base + msgEnd)]
        let body = parseBody(
            command: command,
            isResponse: isResponse,
            fullSMB: smb[base..<(base + msgEnd)],
            bodySlice: bodySlice)

        return SMB2Message(
            creditCharge: creditCharge,
            status: status,
            commandRaw: cmdRaw,
            command: command,
            credits: credits,
            flags: flags,
            nextCommandOffset: nextCmd,
            messageID: msgID,
            treeID: treeID,
            sessionID: sessionID,
            signature: sig,
            body: body)
    }

    private static func parseBody(
        command: SMB2Command?,
        isResponse: Bool,
        fullSMB: Data,
        bodySlice: Data
    ) -> SMB2Body {
        let base = fullSMB.startIndex
        let bBase = bodySlice.startIndex

        func bU16LE(_ off: Int) -> UInt16? {
            guard off >= 0, off + 2 <= bodySlice.count else { return nil }
            return UInt16(bodySlice[bBase + off]) | UInt16(bodySlice[bBase + off + 1]) << 8
        }

        switch command {
        case .negotiate:
            if !isResponse {
                // Request: StructureSize(2)=36, DialectCount(2), SecurityMode(2), Reserved(2), Capabilities(4), ClientGuid(16), ... Dialects at offset 36
                guard bodySlice.count >= 36,
                    let dialectCount = bU16LE(2),
                    let secMode = bU16LE(4)
                else { return .raw(Data(bodySlice)) }
                let guid = Data(bodySlice[(bBase + 12)..<(bBase + 28)])
                var dialects: [UInt16] = []
                let maxDialects = min(Int(dialectCount), (bodySlice.count - 36) / 2)
                for i in 0..<maxDialects {
                    if let d = bU16LE(36 + i * 2) { dialects.append(d) }
                }
                return .negotiateRequest(dialects: dialects, securityMode: secMode, clientGUID: guid)
            } else {
                // Response: StructureSize(2)=65, SecurityMode(2), DialectRevision(2), NegotiateContextCount(2), ServerGuid(16)
                guard bodySlice.count >= 24,
                    let secMode = bU16LE(2),
                    let dialect = bU16LE(4)
                else { return .raw(Data(bodySlice)) }
                let guid = Data(bodySlice[(bBase + 8)..<(bBase + 24)])
                return .negotiateResponse(dialectRevision: dialect, securityMode: secMode, serverGUID: guid)
            }

        case .sessionSetup:
            // Request: SecurityBufferOffset at body+12, SecurityBufferLength at body+14
            // Response: SecurityBufferOffset at body+4, SecurityBufferLength at body+6
            let offField = isResponse ? 4 : 12
            let lenField = isResponse ? 6 : 14
            guard let secOff = bU16LE(offField), let secLen = bU16LE(lenField) else {
                return .raw(Data(bodySlice))
            }
            let start = Int(secOff)
            let count = Int(secLen)
            guard start >= 64, start + count <= fullSMB.count else {
                return .raw(Data(bodySlice))
            }
            let secBuf = Data(fullSMB[(base + start)..<(base + start + count)])
            let ntlm = NTLMMessage.findAndParse(in: secBuf)
            return .sessionSetup(securityBuffer: secBuf, ntlm: ntlm)

        case .treeConnect where !isResponse:
            // Request: StructureSize(2)=9, Flags/Reserved(2), PathOffset(2), PathLength(2)
            guard let pathOff = bU16LE(4), let pathLen = bU16LE(6) else {
                return .raw(Data(bodySlice))
            }
            let start = Int(pathOff)
            let count = Int(pathLen)
            guard start >= 64, start + count <= fullSMB.count, count % 2 == 0 else {
                return .raw(Data(bodySlice))
            }
            let rawPath = fullSMB[(base + start)..<(base + start + count)]
            let path = String(data: rawPath, encoding: .utf16LittleEndian) ?? ""
            return .treeConnectRequest(path: path)

        default:
            return .raw(Data(bodySlice))
        }
    }
}
