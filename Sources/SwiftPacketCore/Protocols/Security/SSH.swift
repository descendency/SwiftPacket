import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// An SSH identification string (the banner both peers send before the binary
/// protocol begins), e.g. `"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"`.
public struct SSHIdentification: Sendable, Equatable {
    /// The full banner line, without the trailing CR/LF.
    public let raw: String
    /// The protocol version, e.g. `"2.0"`.
    public let protocolVersion: String
    /// The software version token.
    public let softwareVersion: String
    /// Free-text comments after the first space, if any.
    public let comments: String?
    /// Total bytes consumed from the start of the stream (including any
    /// RFC 4253 §4.2 pre-banner lines and the trailing LF), i.e. the offset
    /// where the first binary SSH packet begins.
    public let bytesConsumed: Int

    /// Fast prefix check for dynamic protocol detection: returns `true` when
    /// `data` begins with `"SSH-"`.
    public static func looksLikeSSH(_ data: Data) -> Bool {
        data.starts(with: [0x53, 0x53, 0x48, 0x2D])  // "SSH-"
    }

    package static let bannerWindow = 4096
    private static let bannerLineLimit = 32

    /// A stream may be offered repeatedly as it grows. Avoid decoding lines
    /// until one can start a banner. A miss does not rule out a later banner.
    package static func parseStreamWindow(_ data: Data) -> SSHIdentification? {
        let candidate = data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) -> Bool in
            let limit = min(bytes.count, bannerWindow)
            guard limit >= 4 else { return false }
            // Only the first 32 lines can contain an identification.
            // Skip directly to each line start, even on long non-SSH input.
            var start = 0
            for _ in 0..<bannerLineLimit {
                if bytes[start] == UInt8(ascii: "S"), bytes[start + 1] == UInt8(ascii: "S"),
                    bytes[start + 2] == UInt8(ascii: "H"), bytes[start + 3] == UInt8(ascii: "-")
                {
                    return true
                }
                guard let lf = bytes.firstOffset(of: 0x0A, in: start..<(limit - 4)) else { break }
                start = lf + 1
            }
            return false
        }
        return candidate ? parse(data) : nil
    }

    /// Parses an SSH banner from `data`, skipping up to 32 RFC 4253 §4.2
    /// pre-banner lines before the `SSH-…` identification line (within the
    /// first 4,096 bytes). Accepts LF or CRLF line endings. Pre-banner lines
    /// may be UTF-8 and of any length; the identification line itself is
    /// limited to 255 bytes.
    public static func parse(_ data: Data) -> SSHIdentification? {
        let limit = min(data.count, bannerWindow)
        let base = data.startIndex
        var offset = 0
        var linesScanned = 0

        while offset < limit, linesScanned < bannerLineLimit {
            // Find next LF within the remaining window.
            let lfOffset = data.withUnsafeBytes { bytes in
                bytes.firstOffset(of: 0x0A, in: offset..<limit)
            }
            guard let lf = lfOffset else { return nil }
            let end = (lf > offset && data[base + lf - 1] == 0x0D) ? (lf - 1) : lf
            let line = String(decoding: data[(base + offset)..<(base + end)], as: UTF8.self)
            let nextOffset = lf + 1
            linesScanned += 1

            if line.hasPrefix("SSH-") {
                guard nextOffset - offset <= 255 else { return nil }
                // SSH-<protoversion>-<softwareversion>[ <comments>]
                let afterPrefix = line.dropFirst(4)
                guard let dash = afterPrefix.firstIndex(of: "-") else { return nil }
                let protocolVersion = String(afterPrefix[afterPrefix.startIndex..<dash])
                let rest = String(afterPrefix[afterPrefix.index(after: dash)...])

                let software: String
                let comments: String?
                if let space = rest.firstIndex(of: " ") {
                    software = String(rest[rest.startIndex..<space])
                    comments = String(rest[rest.index(after: space)...])
                } else {
                    software = rest
                    comments = nil
                }
                return SSHIdentification(
                    raw: line, protocolVersion: protocolVersion, softwareVersion: software,
                    comments: comments, bytesConsumed: nextOffset)
            }

            // Pre-banner lines are text, usually UTF-8 (RFC 4253 §4.2), so
            // control characters mean this is some binary protocol.
            for idx in offset..<end {
                let byte = data[base + idx]
                if (byte < 0x20 && byte != 0x09) || byte == 0x7F {
                    return nil
                }
            }
            offset = nextOffset
        }
        return nil
    }
}

/// A parsed SSH `SSH_MSG_KEXINIT` (message 20) — the algorithm-negotiation
/// packet, and the input to the HASSH fingerprint.
public struct SSHKEXInit: Sendable {
    public let cookie: Data
    public let kexAlgorithms: [String]
    public let serverHostKeyAlgorithms: [String]
    public let encryptionAlgorithmsClientToServer: [String]
    public let encryptionAlgorithmsServerToClient: [String]
    public let macAlgorithmsClientToServer: [String]
    public let macAlgorithmsServerToClient: [String]
    public let compressionAlgorithmsClientToServer: [String]
    public let compressionAlgorithmsServerToClient: [String]
    public let languagesClientToServer: [String]
    public let languagesServerToClient: [String]
    /// Total bytes consumed from the binary SSH packet framing (`4 + packet_length`),
    /// or `0` when parsed directly via ``parsePayload(_:)``.
    public let bytesConsumed: Int

    /// Parses a KEXINIT from an SSH binary packet (`packet_length`,
    /// `padding_length`, payload, padding). Returns `nil` if the buffer does
    /// not hold the complete binary packet (including padding).
    public static func parse(_ data: Data) -> SSHKEXInit? {
        var reader = ByteReader(data)
        guard let packetLength = try? reader.readUInt32(),
            packetLength >= 2, packetLength <= 35_000,
            4 + Int(packetLength) <= data.count,
            let paddingLength = try? reader.readUInt8()
        else { return nil }
        let payloadLength = Int(packetLength) - Int(paddingLength) - 1
        guard payloadLength > 0, let payload = try? reader.readBytes(payloadLength) else {
            return nil
        }
        return parsePayload(payload, bytesConsumed: 4 + Int(packetLength))
    }

    /// Parses a KEXINIT directly from its payload (message code onward), for
    /// callers that have already removed the binary-packet framing.
    public static func parsePayload(_ payload: Data) -> SSHKEXInit? {
        parsePayload(payload, bytesConsumed: 0)
    }

    private static func parsePayload(_ payload: Data, bytesConsumed: Int) -> SSHKEXInit? {
        payload.withUnsafeBytes { bytes in
            var reader = RawByteReader(bytes: bytes)
            return parsePayload(&reader, bytesConsumed: bytesConsumed)
        }
    }

    /// Reads a list of names separated by commas (RFC 4251 §5).
    private static func nameList(_ reader: inout RawByteReader) -> [String]? {
        guard let length = reader.nextUInt32(), let bytes = reader.nextReader(Int(length))?.rest else { return nil }
        return names(in: bytes)
    }

    // Directional offers are often byte-for-byte identical. Compare the
    // original bytes before decoding so malformed UTF-8 cannot alias a match.
    private static func namePair(_ reader: inout RawByteReader) -> ([String], [String])? {
        guard let firstLength = reader.nextUInt32(), let first = reader.nextReader(Int(firstLength))?.rest,
            let secondLength = reader.nextUInt32(), let second = reader.nextReader(Int(secondLength))?.rest
        else { return nil }
        let forward = names(in: first)
        return (forward, first.elementsEqual(second) ? forward : names(in: second))
    }

    private static func names(in bytes: UnsafeRawBufferPointer) -> [String] {
        guard !bytes.isEmpty else { return [] }
        var names: [String] = []
        names.reserveCapacity(bytes.reduce(1) { $0 + ($1 == 0x2C ? 1 : 0) })
        var start = 0
        while start < bytes.count {
            let end = bytes.firstOffset(of: 0x2C, in: start..<bytes.count) ?? bytes.count
            if end > start {
                names.append(String(decoding: UnsafeRawBufferPointer(rebasing: bytes[start..<end]), as: UTF8.self))
            }
            start = end + 1
        }
        return names
    }

    private static func parsePayload(_ reader: inout RawByteReader, bytesConsumed: Int) -> SSHKEXInit? {
        guard reader.nextUInt8() == 20,  // SSH_MSG_KEXINIT
            let cookie = reader.nextReader(16)?.rest
        else { return nil }

        guard let kex = nameList(&reader), let hostKey = nameList(&reader),
            let (encC2S, encS2C) = namePair(&reader),
            let (macC2S, macS2C) = namePair(&reader),
            let (compC2S, compS2C) = namePair(&reader),
            let (langC2S, langS2C) = namePair(&reader)
        else { return nil }

        return SSHKEXInit(
            cookie: Data(cookie),
            kexAlgorithms: kex, serverHostKeyAlgorithms: hostKey,
            encryptionAlgorithmsClientToServer: encC2S, encryptionAlgorithmsServerToClient: encS2C,
            macAlgorithmsClientToServer: macC2S, macAlgorithmsServerToClient: macS2C,
            compressionAlgorithmsClientToServer: compC2S,
            compressionAlgorithmsServerToClient: compS2C,
            languagesClientToServer: langC2S, languagesServerToClient: langS2C,
            bytesConsumed: bytesConsumed)
    }
}

/// The three-way outcome of framing one RFC 4253 §6 SSH binary packet from a
/// stream buffer.
public enum SSHBinaryPacketResult: Sendable, Equatable {
    /// Not enough bytes yet to complete the packet; feed more data.
    case incomplete
    /// Packet length or padding length violates RFC 4253 framing bounds.
    case malformed
    /// A complete binary packet was framed; `payload` has the length and
    /// padding stripped and `consumed` is the total wire bytes (`4 + packet_length`).
    case packet(payload: Data, consumed: Int)
}

/// Stateless RFC 4253 §6 SSH binary packet framer (`uint32 packet_length`,
/// `byte padding_length`, `payload`, `padding`), distinguishing incomplete
/// reads from malformed framing for streaming consumers.
public enum SSHBinaryPacketFramer {
    /// Frames the next SSH binary packet at the start of `data`.
    public static func parse(
        _ data: Data,
        maximumPacketLength: Int = 35_000
    ) -> SSHBinaryPacketResult {
        guard data.count >= 5 else { return .incomplete }
        let base = data.startIndex
        let packetLength =
            Int(data[base]) << 24 | Int(data[base + 1]) << 16
            | Int(data[base + 2]) << 8 | Int(data[base + 3])
        let paddingLength = Int(data[base + 4])
        guard packetLength >= 2, packetLength <= maximumPacketLength,
            packetLength >= paddingLength + 1
        else {
            return .malformed
        }
        let totalLength = 4 + packetLength
        guard data.count >= totalLength else { return .incomplete }
        let payloadLength = packetLength - paddingLength - 1
        let payloadStart = base + 5
        let payload = Data(data[payloadStart..<(payloadStart + payloadLength)])
        return .packet(payload: payload, consumed: totalLength)
    }
}

// MARK: - General SSH Binary Packet Framing & Host-Key Reply Parsing (SP-13)

/// Well-known SSH transport-layer message numbers (RFC 4253, RFC 8308).
public enum SSHMessageCode {
    public static let disconnect: UInt8 = 1
    public static let ignore: UInt8 = 2
    public static let unimplemented: UInt8 = 3
    public static let debug: UInt8 = 4
    public static let serviceRequest: UInt8 = 5
    public static let serviceAccept: UInt8 = 6
    public static let extInfo: UInt8 = 7
    public static let kexInit: UInt8 = 20
    public static let newKeys: UInt8 = 21
    /// `SSH_MSG_KEXDH_INIT` / `SSH_MSG_KEX_ECDH_INIT`.
    public static let kexDHInit: UInt8 = 30
    /// `SSH_MSG_KEXDH_REPLY` / `SSH_MSG_KEX_ECDH_REPLY`.
    public static let kexDHReply: UInt8 = 31

    /// Returns `true` for transport-level informational messages that peers may
    /// legitimately emit before or between key-exchange messages
    /// (`SSH_MSG_IGNORE`, `SSH_MSG_DEBUG`, `SSH_MSG_EXT_INFO`).
    public static func isIgnorable(_ code: UInt8) -> Bool {
        code == ignore || code == debug || code == extInfo
    }
}

/// General RFC 4253 §6 SSH binary packet parser returning the leading message
/// code alongside the payload so callers can skip `SSH_MSG_IGNORE` (2),
/// `SSH_MSG_DEBUG` (4), and `SSH_MSG_EXT_INFO` (7) without assuming the first
/// packet is `SSH_MSG_KEXINIT` (20).
public enum SSHBinaryPacket {
    public enum FrameResult: Sendable, Equatable {
        /// Not enough bytes yet to complete the packet.
        case incomplete
        /// Packet length, padding length, or empty payload violates RFC 4253 framing.
        case malformed
        /// A complete binary packet. `messageCode` is `payload[0]`; `payload` is the
        /// full unpadded payload (including `messageCode`); `bytesConsumed` is the
        /// wire length (`4 + packet_length`).
        case packet(messageCode: UInt8, payload: Data, bytesConsumed: Int)
    }

    /// Frames the next SSH binary packet from `data`.
    public static func parse(
        _ data: Data,
        maximumPacketLength: Int = 35_000
    ) -> FrameResult {
        switch SSHBinaryPacketFramer.parse(data, maximumPacketLength: maximumPacketLength) {
        case .incomplete:
            return .incomplete
        case .malformed:
            return .malformed
        case let .packet(payload, consumed):
            guard let first = payload.first else { return .malformed }
            return .packet(messageCode: first, payload: payload, bytesConsumed: consumed)
        }
    }
}

/// Cleartext server host-key reply parsed from `SSH_MSG_KEXDH_REPLY` /
/// `SSH_MSG_KEX_ECDH_REPLY` (message code 31, RFC 4253 §8 / RFC 5656 §4).
///
/// Enables downstream tools to record server host-key algorithms and OpenSSH
/// SHA-256 / MD5 fingerprints during cleartext key exchange.
public struct SSHKEXDHReply: Sendable, Equatable {
    /// Raw server host key blob (`K_S`, RFC 4253 §6.6).
    public let hostKeyBlob: Data
    /// Host key algorithm identifier parsed from the start of `hostKeyBlob`
    /// (e.g. `"ssh-ed25519"`, `"rsa-sha2-512"`, `"ecdsa-sha2-nistp256"`).
    public let hostKeyAlgorithm: String
    /// OpenSSH-format SHA-256 fingerprint (`"SHA256:<base64-without-padding>"`).
    public let sha256Fingerprint: String
    /// Legacy OpenSSH colon-separated lowercase MD5 fingerprint.
    public let md5Fingerprint: String
    /// Server ephemeral DH value `f` or ECDH public key `Q_S`, if present.
    public let serverEphemeralKey: Data?
    /// Signature of exchange hash `H`, if present.
    public let signatureBlob: Data?

    /// Parses an `SSH_MSG_KEXDH_REPLY` / `SSH_MSG_KEX_ECDH_REPLY` from an
    /// unpadded SSH binary packet payload (starting with message code `31`).
    public static func parsePayload(_ payload: Data) -> SSHKEXDHReply? {
        var reader = ByteReader(payload)
        guard let code = try? reader.readUInt8(), code == SSHMessageCode.kexDHReply,
            let keyLen = try? reader.readUInt32(),
            keyLen >= 4, keyLen <= 16_384,
            let keyBytes = try? reader.readBytes(Int(keyLen))
        else { return nil }
        let hostKeyBlob = Data(keyBytes)

        // Extract the algorithm name (`string`) at the start of K_S.
        var keyReader = ByteReader(hostKeyBlob)
        guard let algLen = try? keyReader.readUInt32(),
            algLen >= 1, algLen <= 128,
            let algBytes = try? keyReader.readBytes(Int(algLen))
        else { return nil }
        let algorithm = String(decoding: algBytes, as: UTF8.self)
        guard algorithm.allSatisfy({ $0.isASCII && ($0.asciiValue ?? 0) >= 0x21 && ($0.asciiValue ?? 0) < 0x7F }) else {
            return nil
        }

        // Optional remaining fields: server ephemeral key (`mpint` or `string`) and signature (`string`).
        var ephemeral: Data?
        var signature: Data?
        if let eLen = try? reader.readUInt32(), let eBytes = try? reader.readBytes(Int(eLen)) {
            ephemeral = Data(eBytes)
            if let sLen = try? reader.readUInt32(), let sBytes = try? reader.readBytes(Int(sLen)) {
                signature = Data(sBytes)
            }
        }

        let sha256Digest = Data(SHA256.hash(data: hostKeyBlob))
        let b64 = sha256Digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
        let md5Digest = Insecure.MD5.hash(data: hostKeyBlob)
        let md5Hex = LowercaseHex.string(Array(md5Digest), separator: ":")

        return SSHKEXDHReply(
            hostKeyBlob: hostKeyBlob,
            hostKeyAlgorithm: algorithm,
            sha256Fingerprint: "SHA256:\(b64)",
            md5Fingerprint: md5Hex,
            serverEphemeralKey: ephemeral,
            signatureBlob: signature
        )
    }
}
