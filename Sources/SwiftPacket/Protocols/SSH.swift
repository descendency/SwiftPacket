import Foundation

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

    /// Parses an SSH banner from `data`, skipping up to 32 RFC 4253 §4.2
    /// pre-banner lines before the `SSH-…` identification line (within the
    /// first 4,096 bytes). Accepts LF or CRLF line endings.
    public static func parse(_ data: Data) -> SSHIdentification? {
        let limit = min(data.count, 4096)
        let base = data.startIndex
        var offset = 0
        var linesScanned = 0

        while offset < limit, linesScanned < 32 {
            // Find next LF within the remaining window (each banner line ≤ 255 bytes).
            let lineMax = min(limit, offset + 255)
            var lfOffset: Int?
            for idx in offset..<lineMax {
                if data[base + idx] == 0x0A {
                    lfOffset = idx
                    break
                }
            }
            guard let lf = lfOffset else { return nil }
            let end = (lf > offset && data[base + lf - 1] == 0x0D) ? (lf - 1) : lf
            let line = String(decoding: data[(base + offset)..<(base + end)], as: UTF8.self)
            let nextOffset = lf + 1
            linesScanned += 1

            if line.hasPrefix("SSH-") {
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

            // RFC 4253 §4.2: pre-banner lines must be printable text (not binary).
            for idx in offset..<end {
                let byte = data[base + idx]
                if byte == 0 || (byte < 0x20 && byte != 0x09) || byte >= 0x7F {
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
        var reader = ByteReader(payload)
        guard let messageCode = try? reader.readUInt8(), messageCode == 20,  // SSH_MSG_KEXINIT
            let cookie = try? reader.readBytes(16)
        else { return nil }

        func nameList() -> [String]? {
            guard let length = try? reader.readUInt32(),
                let bytes = try? reader.readBytes(Int(length))
            else { return nil }
            let text = String(decoding: bytes, as: UTF8.self)
            return text.isEmpty ? [] : text.split(separator: ",").map(String.init)
        }

        guard let kex = nameList(), let hostKey = nameList(),
            let encC2S = nameList(), let encS2C = nameList(),
            let macC2S = nameList(), let macS2C = nameList(),
            let compC2S = nameList(), let compS2C = nameList(),
            let langC2S = nameList(), let langS2C = nameList()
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
