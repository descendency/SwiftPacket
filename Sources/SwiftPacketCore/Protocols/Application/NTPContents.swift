import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// MARK: - The reference identifier

extension NTP {
    /// The four letters with which a server of stratum 0 tells the client to change its behaviour,
    /// such as `RATE` (RFC 5905 §7.4).
    public var kissCode: String? { control == nil && privateMessage == nil && stratum == 0 ? referenceText : nil }
    /// The clock of a server of stratum 1, such as `GPS`.
    public var referenceClock: String? { stratum == 1 ? referenceText : nil }
    /// The server that a server of a higher stratum follows. An IPv6 address appears as a hash.
    public var referenceAddress: IPv4Address? {
        (2...15).contains(stratum) ? IPv4Address(rawValue: referenceID) : nil
    }

    private var referenceText: String? {
        let bytes = (0..<4).map { UInt8(truncatingIfNeeded: referenceID >> (24 - 8 * $0)) }
        let letters = bytes.prefix { $0 != 0 }
        guard !letters.isEmpty, letters.allSatisfy({ 0x20...0x7e ~= $0 }), bytes[letters.count...].allSatisfy({ $0 == 0 })
        else { return nil }
        return String(decoding: letters, as: UTF8.self)
    }
}

// MARK: - What follows the header

extension NTP {
    /// An extension field (RFC 7822).
    public struct Extension: Sendable, Hashable {
        public let type: UInt16
        /// With any padding.
        public let value: Data

        /// The name of a field of Network Time Security (RFC 8915).
        public var name: String? {
            switch type {
            case 0x0104: "Unique Identifier"
            case 0x0204: "NTS Cookie"
            case 0x0304: "NTS Cookie Placeholder"
            case 0x0404: "NTS Authenticator and Encrypted Extension Fields"
            default: nil
            }
        }
    }

    public enum Authenticator: Sendable, Hashable {
        /// The server could not check the request.
        case cryptoNAK
        /// A code over ``NTP/authenticatedBytes``. The message does not name its algorithm.
        case code(keyID: UInt32, digest: Data)
    }
    public enum AuthenticationAlgorithm: String, Sendable, Hashable, CaseIterable {
        case md5
        case sha1
        case aesCMAC = "aes-cmac"
    }

    /// The extension fields after the header of a time message.
    public var extensions: [Extension] { trailer.extensions }
    public var authenticator: Authenticator? { trailer.authenticator }
    /// What the authenticator covers.
    public var authenticatedBytes: Data { layerContents.prefix(trailer.codeOffset) }

    /// Whether `key` gives the code of this message.
    public func isAuthentic(key: Data, algorithm: AuthenticationAlgorithm) -> Bool {
        guard case .code(_, let digest)? = authenticator else { return false }
        let message = authenticatedBytes
        switch algorithm {
        case .md5: return Data(Insecure.MD5.hash(data: key + message)) == digest
        case .sha1: return Data(Insecure.SHA1.hash(data: key + message)) == digest
        case .aesCMAC: return AESBlockCipher(key).map { Data($0.authenticationCode(message)) == digest } == true
        }
    }

    private var trailer: (extensions: [Extension], authenticator: Authenticator?, codeOffset: Int) {
        let bytes = layerContents
        var reader = ByteReader(bytes)
        var fields: [Extension] = []
        func code() -> Authenticator? {
            guard let number = try? reader.readUInt32() else { return nil }
            return reader.isAtEnd ? .cryptoNAK : .code(keyID: number, digest: reader.readRemaining())
        }
        if let control {
            // The code of a control message starts at a multiple of eight bytes.
            let end = (12 + control.data.count + 7) / 8 * 8
            guard [20, 24].contains(bytes.count - end), (try? reader.skip(end)) != nil else {
                return ([], nil, bytes.count)
            }
            return ([], code(), end)
        }
        guard privateMessage == nil, (try? reader.skip(48)) != nil else { return ([], nil, bytes.count) }
        // A code is shorter than the last extension field may be.
        while reader.remaining >= 28 {
            var next = reader
            guard let type = try? next.readUInt16(), let length = try? next.readUInt16(), length >= 16, length % 4 == 0,
                let value = try? next.readBytes(Int(length) - 4)
            else { break }
            fields.append(Extension(type: type, value: value))
            reader = next
        }
        let end = reader.bytesRead
        return ([4, 12, 20, 24].contains(reader.remaining) ? (fields, code(), end) : (fields, nil, bytes.count))
    }

    /// The extension fields inside the encryption of Network Time Security, or `nil` if there are
    /// none or `key` does not open them.
    ///
    /// The client and the server use different keys, for AES-SIV-CMAC.
    public func encryptedExtensions(key: Data) -> [Extension]? {
        guard control == nil, privateMessage == nil else { return nil }
        var offset = 48
        for field in extensions {
            if field.type == 0x0404 {
                var reader = ByteReader(field.value)
                guard let nonceLength = try? reader.readUInt16(), let length = try? reader.readUInt16(),
                    let nonce = try? reader.readBytes(Int(nonceLength)),
                    (try? reader.skip((4 - Int(nonceLength) % 4) % 4)) != nil,
                    let sealed = try? reader.readBytes(Int(length)),
                    let text = AESBlockCipher.openSIV(
                        sealed, key: key, authenticating: [layerContents.prefix(offset), nonce])
                else { return nil }
                var inner = ByteReader(Data(text))
                var fields: [Extension] = []
                while let type = try? inner.readUInt16(), let length = try? inner.readUInt16(), length >= 4,
                    let value = try? inner.readBytes(Int(length) - 4) {
                    fields.append(Extension(type: type, value: value))
                }
                return fields
            }
            offset += 4 + field.value.count
        }
        return nil
    }
}

// MARK: - Control and private messages

extension NTP.Control {
    /// The name of the operation in RFC 9327 without its `CTL_OP_`, such as `READVAR`.
    public var operationName: String? {
        [
            1: "READSTAT", 2: "READVAR", 3: "WRITEVAR", 4: "READCLOCK", 5: "WRITECLOCK", 6: "SETTRAP",
            7: "ASYNCMSG", 8: "CONFIGURE", 9: "SAVECONFIG", 10: "READMRU", 11: "READORDLIST", 12: "REQNONCE",
            31: "UNSETTRAP",
        ][opcode]
    }

    public enum Failure: UInt8, Sendable, Hashable {
        case unspecified = 0
        case authentication, format, opcode, association, variable, value, prohibited
    }
    /// Why the server refused.
    public var failure: Failure? { isError ? Failure(rawValue: UInt8(status >> 8)) ?? .unspecified : nil }

    public struct Association: Sendable, Hashable {
        public let id: UInt16
        public let status: UInt16
    }
    /// The associations in the answer to ``operationName`` `READSTAT` for the whole server.
    public var associations: [Association] {
        guard opcode == 1, isResponse, !isError, associationID == 0 else { return [] }
        var reader = ByteReader(data)
        var result: [Association] = []
        while let id = try? reader.readUInt16(), let status = try? reader.readUInt16() {
            result.append(Association(id: id, status: status))
        }
        return result
    }

    /// The names and values in the data, in order. Quotation marks around a value are removed.
    ///
    /// Join the ``data`` of all fragments first if ``hasMore`` is set.
    public var variables: [(name: String, value: String?)] { Self.variables(data) }

    public static func variables(_ data: Data) -> [(name: String, value: String?)] {
        guard data.allSatisfy({ 0x20...0x7e ~= $0 || $0 == 9 || $0 == 10 || $0 == 13 }) else { return [] }
        var (parts, isQuoted) = ([""], false)
        for character in String(decoding: data, as: UTF8.self) {
            if character == "\"" { isQuoted.toggle() }
            if character == ",", !isQuoted { parts.append("") } else { parts[parts.count - 1].append(character) }
        }
        return parts.compactMap { part in
            let pair = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard let name = pair.first, !name.isEmpty else { return nil }
            var value = pair.count > 1 ? pair[1] : nil
            if let text = value, text.count > 1, text.hasPrefix("\""), text.hasSuffix("\"") {
                value = String(text.dropFirst().dropLast())
            }
            return (name, value)
        }
    }
}

extension NTP.Private {
    /// The name of the request in the reference implementation without its `REQ_`.
    public var requestName: String? {
        [
            0: "PEER_LIST", 1: "PEER_LIST_SUM", 2: "PEER_INFO", 3: "PEER_STATS", 4: "SYS_INFO", 5: "SYS_STATS",
            6: "IO_STATS", 7: "MEM_STATS", 8: "LOOP_INFO", 9: "TIMER_STATS", 10: "CONFIG", 11: "UNCONFIG",
            20: "MON_GETLIST", 42: "MON_GETLIST_1", 43: "HOSTNAME_ASSOCID",
        ][requestCode]
    }

    /// An address in a list that an answer brings.
    public struct Host: Sendable, Hashable {
        public let address: IPv4Address
        public let port: UInt16
        public let mode: UInt8
        /// Packets from this address, in a list of recent clients.
        public let count: UInt32?
    }
    /// The entries of a peer list or of a list of recent clients. IPv4 only.
    public var hosts: [Host] {
        guard isResponse, errorCode == 0, itemSize > 0 else { return [] }
        var reader = ByteReader(data)
        return (0..<itemCount).compactMap { _ in
            guard let item = try? reader.readBytes(Int(itemSize)) else { return nil }
            var reader = ByteReader(item)
            do {
                if requestCode == 0 {
                    let address = try reader.readIPv4Address()
                    return Host(address: address, port: try reader.readUInt16(), mode: try reader.readUInt8(), count: nil)
                }
                guard requestCode == 42 else { return nil }
                try reader.skip(12)
                let count = try reader.readUInt32()
                let address = try reader.readIPv4Address()
                try reader.skip(8)
                return Host(address: address, port: try reader.readUInt16(), mode: try reader.readUInt8(), count: count)
            } catch { return nil }
        }
    }
}
