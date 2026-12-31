import Foundation

/// A description of the media in a call (SDP, RFC 8866).
public struct SessionDescription: Sendable, Hashable {
    public struct Attribute: Sendable, Hashable {
        public let name: String
        /// Nil for a flag.
        public let value: String?
    }
    public struct Origin: Sendable, Hashable {
        public let username: String
        public let sessionID: String
        /// Grows with each change of the description.
        public let version: UInt64?
        public let address: String
    }
    public enum Direction: String, Sendable { case sendReceive = "sendrecv", sendOnly = "sendonly", receiveOnly = "recvonly", inactive }

    /// A format of RTP (`a=rtpmap` and `a=fmtp`).
    public struct Format: Sendable, Hashable {
        public let payloadType: UInt8
        /// Such as `PCMU`.
        public let encoding: String
        public let clockRate: Int?
        public let channels: Int?
        public let parameters: String?
    }
    /// A key for SRTP (RFC 4568).
    public struct Crypto: Sendable, Hashable {
        public let tag: Int
        /// Such as `AES_CM_128_HMAC_SHA1_80`.
        public let suite: String
        /// The master key with its salt.
        public let key: Data
    }
    /// An address at which a side may be reached (RFC 8839).
    public struct Candidate: Sendable, Hashable {
        public let foundation: String
        public let component: Int
        public let transport: String
        public let priority: UInt32
        public let address: String
        public let port: UInt16
        /// `host`, `srflx`, `prflx` or `relay`.
        public let kind: String
    }

    public struct Media: Sendable, Hashable {
        /// Such as `audio`.
        public let kind: String
        /// Zero if the side does not want this stream.
        public let port: UInt16
        /// Such as `RTP/AVP`.
        public let transport: String
        public let formatNames: [String]
        /// The address of this stream, or that of the session.
        public internal(set) var address: String?
        public internal(set) var attributes: [Attribute]
        /// The attributes of the session, which count where the stream has none.
        fileprivate var sessionAttributes: [Attribute] = []

        public var isRejected: Bool { port == 0 }
        private func own(_ name: String) -> [String] { attributes.filter { $0.name == name }.compactMap(\.value) }
        private func value(_ name: String) -> String? {
            own(name).first ?? sessionAttributes.first { $0.name == name }?.value
        }
        public var direction: Direction {
            for list in [attributes, sessionAttributes] {
                for item in list where item.value == nil { if let direction = Direction(rawValue: item.name) { return direction } }
            }
            return .sendReceive
        }
        public var formats: [Format] {
            own("rtpmap").compactMap { text in
                let words = text.split(separator: " ", maxSplits: 1)
                guard words.count == 2, let type = UInt8(words[0]) else { return nil }
                let parts = words[1].split(separator: "/").map(String.init)
                let parameters = own("fmtp").first { $0.hasPrefix("\(type) ") }.map { String($0.drop { $0 != " " }.dropFirst()) }
                return Format(
                    payloadType: type, encoding: parts.first ?? "", clockRate: parts.count > 1 ? Int(parts[1]) : nil,
                    channels: parts.count > 2 ? Int(parts[2]) : nil, parameters: parameters)
            }
        }
        public var cryptos: [Crypto] {
            own("crypto").compactMap { text in
                let words = text.split(separator: " ")
                guard words.count >= 3, let tag = Int(words[0]), words[2].hasPrefix("inline:") else { return nil }
                let key = words[2].dropFirst(7).prefix { $0 != "|" }
                return Crypto(tag: tag, suite: String(words[1]), key: MIMEText.base64(Data(key.utf8)))
            }
        }
        public var candidates: [Candidate] {
            own("candidate").compactMap { text in
                let words = text.split(separator: " ").map(String.init)
                guard words.count >= 8, let component = Int(words[1]), let priority = UInt32(words[3]), let port = UInt16(words[5]),
                    words[6] == "typ"
                else { return nil }
                return Candidate(
                    foundation: words[0], component: component, transport: words[2].uppercased(), priority: priority,
                    address: words[4], port: port, kind: words[7])
            }
        }
        /// The name and the password for connectivity checks.
        public var iceCredentials: (username: String, password: String)? {
            guard let name = value("ice-ufrag"), let password = value("ice-pwd") else { return nil }
            return (name, password)
        }
        /// The hash of the certificate for DTLS (RFC 8122).
        public var fingerprint: (algorithm: String, bytes: Data)? {
            guard let words = value("fingerprint")?.split(separator: " "), words.count == 2 else { return nil }
            return (words[0].lowercased(), Data(words[1].split(separator: ":").compactMap { UInt8($0, radix: 16) }))
        }
        /// Who starts DTLS: `actpass`, `active` or `passive`.
        public var setup: String? { value("setup") }
        /// Whether the keys of a call travel as events in the media stream (RFC 4733).
        public var hasTelephoneEvents: Bool { formats.contains { $0.encoding.lowercased() == "telephone-event" } }
    }

    public let origin: Origin?
    public let name: String?
    public let address: String?
    public let attributes: [Attribute]
    public let media: [Media]

    public static func parse(_ data: Data) throws -> SessionDescription {
        var (origin, name, address): (Origin?, String?, String?) = (nil, nil, nil)
        var (attributes, media) = ([Attribute](), [Media]())
        var isFirst = true
        for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
            guard line.dropFirst().first == "=" else { throw DecodingError.malformed("A line of SDP has no equals sign") }
            let value = String(line.dropFirst(2))
            if isFirst, line.first != "v" { throw DecodingError.malformed("SDP starts with its version") }
            isFirst = false
            let words = value.split(separator: " ").map(String.init)
            switch line.first {
            case "v":
                guard value == "0" else { throw DecodingError.malformed("Unknown version of SDP") }
            case "o":
                guard words.count == 6 else { throw DecodingError.malformed("An SDP origin has six parts") }
                origin = Origin(username: words[0], sessionID: words[1], version: UInt64(words[2]), address: words[5])
            case "s": name = value
            case "c":
                // A multicast address may have a lifetime behind it.
                let found = words.count == 3 ? String(words[2].prefix { $0 != "/" }) : nil
                if media.isEmpty { address = found } else { media[media.count - 1].address = found }
            case "a":
                let halves = value.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                let item = Attribute(name: halves[0], value: halves.count > 1 ? halves[1] : nil)
                if media.isEmpty { attributes.append(item) } else { media[media.count - 1].attributes.append(item) }
            case "m":
                guard words.count >= 4, let port = UInt16(words[1].prefix { $0 != "/" }) else {
                    throw DecodingError.malformed("An SDP stream needs a kind, a port, a transport and a format")
                }
                media.append(Media(
                    kind: words[0], port: port, transport: words[2], formatNames: Array(words[3...]), address: address, attributes: []))
            default: break
            }
        }
        if isFirst { throw DecodingError.malformed("Empty SDP") }
        for index in media.indices { media[index].sessionAttributes = attributes }
        return SessionDescription(origin: origin, name: name, address: address, attributes: attributes, media: media)
    }
}
