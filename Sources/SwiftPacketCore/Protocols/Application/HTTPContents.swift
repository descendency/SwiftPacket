import Foundation

/// A cookie that a server sets (RFC 6265 §4.1).
public struct HTTPSetCookie: Sendable, Hashable {
    public let name: String
    public let value: String
    /// Such as `path`, in lower case. Flags have an empty value.
    public let attributes: [String: String]
    public var path: String? { attributes["path"] }
    public var domain: String? { attributes["domain"] }
    /// The life in seconds. The cookie ends at once if it is zero or less.
    public var maximumAge: Int? { attributes["max-age"].flatMap { Int($0) } }
    /// Whether the cookie travels only inside TLS.
    public var isSecure: Bool { attributes["secure"] != nil }
    /// Whether scripts cannot read the cookie.
    public var isHTTPOnly: Bool { attributes["httponly"] != nil }
    /// `Strict`, `Lax` or `None`.
    public var sameSite: String? { attributes["samesite"] }

    public init?(_ text: String) {
        let parts = text.split(separator: ";", omittingEmptySubsequences: false)
        guard let (name, value) = Self.pair(parts[0]) else { return nil }
        (self.name, self.value) = (name, value)
        attributes = parts.dropFirst().reduce(into: [:]) {
            if let (name, value) = Self.pair($1) { $0[name.lowercased()] = value } else {
                let name = $1.trimmingCharacters(in: .whitespaces).lowercased()
                if !name.isEmpty { $0[name] = "" }
            }
        }
    }

    static func pair(_ text: Substring) -> (String, String)? {
        guard let equals = text.firstIndex(of: "=") else { return nil }
        let name = text[..<equals].trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : (name, MIMEValue.unquoted(text[text.index(after: equals)...].trimmingCharacters(in: .whitespaces)))
    }
}

/// A part of a resource that a client asks for (RFC 9110 §14.1.2).
public enum HTTPByteRange: Sendable, Hashable {
    case range(ClosedRange<UInt64>)
    /// All bytes from this one.
    case from(UInt64)
    /// The last bytes.
    case last(UInt64)

    /// Reads the value of a Range field. Returns nil for other units than bytes.
    public static func parse(_ text: String) -> [HTTPByteRange]? {
        let halves = text.split(separator: "=", maxSplits: 1)
        guard halves.count == 2, halves[0].trimmingCharacters(in: .whitespaces).lowercased() == "bytes" else { return nil }
        var result = [HTTPByteRange]()
        for item in halves[1].split(separator: ",") {
            let ends = item.trimmingCharacters(in: .whitespaces).split(separator: "-", omittingEmptySubsequences: false)
            guard ends.count == 2 else { return nil }
            switch (UInt64(ends[0]), UInt64(ends[1])) {
            case (let first?, let last?):
                guard first <= last else { return nil }
                result.append(.range(first...last))
            case (let first?, nil) where ends[1].isEmpty: result.append(.from(first))
            case (nil, let count?) where ends[0].isEmpty: result.append(.last(count))
            default: return nil
            }
        }
        return result.isEmpty ? nil : result
    }
}

/// Which part of a resource a body holds (RFC 9110 §14.4).
public struct HTTPContentRange: Sendable, Hashable {
    /// Nil if the server could not give the range that the client asked for.
    public let range: ClosedRange<UInt64>?
    /// The size of the whole resource, if the server knows it.
    public let size: UInt64?

    public init?(_ text: String) {
        let words = text.split(separator: " ")
        guard words.count == 2, words[0].lowercased() == "bytes" else { return nil }
        let halves = words[1].split(separator: "/", omittingEmptySubsequences: false)
        guard halves.count == 2 else { return nil }
        size = UInt64(halves[1])
        if halves[0] == "*" { range = nil; return }
        let ends = halves[0].split(separator: "-").compactMap { UInt64($0) }
        guard ends.count == 2, ends[0] <= ends[1] else { return nil }
        range = ends[0]...ends[1]
    }
}

/// One choice in a field such as Accept, with its weight (RFC 9110 §12.4.2).
public struct HTTPPreference: Sendable, Hashable {
    public let value: String
    /// From 0 to 1000.
    public let weight: Int

    /// Reads all choices, with the best first.
    public static func parseList(_ text: String) -> [HTTPPreference] {
        MIMEValue.split(text, at: ",").compactMap { item -> HTTPPreference? in
            let value = MIMEValue(item)
            guard !value.value.isEmpty else { return nil }
            let weight = value["q"].flatMap { Double($0) }.map { $0.isFinite ? Int((min(max($0, 0), 1) * 1000).rounded()) : 0 }
            return HTTPPreference(value: value.value, weight: weight ?? 1000)
        }.enumerated().sorted { ($1.element.weight, $0.offset) < ($0.element.weight, $1.offset) }.map(\.element)
    }
}

/// One event of a stream that a server sends to a page (WHATWG HTML §9.2).
public struct ServerSentEvent: Sendable, Hashable {
    /// `message` if the server gives no name.
    public let name: String
    public let data: String
    public let id: String?
    public let retryMilliseconds: Int?

    /// Reads all complete events. The rest of the bytes may belong to the next one.
    public static func parse(_ bytes: Data) -> (events: [ServerSentEvent], bytesConsumed: Int) {
        var (events, consumed) = ([ServerSentEvent](), 0)
        var (name, data, id, retry): (String?, [String], String?, Int?) = (nil, [], nil, nil)
        var (offset, isFirst) = (bytes.startIndex, true)
        while let feed = bytes[offset...].firstIndex(where: { $0 == 0x0A || $0 == 0x0D }) {
            var next = feed + 1
            if bytes[feed] == 0x0D {
                // A line feed that belongs to this line may still be missing.
                guard next < bytes.endIndex else { break }
                if bytes[next] == 0x0A { next += 1 }
            }
            var line = String(decoding: bytes[offset..<feed], as: UTF8.self)
            if isFirst, line.hasPrefix("\u{FEFF}") { line.removeFirst() }
            isFirst = false
            offset = next
            if line.isEmpty {
                if !data.isEmpty {
                    events.append(ServerSentEvent(
                        name: name ?? "message", data: data.joined(separator: "\n"), id: id, retryMilliseconds: retry))
                }
                (name, data, id, retry) = (nil, [], nil, nil)
                consumed = offset - bytes.startIndex
                continue
            }
            let halves = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            var value = halves.count > 1 ? halves[1] : ""
            if value.first == " " { value.removeFirst() }
            switch halves[0] {
            case "event": name = String(value)
            case "data": data.append(String(value))
            case "id": id = String(value)
            case "retry": retry = Int(value)
            default: break
            }
        }
        return (events, consumed)
    }
}

/// The fields of a form.
public struct HTTPForm: Sendable, Equatable {
    public struct Field: Sendable, Equatable {
        public let name: String
        public let value: Data
        public let fileName: String?
        public let contentType: String?
        public var text: String { String(decoding: value, as: UTF8.self) }
    }
    public let fields: [Field]
    public subscript(name: String) -> Field? { fields.first { $0.name == name } }

    /// Reads `name=value&name=value`, as in a query or a body (WHATWG URL §5).
    public init(urlEncoded text: String) {
        fields = text.split(separator: "&").map { item in
            let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            return Field(
                name: String(decoding: MIMEValue.percentDecoded(pair[0], plusIsSpace: true), as: UTF8.self),
                value: pair.count > 1 ? MIMEValue.percentDecoded(pair[1], plusIsSpace: true) : Data(), fileName: nil, contentType: nil)
        }
    }

    /// Reads the parts of a `multipart/form-data` body (RFC 7578).
    public init(_ entity: MIMEEntity) {
        fields = entity.parts.compactMap { part in
            guard let name = part.disposition?["name"] else { return nil }
            return Field(
                name: name, value: part.body, fileName: part.disposition?["filename"], contentType: part.header("Content-Type"))
        }
    }
}

extension HTTPMessage {
    /// The cookies of a request.
    public var cookies: [(name: String, value: String)] {
        headers(named: "Cookie").flatMap { $0.split(separator: ";") }.compactMap(HTTPSetCookie.pair)
    }
    public var setCookies: [HTTPSetCookie] { headers(named: "Set-Cookie").compactMap(HTTPSetCookie.init) }
    /// The credentials for the server, or for a proxy.
    public var credentials: [HTTPAuthentication] {
        (headers(named: "Authorization") + headers(named: "Proxy-Authorization")).compactMap(HTTPAuthentication.init)
    }
    /// What the server or a proxy asks for.
    public var challenges: [HTTPAuthentication] {
        (headers(named: "WWW-Authenticate") + headers(named: "Proxy-Authenticate")).flatMap(HTTPAuthentication.parseList)
    }
    public var ranges: [HTTPByteRange]? { header("Range").flatMap(HTTPByteRange.parse) }
    public var contentRange: HTTPContentRange? { header("Content-Range").flatMap(HTTPContentRange.init) }
    public var contentType: MIMEValue? { header("Content-Type").map(MIMEValue.init) }
    /// The choices in a field such as Accept or Accept-Language, with the best first.
    public func preferences(_ name: String) -> [HTTPPreference] {
        headers(named: name).isEmpty ? [] : HTTPPreference.parseList(headers(named: name).joined(separator: ","))
    }
    /// The tags of a field such as ETag or If-None-Match, with the mark of weak ones (RFC 9110 §8.8.3).
    public func entityTags(_ name: String) -> [String] {
        headers(named: name).flatMap { MIMEValue.split($0, at: ",") }.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    /// The compressions of the body, in the order in which the server applied them.
    public var contentCodings: [String] {
        headers(named: "Content-Encoding").flatMap { $0.split(separator: ",") }.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    }
    /// Takes gzip and deflate off a body. Returns nil for other codings, such as `br` and `zstd`, and
    /// for damaged data.
    public func decodedBody(_ body: Data, maximumLength: Int = 16 << 20) -> Data? {
        contentCodings.reversed().reduce(body) { data, coding in
            guard let data else { return nil }
            switch coding {
            case "identity": return data
            case "gzip", "x-gzip": return Inflate.expand(data, .gzip, maximumLength: maximumLength)
            // The name means zlib, but some servers send only what is inside.
            case "deflate":
                return Inflate.expand(data, .zlib, maximumLength: maximumLength)
                    ?? Inflate.expand(data, .raw, maximumLength: maximumLength)
            default: return nil
            }
        }
    }
    /// The body with its parts, for a `multipart` type.
    public func entity(body: Data) -> MIMEEntity { MIMEEntity(headers: headers, body: body) }
    /// The form in a body of either type.
    public func form(body: Data) -> HTTPForm? {
        switch contentType?.value {
        case "application/x-www-form-urlencoded": return HTTPForm(urlEncoded: String(decoding: body, as: UTF8.self))
        case "multipart/form-data": return HTTPForm(entity(body: body))
        default: return nil
        }
    }
}
