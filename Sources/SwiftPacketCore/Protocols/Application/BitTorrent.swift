import Foundation

// MARK: - Bencoding (BEP 3)

/// A value in the encoding that BitTorrent uses for everything but the messages of peers.
public indirect enum Bencode: Sendable, Hashable {
    case integer(Int64)
    case bytes(Data)
    case list([Bencode])
    case dictionary([String: Bencode])

    private static let maximumDepth = 16

    /// Reads the value at the start of `data`, and how many bytes it has.
    public static func parse(_ data: Data) -> (value: Bencode, bytesConsumed: Int)? {
        var place = data.startIndex
        guard let value = read(data, &place, 0) else { return nil }
        return (value, place - data.startIndex)
    }

    private static func read(_ data: Data, _ place: inout Int, _ depth: Int) -> Bencode? {
        guard place < data.endIndex, depth < maximumDepth else { return nil }
        switch data[place] {
        case 0x69:  // i
            guard let end = data[place...].prefix(24).firstIndex(of: 0x65),
                let number = Int64(String(decoding: data[(place + 1)..<end], as: UTF8.self))
            else { return nil }
            place = end + 1
            return .integer(number)
        case 0x6C:  // l
            place += 1
            var list: [Bencode] = []
            while place < data.endIndex, data[place] != 0x65 {
                guard let value = read(data, &place, depth + 1) else { return nil }
                list.append(value)
            }
            return close(data, &place) ? .list(list) : nil
        case 0x64:  // d
            place += 1
            var values: [String: Bencode] = [:]
            while place < data.endIndex, data[place] != 0x65 {
                guard let key = readBytes(data, &place), let value = read(data, &place, depth + 1) else { return nil }
                values[String(decoding: key, as: UTF8.self)] = value
            }
            return close(data, &place) ? .dictionary(values) : nil
        default: return readBytes(data, &place).map { .bytes($0) }
        }
    }

    private static func close(_ data: Data, _ place: inout Int) -> Bool {
        guard place < data.endIndex else { return false }
        place += 1
        return true
    }

    private static func readBytes(_ data: Data, _ place: inout Int) -> Data? {
        let digits = data[place...].prefix(10).prefix { (0x30...0x39).contains($0) }
        guard !digits.isEmpty, digits.endIndex < data.endIndex, data[digits.endIndex] == 0x3A else { return nil }
        let count = digits.reduce(0) { $0 * 10 + Int($1 - 0x30) }
        let start = digits.endIndex + 1
        guard count <= data.endIndex - start else { return nil }
        place = start + count
        return Data(data[start..<place])
    }

    public subscript(_ key: String) -> Bencode? { if case .dictionary(let values) = self { values[key] } else { nil } }
    public var data: Data? { if case .bytes(let data) = self { data } else { nil } }
    public var text: String? { data.map { String(decoding: $0, as: UTF8.self) } }
    public var number: Int64? { if case .integer(let number) = self { number } else { nil } }
    public var items: [Bencode]? { if case .list(let items) = self { items } else { nil } }
}

// MARK: - Peers (BEP 3, 6, 10)

/// What each peer says first.
public struct BitTorrentHandshake: Sendable, Hashable {
    public static let size = 68
    private static let start = Data([19]) + Data("BitTorrent protocol".utf8)

    /// The hash that names the torrent.
    public let infoHash: Data
    public let peerID: Data
    /// Bits for what a peer can do.
    public let reserved: Data

    public static func looksLikeHandshake(_ data: Data) -> Bool { data.starts(with: start) }

    /// Nil if bytes are missing, or if they are something else.
    public static func parse(_ data: Data) -> BitTorrentHandshake? {
        guard data.count >= size, data.starts(with: start) else { return nil }
        let rest = data.dropFirst(20)
        return BitTorrentHandshake(
            infoHash: Data(rest.dropFirst(8).prefix(20)), peerID: Data(rest.dropFirst(28).prefix(20)), reserved: Data(rest.prefix(8)))
    }

    public var extensions: [String] {
        let bytes = [UInt8](reserved)
        return [(bytes[5] & 0x10, "extension-protocol"), (bytes[7] & 0x04, "fast"), (bytes[7] & 0x01, "dht")].filter { $0.0 != 0 }.map(\.1)
    }
    public var client: String? { Self.client(ofPeer: peerID) }

    /// The program that a peer uses, by its ID such as `-TR4050-`.
    public static func client(ofPeer id: Data) -> String? {
        let bytes = [UInt8](id.prefix(8))
        guard bytes.count == 8, bytes[0] == 0x2D, bytes[7] == 0x2D, bytes.allSatisfy({ (0x21...0x7E).contains($0) }) else { return nil }
        let code = String(decoding: bytes[1...2], as: UTF8.self)
        return "\(clients[code] ?? code) \(String(decoding: bytes[3...6], as: UTF8.self))"
    }
    private static let clients = [
        "AZ": "Vuze", "BC": "BitComet", "BI": "BiglyBT", "BT": "BitTorrent", "DE": "Deluge", "KT": "KTorrent", "LT": "libtorrent",
        "TR": "Transmission", "TX": "Tixati", "UM": "uTorrent Mac", "UT": "uTorrent", "UW": "uTorrent Web", "WW": "WebTorrent",
        "lt": "libTorrent", "qB": "qBittorrent",
    ]
}

/// The start of a message between peers. The length counts everything behind itself.
public struct BitTorrentMessage: Sendable, Hashable {
    /// Nil for a message that only keeps the connection open.
    public let type: UInt8?
    public let length: Int
    /// No message is longer than a bit field or a block with its place.
    public static let maximumLength = 1 << 21

    /// Nil if bytes are missing.
    public init?(_ data: Data) {
        guard data.count >= 4 else { return nil }
        length = data.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        guard length > 0 else {
            type = nil
            return
        }
        guard data.count >= 5 else { return nil }
        type = data[data.startIndex + 4]
    }

    public var name: String {
        guard let type else { return "keep-alive" }
        return Self.names[type] ?? "type-\(type)"
    }
    private static let names: [UInt8: String] = [
        0: "choke", 1: "unchoke", 2: "interested", 3: "not-interested", 4: "have", 5: "bitfield", 6: "request", 7: "piece",
        8: "cancel", 9: "port", 13: "suggest", 14: "have-all", 15: "have-none", 16: "reject", 17: "allowed-fast", 20: "extended",
        21: "hash-request", 22: "hashes", 23: "hash-reject",
    ]
}

// MARK: - Trackers (BEP 3, 7, 23, 48)

/// What a client tells a tracker in the query of a URL.
public struct BitTorrentAnnounce: Sendable, Hashable {
    /// Whether the client only asks for numbers.
    public let isScrape: Bool
    public let infoHashes: [Data]
    public let peerID: Data?
    public let port: UInt16?
    public let event: String?
    public let uploaded, downloaded, left: UInt64?

    /// Nil for a URL that is for something else.
    public static func parse(_ target: String) -> BitTorrentAnnounce? {
        guard let mark = target.firstIndex(of: "?") else { return nil }
        let path = target[..<mark]
        guard path.hasSuffix("/announce") || path.hasSuffix("/scrape") || path.hasSuffix(".php") else { return nil }
        var hashes: [Data] = []
        var values: [String: Data] = [:]
        for part in target[target.index(after: mark)...].split(separator: "&").prefix(256) {
            let pair = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2 else { continue }
            let value = bytes(pair[1])
            if pair[0] == "info_hash" { hashes.append(value) } else { values[String(pair[0])] = value }
        }
        func text(_ name: String) -> String? { values[name].map { String(decoding: $0, as: UTF8.self) } }
        let isScrape = path.hasSuffix("/scrape")
        guard !hashes.isEmpty, hashes.allSatisfy({ $0.count == 20 }), isScrape || values["peer_id"]?.count == 20 else { return nil }
        return BitTorrentAnnounce(
            isScrape: isScrape, infoHashes: hashes, peerID: values["peer_id"], port: text("port").flatMap { UInt16($0) },
            event: text("event").flatMap { $0.isEmpty ? nil : $0 }, uploaded: text("uploaded").flatMap { UInt64($0) },
            downloaded: text("downloaded").flatMap { UInt64($0) }, left: text("left").flatMap { UInt64($0) })
    }

    private static func bytes(_ text: Substring) -> Data {
        var (out, rest) = (Data(), Array(text.utf8)[...])
        while let byte = rest.popFirst() {
            if byte == 0x25, rest.count >= 2, let value = UInt8(String(decoding: rest.prefix(2), as: UTF8.self), radix: 16) {
                out.append(value)
                rest = rest.dropFirst(2)
            } else {
                out.append(byte)
            }
        }
        return out
    }
}

/// The answer of a tracker.
public struct BitTorrentTrackerReply: Sendable, Hashable {
    public let failure: String?
    public let warning: String?
    /// Seconds until the client may ask again.
    public let interval: Int64?
    /// Peers with the whole torrent, and those without.
    public let complete, incomplete: Int64?
    public let peerCount: Int
    /// How many torrents the numbers of a scrape are about.
    public let torrentCount: Int

    public init?(_ body: Data) {
        guard let (value, _) = Bencode.parse(body), case .dictionary = value else { return nil }
        failure = value["failure reason"]?.text
        warning = value["warning message"]?.text
        interval = value["interval"]?.number
        complete = value["complete"]?.number
        incomplete = value["incomplete"]?.number
        let (peers, peers6) = (value["peers"], value["peers6"])
        peerCount = (peers?.items?.count ?? (peers?.data?.count ?? 0) / 6) + (peers6?.data?.count ?? 0) / 18
        if case .dictionary(let files)? = value["files"] { torrentCount = files.count } else { torrentCount = 0 }
        guard failure != nil || interval != nil || peers != nil || value["files"] != nil else { return nil }
    }
}

// MARK: - Distributed hash table (BEP 5)

/// A message between nodes that look for peers without a tracker.
public struct BitTorrentDHTMessage: Sendable, Hashable {
    public enum Body: Sendable, Hashable {
        /// `ping`, `find_node`, `get_peers` or `announce_peer`, and the node or torrent that it is about.
        case query(String, target: Data?)
        case reply(nodes: Int, peers: Int)
        case error(code: Int64, String)
    }
    public let transactionID: Data
    public let nodeID: Data?
    public let body: Body

    public static func looksLikeDHT(_ data: Data) -> Bool {
        guard data.count >= 20, data.count <= 65_507, data.first == 0x64, data.last == 0x65 else { return false }
        // The first key in order is `a`, `e`, `ip` or `r`.
        let second = data[data.startIndex + 1], third = data[data.startIndex + 2], fourth = data[data.startIndex + 3]
        return third == 0x3A && (second == 0x31 && [0x61, 0x65, 0x72].contains(fourth) || second == 0x32 && fourth == 0x69)
    }

    public static func parse(_ data: Data) -> BitTorrentDHTMessage? {
        guard looksLikeDHT(data), let (value, count) = Bencode.parse(data), count == data.count,
            let id = value["t"]?.data, !id.isEmpty, id.count <= 20, let kind = value["y"]?.text
        else { return nil }
        switch kind {
        case "q":
            guard let name = value["q"]?.text, let arguments = value["a"] else { return nil }
            return BitTorrentDHTMessage(
                transactionID: id, nodeID: arguments["id"]?.data,
                body: .query(name, target: arguments["info_hash"]?.data ?? arguments["target"]?.data))
        case "r":
            guard let results = value["r"] else { return nil }
            let nodes = (results["nodes"]?.data?.count ?? 0) / 26 + (results["nodes6"]?.data?.count ?? 0) / 38
            return BitTorrentDHTMessage(
                transactionID: id, nodeID: results["id"]?.data, body: .reply(nodes: nodes, peers: results["values"]?.items?.count ?? 0))
        case "e":
            guard let items = value["e"]?.items, items.count >= 2, let code = items[0].number, let text = items[1].text else { return nil }
            return BitTorrentDHTMessage(transactionID: id, nodeID: nil, body: .error(code: code, text))
        default: return nil
        }
    }
}
