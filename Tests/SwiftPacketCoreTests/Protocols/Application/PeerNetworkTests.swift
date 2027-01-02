import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("Ident, Finger, BitTorrent and Gnutella")
struct PeerNetworkTests {
    @Test("Ident as in the examples of RFC 1413")
    func ident() {
        #expect(IdentRequest.parse("6191, 23") == IdentRequest(serverPort: 6191, clientPort: 23))
        #expect(IdentRequest.parse("6191,23")?.clientPort == 23)
        #expect(IdentRequest.parse("70000, 23") == nil)
        #expect(IdentRequest.parse("0, 23") == nil)
        #expect(IdentRequest.parse("6191") == nil)
        #expect(IdentReply.parse("6193, 23 : USERID : UNIX : stjohns")?.answer == .user("stjohns", system: "UNIX"))
        #expect(IdentReply.parse("6193,23:USERID:OTHER,US-ASCII:a:b")?.answer == .user("a:b", system: "OTHER,US-ASCII"))
        #expect(IdentReply.parse("6195, 23 : ERROR : NO-USER")?.answer == .error("NO-USER"))
        #expect(IdentReply.parse("6195, 23 : USERID : UNIX") == nil)
        #expect(IdentReply.parse("6195, 23 : HELLO : NO-USER") == nil)
    }

    @Test("Requests of Finger")
    func finger() {
        func check(_ line: String, _ verbose: Bool, _ user: String, _ hosts: [String]) {
            let request = FingerRequest(line)
            #expect(request.isVerbose == verbose && request.user == user && request.hosts == hosts, "\(line)")
        }
        check("", false, "", [])
        check("/W", true, "", [])
        check("/W alice", true, "alice", [])
        check("alice", false, "alice", [])
        check("alice@b@c", false, "alice", ["b", "c"])
        check("@host", false, "", ["host"])
        check("/Work", false, "/Work", [])
    }

    @Test("Bencoding, and what is not")
    func bencode() {
        let text = Data("d3:cow3:moo4:listli-3e0:ee!".utf8)
        let (value, count) = Bencode.parse(text)!
        #expect(count == text.count - 1)
        #expect(value["cow"]?.text == "moo")
        #expect(value["list"]?.items == [.integer(-3), .bytes(Data())])
        for end in 0..<count { #expect(Bencode.parse(text.prefix(end)) == nil) }
        #expect(Bencode.parse(Data("9999999999:a".utf8)) == nil)
        #expect(Bencode.parse(Data("i12x3e".utf8)) == nil)
        #expect(Bencode.parse(Data("di1ei2ee".utf8)) == nil)
        #expect(Bencode.parse(Data(String(repeating: "l", count: 100_000).utf8)) == nil)
    }

    private let hash = Data((1...20).map { UInt8($0) })

    @Test("The handshake and the messages of peers")
    func peers() throws {
        let bytes =
            Data([19]) + Data("BitTorrent protocol".utf8) + Data([0, 0, 0, 0, 0, 0x10, 0, 5]) + hash + Data("-qB4650-abcdefghijkl".utf8)
        let handshake = try #require(BitTorrentHandshake.parse(bytes))
        #expect(handshake.infoHash == hash)
        #expect(handshake.client == "qBittorrent 4650")
        #expect(handshake.extensions == ["extension-protocol", "fast", "dht"])
        for count in 0..<68 { #expect(BitTorrentHandshake.parse(bytes.prefix(count)) == nil) }
        #expect(BitTorrentHandshake.client(ofPeer: Data("M7-9-2--abcdefghijkl".utf8)) == nil)
        #expect(BitTorrentMessage(Data([0, 0, 0, 0]))?.name == "keep-alive")
        #expect(BitTorrentMessage(Data([0, 0, 0, 13, 6]))?.name == "request")
        #expect(BitTorrentMessage(Data([0, 0, 0, 13, 6]))?.length == 13)
        #expect(BitTorrentMessage(Data([0, 0, 0, 13])) == nil)
    }

    @Test("Requests to a tracker, and its answers")
    func tracker() throws {
        let escaped = hash.map { "%" + ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
        let request = try #require(
            BitTorrentAnnounce.parse(
                "/announce?info_hash=\(escaped)&peer_id=-TR4050-abcdefghijkl&port=51413&uploaded=1&downloaded=2&left=3&compact=1&event=started"))
        #expect(request.infoHashes == [hash])
        #expect(request.event == "started")
        #expect(request.port == 51413)
        #expect(request.left == 3)
        #expect(!request.isScrape)
        #expect(BitTorrentAnnounce.parse("/x/scrape?info_hash=\(escaped)&info_hash=\(escaped)")?.infoHashes.count == 2)
        #expect(BitTorrentAnnounce.parse("/announce?info_hash=short&peer_id=-TR4050-abcdefghijkl") == nil)
        #expect(BitTorrentAnnounce.parse("/announce?info_hash=\(escaped)") == nil)
        #expect(BitTorrentAnnounce.parse("/index.html") == nil)

        let compact = Data("d8:completei5e10:incompletei2e8:intervali1800e5:peers12:".utf8) + Data(count: 12) + Data("e".utf8)
        let reply = try #require(BitTorrentTrackerReply(compact))
        #expect(reply.complete == 5 && reply.incomplete == 2 && reply.interval == 1800 && reply.peerCount == 2)
        #expect(BitTorrentTrackerReply(Data("d14:failure reason9:not knowne".utf8))?.failure == "not known")
        #expect(BitTorrentTrackerReply(Data("d8:intervali60e5:peersld2:ip8:10.0.0.14:porti6881eeee".utf8))?.peerCount == 1)
        #expect(BitTorrentTrackerReply(Data("d5:filesd1:a0:1:b0:ee".utf8))?.torrentCount == 2)
        #expect(BitTorrentTrackerReply(Data("<html>".utf8)) == nil)
    }

    @Test("The examples of BEP 5")
    func dht() {
        let id = Data("abcdefghij0123456789".utf8)
        let query = Data("d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe".utf8)
        let message = BitTorrentDHTMessage.parse(query)
        #expect(message?.nodeID == id)
        #expect(message?.body == .query("get_peers", target: Data("mnopqrstuvwxyz123456".utf8)))
        #expect(message?.transactionID == Data("aa".utf8))
        let reply = Data("d1:rd2:id20:abcdefghij01234567895:token8:aoeusnth6:valuesl6:axje.u6:idhtnmee1:t2:aa1:y1:re".utf8)
        #expect(BitTorrentDHTMessage.parse(reply)?.body == .reply(nodes: 0, peers: 2))
        let error = Data("d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee".utf8)
        #expect(BitTorrentDHTMessage.parse(error)?.body == .error(code: 201, "A Generic Error Ocurred"))
        for count in 0..<query.count { #expect(BitTorrentDHTMessage.parse(query.prefix(count)) == nil) }
        #expect(BitTorrentDHTMessage.parse(Data("d1:xd2:id20:abcdefghij0123456789e1:t2:aa1:y1:qe".utf8)) == nil)
    }

    @Test("The handshake of Gnutella")
    func gnutellaHandshake() {
        let text = Data("GNUTELLA CONNECT/0.6\r\nUser-Agent: LimeWire/4.9\r\nX-Ultrapeer: False\r\n\r\nrest".utf8)
        guard case .handshake(let hello) = GnutellaHandshake.parse(text) else {
            Issue.record("no handshake")
            return
        }
        #expect(hello.version == "0.6")
        #expect(hello.header("user-agent") == "LimeWire/4.9")
        #expect(hello.bytesConsumed == text.count - 4)
        #expect(hello.status == nil)
        for count in 0..<hello.bytesConsumed { #expect(GnutellaHandshake.parse(text.prefix(count)) == .incomplete) }
        guard case .handshake(let refusal) = GnutellaHandshake.parse(Data("GNUTELLA/0.6 503 Shielded leaf node\r\n\r\n".utf8)),
            case .handshake(let old) = GnutellaHandshake.parse(Data("GNUTELLA CONNECT/0.4\n\n".utf8))
        else {
            Issue.record("no handshake")
            return
        }
        #expect(refusal.status == 503)
        #expect(old.version == "0.4")
        guard case .handshake(let accepted) = GnutellaHandshake.parse(Data("GNUTELLA OK\n\n".utf8)) else {
            Issue.record("no handshake")
            return
        }
        #expect(accepted.status == 200 && accepted.version == nil)
        #expect(GnutellaHandshake.parse(Data("GET / HTTP/1.1\r\n\r\n".utf8)) == .malformed)
        #expect(GnutellaHandshake.parse(Data("GNUTELLA CONNECT/0.6\r\n".utf8) + Data(repeating: 65, count: 20_000)) == .malformed)
    }

    @Test("The messages of Gnutella")
    func gnutellaMessages() {
        let id = Data((0..<16).map { UInt8($0) })
        func message(_ type: UInt8, _ payload: Data) -> Data { id + Data([type, 5, 1, UInt8(payload.count), 0, 0, 0]) + payload }
        func body(_ data: Data) -> GnutellaMessage.Body? {
            if case .message(let message) = GnutellaMessage.parse(data), message.bytesConsumed == data.count { message.body } else { nil }
        }
        let query = message(0x80, Data([0x64, 0]) + Data("free music\0".utf8))
        #expect(body(query) == .query("free music", minimumSpeed: 100))
        for count in 0..<query.count { #expect(GnutellaMessage.parse(query.prefix(count)) == .incomplete) }
        #expect(body(message(0, Data())) == .ping)
        #expect(
            body(message(1, Data([0xCA, 0x18, 10, 0, 0, 7, 3, 0, 0, 0, 0, 4, 0, 0])))
                == .pong(address: IPv4Address(rawValue: 0x0A00_0007), port: 6346, files: 3, kilobytes: 1024))
        #expect(body(message(2, Data([0xC8, 0]) + Data("Closing\0".utf8))) == .bye(code: 200, "Closing"))
        let hit =
            Data([1, 0xCA, 0x18, 10, 0, 0, 7, 1, 0, 0, 0]) + Data([9, 0, 0, 0, 0, 0, 1, 0]) + Data("song.ogg\0urn:sha1:X\0".utf8) + id
        #expect(
            body(message(0x81, hit))
                == .hits(address: IPv4Address(rawValue: 0x0A00_0007), port: 6346, [.init(name: "song.ogg", size: 65_536)]))
        #expect(GnutellaMessage.parse(message(0x81, hit.prefix(14))) == .malformed)
        #expect(GnutellaMessage.parse(id + Data([0, 1, 1, 0, 0, 0, 1])) == .malformed)
    }
}
