import Foundation

// MARK: - RDP over UDP (MS-RDPEUDP)

/// A datagram that opens an RDP connection over UDP, beside the one over TCP. What
/// follows has TLS or DTLS inside, and cannot be told from other data by itself.
public struct RDPEUDPHandshake: Sendable, Equatable {
    /// The server's answer.
    public let isAnswer: Bool
    public let sequenceNumber: UInt32
    /// The sequence number that an answer confirms.
    public let acknowledged: UInt32
    public let receiveWindow: UInt16
    /// The largest datagrams that the sender can send and receive.
    public let upstreamMTU: UInt16, downstreamMTU: UInt16
    /// Lost datagrams are not sent again, and DTLS protects the rest.
    public let isLossy: Bool
    /// 1, 2 or 0x101 for version 3. `nil` if the sender does not tell, which means 1.
    public let version: UInt16?
    /// Joins the connection to that over TCP.
    public let correlationID: Data?
    /// SHA-256 of the cookie that the server gave over TCP, from clients of version 3.
    public let cookieHash: Data?

    /// The size of datagrams that the protocol allows. The first ones are as long as the
    /// sender wants them, to try the path.
    private static let sizes = 1132...1232

    /// Reads the payload of a UDP datagram, or returns `nil` if it opens no connection.
    public init?(_ payload: Data) {
        guard Self.sizes.contains(payload.count) else { return nil }
        let head = [UInt8](payload.prefix(16))
        func number(_ place: Int) -> UInt16 { UInt16(head[place]) << 8 | UInt16(head[place + 1]) }
        let flags = number(6)
        // SYN alone, or with ACK. Neither has data, and nothing else has SYN.
        guard flags & 1 != 0, flags & 0x1A == 0 else { return nil }
        isAnswer = flags & 4 != 0
        acknowledged = UInt32(number(0)) << 16 | UInt32(number(2))
        guard isAnswer || acknowledged == .max else { return nil }
        receiveWindow = number(4)
        sequenceNumber = UInt32(number(8)) << 16 | UInt32(number(10))
        (upstreamMTU, downstreamMTU) = (number(12), number(14))
        guard Self.sizes.contains(Int(upstreamMTU)), Self.sizes.contains(Int(downstreamMTU)) else { return nil }
        isLossy = flags & 0x200 != 0
        var reader = ByteReader(payload)
        // Neither throws: every datagram is long enough.
        guard (try? reader.skip(16)) != nil else { return nil }
        let hasCorrelation = flags & 0x800 != 0
        correlationID = hasCorrelation ? try? reader.readBytes(16) : nil
        if hasCorrelation { try? reader.skip(16) }
        guard flags & 0x1000 != 0, let options = try? reader.readUInt16(), options & 1 != 0 else {
            (version, cookieHash) = (nil, nil)
            return
        }
        version = try? reader.readUInt16()
        cookieHash = version == 0x101 && !isAnswer ? try? reader.readBytes(32) : nil
    }

    /// The version that both sides use after this handshake with `answer`.
    public static func version(of request: RDPEUDPHandshake, and answer: RDPEUDPHandshake) -> Int {
        let common = min(request.version ?? 1, answer.version ?? 1)
        return common == 0x101 ? 3 : Int(common)
    }
}
