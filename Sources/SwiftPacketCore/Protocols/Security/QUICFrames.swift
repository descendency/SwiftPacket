import Foundation

extension ByteReader {
    /// A variable-length integer (RFC 9000 section 16).
    mutating func readQUICInteger() throws -> UInt64 {
        let first = try readUInt8()
        var value = UInt64(first & 0x3F)
        for byte in try readBytes(1 << (first >> 6) - 1) { value = value << 8 | UInt64(byte) }
        return value
    }

    /// Bytes after a variable-length integer that counts them.
    mutating func readQUICBytes() throws -> Data {
        let count = try readQUICInteger()
        guard count <= UInt64(remaining) else {
            throw DecodingError.insufficientBytes(needed: Int(clamping: count), available: remaining)
        }
        return try readBytes(Int(count))
    }
}

/// An error code of the transport (RFC 9000 section 20.1).
public struct QUICTransportError: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }

    private static let names = [
        "NO_ERROR", "INTERNAL_ERROR", "CONNECTION_REFUSED", "FLOW_CONTROL_ERROR", "STREAM_LIMIT_ERROR",
        "STREAM_STATE_ERROR", "FINAL_SIZE_ERROR", "FRAME_ENCODING_ERROR", "TRANSPORT_PARAMETER_ERROR",
        "CONNECTION_ID_LIMIT_ERROR", "PROTOCOL_VIOLATION", "INVALID_TOKEN", "APPLICATION_ERROR",
        "CRYPTO_BUFFER_EXCEEDED", "KEY_UPDATE_ERROR", "AEAD_LIMIT_REACHED", "NO_VIABLE_PATH",
    ]
    /// The alert of a failed TLS handshake.
    public var alert: TLSAlert? {
        0x100...0x1FF ~= rawValue ? TLSAlert(level: 2, descriptionCode: UInt8(rawValue - 0x100)) : nil
    }
    public var description: String {
        if rawValue < Self.names.count { return Self.names[Int(rawValue)] }
        if alert != nil { return "CRYPTO_ERROR" }
        return rawValue == 0x11 ? "VERSION_NEGOTIATION_ERROR" : "0x" + String(rawValue, radix: 16)
    }
}

/// What an ACK frame confirms.
public struct QUICAcknowledgment: Sendable, Equatable {
    /// How many packets of each kind arrived, for congestion marks of IP.
    public struct CongestionCounts: Sendable, Equatable {
        public let ect0, ect1, congestionExperienced: UInt64
    }
    /// The delay as sent. The sender's `ack_delay_exponent` scales it to microseconds.
    public let delay: UInt64
    /// Packet numbers, with the largest range first.
    public let ranges: [ClosedRange<UInt64>]
    public let congestion: CongestionCounts?
    public var largest: UInt64 { ranges[0].upperBound }
}

/// A frame of QUIC (RFC 9000 section 19, and RFC 9221).
public enum QUICFrame: Sendable, Equatable {
    case padding(count: Int)
    case ping
    case acknowledgment(QUICAcknowledgment)
    case resetStream(streamID: UInt64, error: UInt64, finalSize: UInt64)
    case stopSending(streamID: UInt64, error: UInt64)
    case crypto(offset: UInt64, Data)
    case newToken(Data)
    case stream(streamID: UInt64, offset: UInt64, Data, isFinal: Bool)
    case maxData(UInt64)
    case maxStreamData(streamID: UInt64, UInt64)
    case maxStreams(UInt64, isBidirectional: Bool)
    case dataBlocked(limit: UInt64)
    case streamDataBlocked(streamID: UInt64, limit: UInt64)
    case streamsBlocked(limit: UInt64, isBidirectional: Bool)
    case newConnectionID(sequence: UInt64, retirePriorTo: UInt64, connectionID: Data, resetToken: Data)
    case retireConnectionID(sequence: UInt64)
    case pathChallenge(Data)
    case pathResponse(Data)
    /// The transport closes. The type is the one of the frame at fault, or zero.
    case connectionClose(QUICTransportError, frameType: UInt64, reason: String)
    /// The application closes. ``HTTP3ErrorCode`` has the names for HTTP/3.
    case applicationClose(error: UInt64, reason: String)
    case handshakeDone
    case datagram(Data)

    /// Reads the frames of an opened packet. A receiver cannot skip a type that it does not know,
    /// so `unread` holds the bytes from the first such or broken frame.
    public static func parseAll(_ payload: Data) -> (frames: [QUICFrame], unread: Data) {
        var reader = ByteReader(payload)
        var frames = [QUICFrame]()
        while reader.remaining > 0 {
            let start = payload.endIndex - reader.remaining
            guard let frame = try? parse(&reader) else { return (frames, payload[start...]) }
            frames.append(frame)
        }
        return (frames, Data())
    }

    private static func parse(_ reader: inout ByteReader) throws -> QUICFrame {
        let type = try reader.readQUICInteger()
        switch type {
        case 0x00:
            var count = 1
            while reader.remaining > 0, try reader.peekUInt8() == 0 {
                try reader.skip(1)
                count += 1
            }
            return .padding(count: count)
        case 0x01: return .ping
        case 0x02, 0x03: return .acknowledgment(try acknowledgment(&reader, hasCongestion: type == 3))
        case 0x04:
            return .resetStream(
                streamID: try reader.readQUICInteger(), error: try reader.readQUICInteger(),
                finalSize: try reader.readQUICInteger())
        case 0x05: return .stopSending(streamID: try reader.readQUICInteger(), error: try reader.readQUICInteger())
        case 0x06: return .crypto(offset: try reader.readQUICInteger(), try reader.readQUICBytes())
        case 0x07: return .newToken(try reader.readQUICBytes())
        case 0x08...0x0F:
            let stream = try reader.readQUICInteger()
            let offset = type & 4 != 0 ? try reader.readQUICInteger() : 0
            let data = type & 2 != 0 ? try reader.readQUICBytes() : reader.readRemaining()
            return .stream(streamID: stream, offset: offset, data, isFinal: type & 1 != 0)
        case 0x10: return .maxData(try reader.readQUICInteger())
        case 0x11: return .maxStreamData(streamID: try reader.readQUICInteger(), try reader.readQUICInteger())
        case 0x12, 0x13: return .maxStreams(try reader.readQUICInteger(), isBidirectional: type == 0x12)
        case 0x14: return .dataBlocked(limit: try reader.readQUICInteger())
        case 0x15:
            return .streamDataBlocked(streamID: try reader.readQUICInteger(), limit: try reader.readQUICInteger())
        case 0x16, 0x17: return .streamsBlocked(limit: try reader.readQUICInteger(), isBidirectional: type == 0x16)
        case 0x18:
            let (sequence, prior) = (try reader.readQUICInteger(), try reader.readQUICInteger())
            let length = Int(try reader.readUInt8())
            guard 1...20 ~= length else { throw DecodingError.malformed("QUIC connection ID length") }
            return .newConnectionID(
                sequence: sequence, retirePriorTo: prior, connectionID: try reader.readBytes(length),
                resetToken: try reader.readBytes(16))
        case 0x19: return .retireConnectionID(sequence: try reader.readQUICInteger())
        case 0x1A: return .pathChallenge(try reader.readBytes(8))
        case 0x1B: return .pathResponse(try reader.readBytes(8))
        case 0x1C:
            return .connectionClose(
                QUICTransportError(rawValue: try reader.readQUICInteger()), frameType: try reader.readQUICInteger(),
                reason: String(decoding: try reader.readQUICBytes(), as: UTF8.self))
        case 0x1D:
            return .applicationClose(
                error: try reader.readQUICInteger(),
                reason: String(decoding: try reader.readQUICBytes(), as: UTF8.self))
        case 0x1E: return .handshakeDone
        case 0x30: return .datagram(reader.readRemaining())
        case 0x31: return .datagram(try reader.readQUICBytes())
        default: throw DecodingError.malformed("QUIC frame type \(type)")
        }
    }

    private static func acknowledgment(_ reader: inout ByteReader, hasCongestion: Bool) throws -> QUICAcknowledgment {
        func below(_ value: UInt64, _ distance: UInt64) throws -> UInt64 {
            guard distance <= value else { throw DecodingError.malformed("QUIC ACK range below zero") }
            return value - distance
        }
        var largest = try reader.readQUICInteger()
        let delay = try reader.readQUICInteger()
        let count = try reader.readQUICInteger()
        guard count <= UInt64(reader.remaining) else { throw DecodingError.malformed("QUIC ACK range count") }
        var smallest = try below(largest, try reader.readQUICInteger())
        var ranges = [smallest...largest]
        for _ in 0..<count {
            // Each gap counts one less than the packets that are missing.
            largest = try below(smallest, try reader.readQUICInteger() + 2)
            smallest = try below(largest, try reader.readQUICInteger())
            ranges.append(smallest...largest)
        }
        var congestion: QUICAcknowledgment.CongestionCounts?
        if hasCongestion {
            congestion = .init(
                ect0: try reader.readQUICInteger(), ect1: try reader.readQUICInteger(),
                congestionExperienced: try reader.readQUICInteger())
        }
        return QUICAcknowledgment(delay: delay, ranges: ranges, congestion: congestion)
    }
}

/// Puts the bytes of one stream in order.
public struct QUICStreamBuffer: Sendable {
    /// How many bytes have come out in order.
    public private(set) var offset: UInt64 = 0
    /// The length of the whole stream, once known.
    public private(set) var finalSize: UInt64?
    private var waiting: [(offset: UInt64, data: Data)] = []
    private var waitingCount = 0
    private let maximumGap: Int

    /// - Parameter maximumGap: Data further ahead than this is dropped, and so is data beyond this
    ///   amount in all that waits for earlier bytes.
    public init(maximumGap: Int = 16 << 20) { self.maximumGap = maximumGap }

    public var isComplete: Bool { finalSize == offset }

    /// Adds data and returns what is now ready.
    public mutating func add(_ data: Data, at start: UInt64, isFinal: Bool = false) -> Data {
        let (end, overflow) = start.addingReportingOverflow(UInt64(data.count))
        guard !overflow, end <= offset + UInt64(maximumGap) else { return Data() }
        if isFinal, finalSize == nil { finalSize = end }
        guard end > offset else { return Data() }
        if start > offset {
            guard waitingCount + data.count <= maximumGap else { return Data() }
            waitingCount += data.count
            let place = waiting.firstIndex { $0.offset > start } ?? waiting.count
            waiting.insert((start, Data(data)), at: place)
            return Data()
        }
        var ready = Data(data.dropFirst(Int(offset - start)))
        offset = end
        while let next = waiting.first, next.offset <= offset {
            waiting.removeFirst()
            waitingCount -= next.data.count
            let nextEnd = next.offset + UInt64(next.data.count)
            if nextEnd <= offset { continue }
            ready += next.data.dropFirst(Int(offset - next.offset))
            offset = nextEnd
        }
        return ready
    }
}
