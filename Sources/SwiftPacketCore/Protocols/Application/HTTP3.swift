import Foundation

/// An error code of HTTP/3 (RFC 9114 section 8.1), QPACK (RFC 9204 section 6) or its datagrams.
public struct HTTP3ErrorCode: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }

    private static let names = [
        "H3_NO_ERROR", "H3_GENERAL_PROTOCOL_ERROR", "H3_INTERNAL_ERROR", "H3_STREAM_CREATION_ERROR",
        "H3_CLOSED_CRITICAL_STREAM", "H3_FRAME_UNEXPECTED", "H3_FRAME_ERROR", "H3_EXCESSIVE_LOAD", "H3_ID_ERROR",
        "H3_SETTINGS_ERROR", "H3_MISSING_SETTINGS", "H3_REQUEST_REJECTED", "H3_REQUEST_CANCELLED",
        "H3_REQUEST_INCOMPLETE", "H3_MESSAGE_ERROR", "H3_CONNECT_ERROR", "H3_VERSION_FALLBACK",
    ]
    /// The registered name, or nil. Receivers treat other codes like H3_NO_ERROR.
    public var name: String? {
        switch rawValue {
        case 0x33: "H3_DATAGRAM_ERROR"
        case 0x100...0x110: Self.names[Int(rawValue - 0x100)]
        case 0x200: "QPACK_DECOMPRESSION_FAILED"
        case 0x201: "QPACK_ENCODER_STREAM_ERROR"
        case 0x202: "QPACK_DECODER_STREAM_ERROR"
        default: nil
        }
    }
    public var description: String { name ?? "0x" + String(rawValue, radix: 16) }
}

/// One entry of the SETTINGS frame.
public struct HTTP3Setting: Sendable, Hashable {
    public let identifier: UInt64
    public let value: UInt64

    /// The registered name, or nil. Senders add random ones that receivers must ignore.
    public var name: String? {
        switch identifier {
        case 0x01: "QPACK_MAX_TABLE_CAPACITY"
        case 0x06: "MAX_FIELD_SECTION_SIZE"
        case 0x07: "QPACK_BLOCKED_STREAMS"
        case 0x08: "ENABLE_CONNECT_PROTOCOL"
        case 0x33: "H3_DATAGRAM"
        default: nil
        }
    }
}

/// What a stream carries (RFC 9114 section 6).
public enum HTTP3StreamKind: Sendable, Hashable {
    /// A request of the client with its answer.
    case request
    case control
    case push(id: UInt64)
    case qpackEncoder
    case qpackDecoder
    case other(type: UInt64)
}

/// A frame of HTTP/3, except for DATA.
public enum HTTP3Frame: Sendable, Equatable {
    case headers(QPACKSection)
    case cancelPush(id: UInt64)
    case settings([HTTP3Setting])
    case pushPromise(id: UInt64, QPACKSection)
    /// From a server, the first request that it will not answer. From a client, a push.
    case goAway(id: UInt64)
    case maxPushID(UInt64)
    case priorityUpdate(id: UInt64, isPush: Bool, value: String)
    /// A type without a definition here. Receivers ignore those.
    case other(type: UInt64, Data)
}

/// A datagram of one request (RFC 9297), from a DATAGRAM frame of QUIC.
public struct HTTP3Datagram: Sendable, Equatable {
    public let streamID: UInt64
    /// For CONNECT-UDP, a context number and then the packet. Context zero holds whole packets (RFC 9298).
    public let payload: Data

    public static func parse(_ bytes: Data) throws -> HTTP3Datagram {
        var reader = ByteReader(bytes)
        let quarter = try reader.readQUICInteger()
        guard quarter < 1 << 60 else { throw DecodingError.malformed("HTTP/3 datagram stream") }
        return HTTP3Datagram(streamID: quarter * 4, payload: reader.readRemaining())
    }

    /// The packet inside a CONNECT-UDP datagram, or nil for another context.
    public var proxiedPacket: Data? { payload.first == 0 ? payload.dropFirst() : nil }
}

/// Follows the streams of an HTTP/3 connection in both directions, with their header compression.
///
/// Give it what ``QUICPacket/streams`` holds.
public struct HTTP3Connection: Sendable {
    public struct Event: Sendable, Equatable {
        public enum Content: Sendable, Equatable {
            /// The first bytes of a stream tell what it carries.
            case opened(HTTP3StreamKind)
            case frame(HTTP3Frame)
            /// Part of the body, in order. A DATA frame may arrive in several parts.
            case data(Data)
            case encoder(QPACKEncoderInstruction)
            case decoder(QPACKDecoderInstruction)
            /// The stream ends in this direction.
            case ended
        }
        public let streamID: UInt64
        public let fromServer: Bool
        public let content: Content
    }

    private struct Key: Hashable { let id: UInt64, side: Int }
    private struct Stream: Sendable {
        var kind: HTTP3StreamKind?
        var buffer = Data()
        /// What is left of an open DATA frame.
        var dataLeft: UInt64 = 0
        var isFinal = false
        var isBlocked = false
        /// The rest breaks the format and cannot be read.
        var isBroken = false
    }
    private var streams: [Key: Stream] = [:]
    /// The table that reads what each side sends, the client first.
    private var tables = [QPACKDecoder(), QPACKDecoder()]
    private let maximumFrameSize: Int

    /// - Parameter maximumFrameSize: The largest frame, other than DATA, to collect.
    public init(maximumFrameSize: Int = 1 << 20) { self.maximumFrameSize = maximumFrameSize }

    /// Streams that cannot be read any further, because something in them breaks the format.
    public var brokenStreams: [UInt64] { Set(streams.filter { $0.value.isBroken }.map { $0.key.id }).sorted() }

    /// Adds the next bytes of one side of a stream.
    public mutating func receive(
        _ bytes: Data, streamID: UInt64, fromServer: Bool, isFinal: Bool = false
    ) -> [Event] {
        let key = Key(id: streamID, side: fromServer ? 1 : 0)
        var stream = streams[key] ?? Stream()
        guard !stream.isBroken else { return [] }
        if streamID & 2 == 0 { stream.kind = .request }
        stream.buffer.append(bytes)
        if isFinal { stream.isFinal = true }
        streams[key] = stream
        var events = [Event]()
        read(key, &events)
        // New entries may be what other streams wait for.
        if streams[key]?.kind == .qpackEncoder {
            for waiting in streams.keys.filter({ $0.side == key.side && streams[$0]!.isBlocked }).sorted(by: { $0.id < $1.id }) {
                read(waiting, &events)
            }
        }
        return events
    }

    private mutating func read(_ key: Key, _ events: inout [Event]) {
        var stream = streams[key]!
        stream.isBlocked = false
        func add(_ content: Event.Content) {
            events.append(Event(streamID: key.id, fromServer: key.side == 1, content: content))
        }
        do {
            while try step(&stream, key.side, add) {}
            if stream.isFinal, !stream.isBlocked {
                stream.isFinal = false
                add(.ended)
                if !stream.buffer.isEmpty || stream.dataLeft > 0 { throw DecodingError.malformed("HTTP/3 stream ends inside a frame") }
            }
            if !stream.isBlocked, stream.buffer.count > maximumFrameSize { throw DecodingError.malformed("HTTP/3 frame is too large") }
        } catch {
            stream.isBroken = true
        }
        // A slice would keep all earlier bytes alive.
        stream.buffer = stream.isBroken ? Data() : Data(stream.buffer)
        streams[key] = stream
    }

    /// Reads one thing from the start of the buffer. Returns false if there is no more for now.
    private mutating func step(_ stream: inout Stream, _ side: Int, _ add: (Event.Content) -> Void) throws -> Bool {
        guard !stream.buffer.isEmpty else { return false }
        var reader = ByteReader(stream.buffer)
        guard let kind = stream.kind else {
            guard let type = try? reader.readQUICInteger() else { return false }
            let kind: HTTP3StreamKind
            switch type {
            case 0: kind = .control
            case 1:
                guard let id = try? reader.readQUICInteger() else { return false }
                kind = .push(id: id)
            case 2: kind = .qpackEncoder
            case 3: kind = .qpackDecoder
            default: kind = .other(type: type)
            }
            stream.kind = kind
            stream.buffer = reader.readRemaining()
            add(.opened(kind))
            return true
        }
        switch kind {
        case .qpackEncoder:
            let (list, count) = try tables[side].receiveInstructions(stream.buffer)
            stream.buffer = stream.buffer.dropFirst(count)
            for item in list { add(.encoder(item)) }
            return false
        case .qpackDecoder:
            let (list, count) = try QPACKDecoderInstruction.parse(stream.buffer)
            stream.buffer = stream.buffer.dropFirst(count)
            for item in list { add(.decoder(item)) }
            return false
        case .other:
            add(.data(stream.buffer))
            stream.buffer = Data()
            return false
        case .request, .control, .push: break
        }
        if stream.dataLeft > 0 {
            let part = stream.buffer.prefix(Int(clamping: stream.dataLeft))
            stream.dataLeft -= UInt64(part.count)
            stream.buffer = stream.buffer.dropFirst(part.count)
            add(.data(part))
            return true
        }
        guard let type = try? reader.readQUICInteger(), let length = try? reader.readQUICInteger() else { return false }
        if type == 0 {
            guard kind != .control else { throw DecodingError.malformed("HTTP/3 DATA on the control stream") }
            stream.dataLeft = length
            stream.buffer = reader.readRemaining()
            return true
        }
        guard length <= UInt64(maximumFrameSize) else { throw DecodingError.malformed("HTTP/3 frame is too large") }
        guard let body = try? reader.readBytes(Int(length)) else { return false }
        guard let frame = try parse(type, body, side) else {
            stream.isBlocked = true
            return false
        }
        stream.buffer = reader.readRemaining()
        add(.frame(frame))
        return true
    }

    /// Returns nil if the frame needs table entries that have not arrived yet.
    private mutating func parse(_ type: UInt64, _ body: Data, _ side: Int) throws -> HTTP3Frame? {
        var reader = ByteReader(body)
        func number() throws -> UInt64 {
            let value = try reader.readQUICInteger()
            guard reader.remaining == 0 else { throw DecodingError.malformed("HTTP/3 frame of type \(type)") }
            return value
        }
        switch type {
        case 0x01:
            guard case .section(let section) = try tables[side].decode(body) else { return nil }
            return .headers(section)
        case 0x03: return .cancelPush(id: try number())
        case 0x04:
            var settings = [HTTP3Setting]()
            while reader.remaining > 0 {
                settings.append(HTTP3Setting(identifier: try reader.readQUICInteger(), value: try reader.readQUICInteger()))
            }
            // This side decides how large the table of the other encoder may be.
            if let size = settings.first(where: { $0.identifier == 1 })?.value {
                tables[1 - side].maximumCapacity = Int(clamping: min(size, 1 << 30))
            }
            return .settings(settings)
        case 0x05:
            let id = try reader.readQUICInteger()
            guard case .section(let section) = try tables[side].decode(reader.readRemaining()) else { return nil }
            return .pushPromise(id: id, section)
        case 0x07: return .goAway(id: try number())
        case 0x0D: return .maxPushID(try number())
        case 0xF0700, 0xF0701:
            let id = try reader.readQUICInteger()
            return .priorityUpdate(
                id: id, isPush: type == 0xF0701, value: String(decoding: reader.readRemaining(), as: UTF8.self))
        default: return .other(type: type, body)
        }
    }
}
