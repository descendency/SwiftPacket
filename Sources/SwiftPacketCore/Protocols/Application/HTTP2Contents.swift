import Foundation

/// An error code of HTTP/2 (RFC 9113 section 7).
public struct HTTP2ErrorCode: RawRepresentable, Sendable, Hashable, CustomStringConvertible {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    private static let names = [
        "NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED",
        "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM",
        "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED",
    ]
    public var description: String {
        rawValue < Self.names.count ? Self.names[Int(rawValue)] : String(format: "0x%08x", rawValue)
    }
}

/// One entry of a SETTINGS frame.
public struct HTTP2Setting: Sendable, Hashable {
    public let identifier: UInt16
    public let value: UInt32

    public init(identifier: UInt16, value: UInt32) {
        self.identifier = identifier
        self.value = value
    }

    /// The registered name, or nil.
    public var name: String? {
        switch identifier {
        case 1: "HEADER_TABLE_SIZE"
        case 2: "ENABLE_PUSH"
        case 3: "MAX_CONCURRENT_STREAMS"
        case 4: "INITIAL_WINDOW_SIZE"
        case 5: "MAX_FRAME_SIZE"
        case 6: "MAX_HEADER_LIST_SIZE"
        case 8: "ENABLE_CONNECT_PROTOCOL"
        case 9: "NO_RFC7540_PRIORITIES"
        case 16: "TLS_RENEG_PERMITTED"
        default: nil
        }
    }
}

/// The place of a stream in the tree of RFC 7540 section 5.3.
public struct HTTP2StreamPriority: Sendable, Hashable {
    public let dependency: UInt32
    public let isExclusive: Bool
    /// From 1 to 256.
    public let weight: Int

    public init(dependency: UInt32, isExclusive: Bool, weight: Int) {
        self.dependency = dependency
        self.isExclusive = isExclusive
        self.weight = weight
    }

    init(from reader: inout ByteReader) throws {
        let word = try reader.readUInt32()
        self.init(
            dependency: word & 0x7FFF_FFFF, isExclusive: word >> 31 == 1, weight: Int(try reader.readUInt8()) + 1)
    }
}

/// The typed body of an HTTP/2 frame. Header blocks need the state of the connection, so they stay
/// as bytes here. ``HTTP2Connection`` reads them.
public enum HTTP2FrameContents: Sendable, Equatable {
    case data(Data)
    case headers(fragment: Data, priority: HTTP2StreamPriority?)
    case priority(HTTP2StreamPriority)
    case resetStream(HTTP2ErrorCode)
    case settings([HTTP2Setting])
    case settingsAcknowledgment
    case pushPromise(streamID: UInt32, fragment: Data)
    case ping(Data, isAcknowledgment: Bool)
    case goAway(lastStreamID: UInt32, error: HTTP2ErrorCode, debugData: Data)
    case windowUpdate(increment: UInt32)
    case continuation(fragment: Data)
    case alternativeService(origin: String, value: String)
    case origins([String])
    case priorityUpdate(streamID: UInt32, value: String)
    /// A type without a definition here. Receivers ignore those.
    case other(type: UInt8, Data)
}

extension HTTP2Frame {
    /// How many bytes of padding the frame carries, with the byte that counts them.
    public var paddingLength: Int {
        guard header.flags.contains(.padded), [.data, .headers, .pushPromise].contains(header.type),
            let count = payload.first
        else { return 0 }
        return Int(count) + 1
    }

    /// Reads the body of the frame. Throws if the body does not fit its type.
    public func contents() throws -> HTTP2FrameContents {
        var body = payload
        if paddingLength > 0 {
            guard paddingLength <= payload.count else {
                throw DecodingError.invalidValue(field: "http2.padLength", value: UInt64(paddingLength - 1))
            }
            body = payload.dropFirst().dropLast(paddingLength - 1)
        }
        var reader = ByteReader(body)
        func requireLength(_ count: Int) throws {
            guard body.count == count else {
                throw DecodingError.malformed("HTTP/2 frame of type \(header.type.rawValue) has \(body.count) bytes")
            }
        }
        switch header.type {
        case .data: return .data(body)
        case .headers:
            let priority = header.flags.contains(.priority) ? try HTTP2StreamPriority(from: &reader) : nil
            return .headers(fragment: reader.readRemaining(), priority: priority)
        case .priority:
            try requireLength(5)
            return .priority(try HTTP2StreamPriority(from: &reader))
        case .rstStream:
            try requireLength(4)
            return .resetStream(HTTP2ErrorCode(rawValue: try reader.readUInt32()))
        case .settings:
            if header.flags.contains(.ack) {
                try requireLength(0)
                return .settingsAcknowledgment
            }
            var settings = [HTTP2Setting]()
            while reader.remaining > 0 {
                settings.append(HTTP2Setting(identifier: try reader.readUInt16(), value: try reader.readUInt32()))
            }
            return .settings(settings)
        case .pushPromise:
            let stream = try reader.readUInt32() & 0x7FFF_FFFF
            return .pushPromise(streamID: stream, fragment: reader.readRemaining())
        case .ping:
            try requireLength(8)
            return .ping(body, isAcknowledgment: header.flags.contains(.ack))
        case .goAway:
            let stream = try reader.readUInt32() & 0x7FFF_FFFF
            let error = HTTP2ErrorCode(rawValue: try reader.readUInt32())
            return .goAway(lastStreamID: stream, error: error, debugData: reader.readRemaining())
        case .windowUpdate:
            try requireLength(4)
            return .windowUpdate(increment: try reader.readUInt32() & 0x7FFF_FFFF)
        case .continuation: return .continuation(fragment: body)
        case .alternativeService:
            let origin = try reader.readBytes(Int(try reader.readUInt16()))
            return .alternativeService(origin: Self.text(origin), value: Self.text(reader.readRemaining()))
        case .origin:
            var origins = [String]()
            while reader.remaining > 0 {
                origins.append(Self.text(try reader.readBytes(Int(try reader.readUInt16()))))
            }
            return .origins(origins)
        case .priorityUpdate:
            let stream = try reader.readUInt32() & 0x7FFF_FFFF
            return .priorityUpdate(streamID: stream, value: Self.text(reader.readRemaining()))
        default: return .other(type: header.type.rawValue, body)
        }
    }

    private static func text(_ bytes: Data) -> String { String(decoding: bytes, as: UTF8.self) }
}

/// Follows both sides of an HTTP/2 connection: frames, header compression and flow control.
///
/// Give it the bytes of each side in the order in which they arrived. A TLS connection must be
/// opened first, for example with ``TLSSessionDecryptor``.
public struct HTTP2Connection: Sendable {
    /// One frame, with its headers once their block is complete.
    public struct Event: Sendable, Equatable {
        public let fromServer: Bool
        public let frame: HTTP2Frame
        public let contents: HTTP2FrameContents
        /// The fields of the block that this frame completes.
        public let block: HPACKBlock?
        /// The stream that the server promises with this block.
        public let promisedStreamID: UInt32?
        /// Whether this frame completes a block that ends its stream, or is DATA that does.
        public let endsStream: Bool
        public var streamID: UInt32 { frame.header.streamID }
    }

    private struct Side: Sendable {
        var buffer = Data()
        var table = HPACKDynamicTable()
        var openBlock: (stream: UInt32, promised: UInt32?, ends: Bool, bytes: Data)?
        var maximumFrameSize = HTTP2.defaultMaxFrameSize
        /// What the side may still send on the connection, and the change on each stream.
        var window = 65_535
        var initialWindow = 65_535
        var streams: [UInt32: Int] = [:]
        var isBroken = false
    }
    /// The client first.
    private var sides = [Side(), Side()]
    private var needsPreface = true
    private let maximumBlockSize: Int

    /// - Parameter maximumBlockSize: The largest header block to collect.
    public init(maximumBlockSize: Int = 1 << 20) { self.maximumBlockSize = maximumBlockSize }

    /// How many bytes one side may still send on the whole connection.
    public func connectionWindow(fromServer: Bool) -> Int { sides[fromServer ? 1 : 0].window }
    /// How many bytes one side may still send on a stream.
    public func streamWindow(_ stream: UInt32, fromServer: Bool) -> Int {
        let side = sides[fromServer ? 1 : 0]
        return side.initialWindow + side.streams[stream, default: 0]
    }

    /// Adds bytes of one side and returns the frames that they complete. After an error, the rest
    /// of that side cannot be read, and later bytes give nothing.
    public mutating func receive(_ bytes: Data, fromServer: Bool) throws -> [Event] {
        let side = fromServer ? 1 : 0
        guard !sides[side].isBroken else { return [] }
        sides[side].buffer.append(bytes)
        var rest = sides[side].buffer
        defer { sides[side].buffer = Data(rest) }
        if side == 0, needsPreface {
            guard rest.count >= HTTP2.connectionPreface.count else {
                guard HTTP2.connectionPreface.starts(with: rest) else { return try fail(side, "preface") }
                return []
            }
            guard HTTP2Framer.looksLikeHTTP2Preface(rest) else { return try fail(side, "preface") }
            rest = rest.dropFirst(HTTP2.connectionPreface.count)
            needsPreface = false
        }
        var events = [Event]()
        while true {
            // A peer may only send larger frames after both sides have seen the setting.
            switch HTTP2Framer.parseFrame(rest, maximumFrameSize: sides[side].maximumFrameSize) {
            case .incomplete: return events
            case .malformed: return try fail(side, "frame")
            case .frame(let frame, let count):
                rest = rest.dropFirst(count)
                do {
                    events.append(try read(frame, side))
                } catch {
                    sides[side].isBroken = true
                    throw error
                }
            }
        }
    }

    private mutating func fail(_ side: Int, _ what: String) throws -> [Event] {
        sides[side].isBroken = true
        throw DecodingError.malformed("HTTP/2 \(what)")
    }

    private mutating func read(_ frame: HTTP2Frame, _ side: Int) throws -> Event {
        let contents = try frame.contents()
        let stream = frame.header.streamID
        let other = 1 - side
        if let open = sides[side].openBlock, frame.header.type != .continuation || open.stream != stream {
            throw DecodingError.malformed("HTTP/2 frame inside a header block")
        }
        var ends = false
        var fragment: Data?
        switch contents {
        case .data:
            sides[side].window -= frame.payload.count
            sides[side].streams[stream, default: 0] -= frame.payload.count
            ends = frame.header.flags.contains(.endStream)
        case .headers(let bytes, _):
            sides[side].openBlock = (stream, nil, frame.header.flags.contains(.endStream), Data())
            fragment = bytes
        case .pushPromise(let promised, let bytes):
            sides[side].openBlock = (stream, promised, false, Data())
            fragment = bytes
        case .continuation(let bytes):
            guard sides[side].openBlock != nil else {
                throw DecodingError.malformed("HTTP/2 CONTINUATION without a header block")
            }
            fragment = bytes
        case .resetStream:
            sides[0].streams[stream] = nil
            sides[1].streams[stream] = nil
        case .windowUpdate(let increment):
            if stream == 0 {
                sides[other].window += Int(increment)
            } else {
                sides[other].streams[stream, default: 0] += Int(increment)
            }
        case .settings(let settings):
            for setting in settings {
                let value = Int(setting.value)
                switch setting.identifier {
                // The encoder may use the old size until it has seen the setting.
                case 1: sides[other].table.protocolMaxSize = max(sides[other].table.protocolMaxSize, value)
                case 4: sides[other].initialWindow = value
                case 5: sides[other].maximumFrameSize = max(sides[other].maximumFrameSize, value)
                default: break
                }
            }
        default: break
        }
        var block: HPACKBlock?
        var promised: UInt32?
        if let fragment, var open = sides[side].openBlock {
            sides[side].openBlock = nil
            open.bytes.append(fragment)
            guard open.bytes.count <= maximumBlockSize else {
                throw DecodingError.malformed("HTTP/2 header block is too large")
            }
            if frame.header.flags.contains(.endHeaders) {
                block = try HPACKDecoder.decodeBlock(open.bytes, dynamicTable: &sides[side].table)
                promised = open.promised
                ends = open.ends
            } else {
                sides[side].openBlock = open
            }
        }
        if ends { sides[side].streams[stream] = nil }
        return Event(
            fromServer: side == 1, frame: frame, contents: contents, block: block, promisedStreamID: promised,
            endsStream: ends)
    }
}
