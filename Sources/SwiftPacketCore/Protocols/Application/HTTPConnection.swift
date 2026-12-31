import Foundation

/// Follows both sides of an HTTP/1 connection: messages with their bodies, WebSocket frames, and the
/// bytes of a tunnel.
public struct HTTPConnection: Sendable {
    public struct Event: Sendable {
        public enum Content: Sendable {
            /// The head of a message. `framing` tells how its body ends, given the request.
            case head(HTTPMessage, framing: HTTPBodyFraming)
            /// A part of the body, without the marks of the chunked coding.
            case data(Data)
            /// The start of a chunk that has an extension (RFC 9112 §7.1.1).
            case chunkExtension(String)
            /// The end of a message, with the fields after a chunked body.
            case end(trailers: [HTTPHeader])
            case webSocket(WebSocketFrame)
            /// What follows a CONNECT request or a switch to another protocol.
            case tunnel(Data)
            /// The bytes are not HTTP. The connection reads no more of this side.
            case unreadable
        }
        public let fromServer: Bool
        /// Counts the requests of the connection from zero. A response has the number of its request.
        public let exchange: Int
        public let content: Content
    }
    private enum State { case head, length(Int), chunkSize, chunk(Int), untilClose, webSocket, tunnel, held, stopped }

    private var rest = [Data(), Data()]
    private var states = [State.head, State.head]
    /// The requests without a final response.
    private var open: [(number: Int, method: String)] = []
    private var requestCount = 0
    private var current = [0, 0]
    private let maximumFrameLength: Int

    /// `maximumFrameLength` limits the frames of a WebSocket, which must arrive as a whole.
    public init(maximumFrameLength: Int = 1 << 24) { self.maximumFrameLength = maximumFrameLength }

    public mutating func receive(_ bytes: Data, fromServer: Bool) -> [Event] {
        rest[fromServer ? 1 : 0] += bytes
        var events = [Event]()
        // A response may release the bytes of the client that wait for it.
        for side in fromServer ? [1, 0] : [0, 1] { while step(side, &events) {} }
        return events
    }

    private mutating func take(_ side: Int, _ count: Int) -> Data {
        let result = Data(rest[side].prefix(count))
        rest[side] = count >= rest[side].count ? Data() : rest[side].dropFirst(count)
        return result
    }

    private mutating func step(_ side: Int, _ events: inout [Event]) -> Bool {
        if rest[side].isEmpty { return false }
        func event(_ content: Event.Content) { events.append(Event(fromServer: side == 1, exchange: current[side], content: content)) }
        switch states[side] {
        case .stopped:
            rest[side] = Data()
            return false
        case .held: return false
        case .tunnel: event(.tunnel(take(side, rest[side].count)))
        case .untilClose: event(.data(take(side, rest[side].count)))
        case .length(let left), .chunk(let left):
            let part = take(side, min(left, rest[side].count))
            event(.data(part))
            if case .chunk = states[side] {
                states[side] = part.count == left ? .chunkSize : .chunk(left - part.count)
            } else if part.count == left {
                event(.end(trailers: []))
                states[side] = .head
            } else {
                states[side] = .length(left - part.count)
            }
        case .chunkSize:
            // The line break after the chunk before.
            if rest[side].starts(with: [0x0D, 0x0A]) { _ = take(side, 2) } else if rest[side].count == 1, rest[side].first == 0x0D { return false }
            switch HTTPChunkFramer.parseSizeLine(rest[side]) {
            case .incomplete: return false
            case .malformed: return fail(side, &events)
            case .size(let size, let length):
                let line = String(decoding: rest[side].prefix(length - 2), as: UTF8.self)
                if size == 0 {
                    switch HTTPChunkFramer.parseChunk(rest[side]) {
                    case .finalChunk(let trailers, let count):
                        _ = take(side, count)
                        event(.end(trailers: trailers))
                        states[side] = .head
                    case .incomplete: return false
                    default: return fail(side, &events)
                    }
                    return true
                }
                if let mark = line.firstIndex(of: ";") {
                    event(.chunkExtension(line[line.index(after: mark)...].trimmingCharacters(in: .whitespaces)))
                }
                _ = take(side, length)
                states[side] = .chunk(size)
            }
        case .webSocket:
            let found: WebSocketFrame?
            do { found = try WebSocketFrame.parse(rest[side]) } catch { return fail(side, &events) }
            guard let frame = found else {
                return rest[side].count > maximumFrameLength ? fail(side, &events) : false
            }
            _ = take(side, frame.wireLength)
            event(.webSocket(frame))
        case .head: return head(side, &events)
        }
        return true
    }

    private mutating func fail(_ side: Int, _ events: inout [Event]) -> Bool {
        events.append(Event(fromServer: side == 1, exchange: current[side], content: .unreadable))
        states[side] = .stopped
        rest[side] = Data()
        return false
    }

    private mutating func head(_ side: Int, _ events: inout [Event]) -> Bool {
        // Some clients send a line break after a body (RFC 9112 §2.2).
        while let byte = rest[side].first, byte == 0x0D || byte == 0x0A { _ = take(side, 1) }
        if rest[side].isEmpty { return false }
        let message: HTTPMessage
        switch HTTPFramer.parse(rest[side]) {
        case .incomplete: return false
        case .notHTTP: return fail(side, &events)
        case .message(let found): message = found
        }
        guard message.isRequest == (side == 0) else { return fail(side, &events) }
        var framing = message.bodyFraming
        var next: State?
        switch message.kind {
        case .request(let method, _, _):
            current[0] = requestCount
            open.append((requestCount, method))
            requestCount += 1
            // The next bytes may be those of another protocol.
            if method == "CONNECT" { next = .held }
        case .response(_, let status, _):
            let request = open.first
            current[1] = request?.number ?? requestCount
            framing = message.bodyFraming(forRequestMethod: request?.method)
            if status >= 200 || status == 101, !open.isEmpty { open.removeFirst() }
            if status == 101 {
                let isSocket = message.header("Upgrade")?.lowercased() == "websocket"
                next = isSocket ? .webSocket : .tunnel
                states[0] = isSocket ? .webSocket : .tunnel
            } else if request?.method == "CONNECT", status >= 200 {
                let isOpen = status < 300
                if isOpen { next = .tunnel }
                states[0] = isOpen ? .tunnel : .head
            }
        }
        _ = take(side, message.headerLength)
        let number = current[side]
        func event(_ content: Event.Content) { events.append(Event(fromServer: side == 1, exchange: number, content: content)) }
        event(.head(message, framing: framing))
        var isEnded = false
        switch framing {
        case .none, .length(0): isEnded = true
        case .length(let size): states[side] = .length(size)
        case .chunked: states[side] = .chunkSize
        default: states[side] = .untilClose
        }
        if isEnded {
            event(.end(trailers: []))
            states[side] = .head
        }
        if let next { states[side] = next }
        return true
    }
}
