import Foundation

// MARK: - DNP3 link and transport layers (IEEE 1815-2012, TCP and UDP 20000)

/// A frame of the DNP3 data link layer (clause 9), without its checksums.
///
/// A frame has a header of 8 bytes and up to 250 bytes of user data. The header and
/// each block of 16 bytes are followed by a CRC.
public struct DNP3Frame: Sendable, Hashable {
    /// The direction, the kind of sender, and the function of the frame.
    public let control: UInt8
    /// Addresses of stations, not of hosts. Those above 65519 have special meanings.
    public let destination: UInt16
    public let source: UInt16
    /// The byte of the transport layer and a part of a message. Empty in a frame that
    /// is only about the link.
    public let userData: Data
    public let bytesConsumed: Int

    public var isFromMaster: Bool { control & 0x80 != 0 }
    /// Whether the frame begins an exchange of the link layer. Others answer one.
    public var isPrimary: Bool { control & 0x40 != 0 }
    public var function: UInt8 { control & 0x0F }
    /// The name of the function in clause 9.2.4.1.3.
    public var functionName: String? {
        isPrimary
            ? [
                0: "RESET_LINK_STATES", 2: "TEST_LINK_STATES", 3: "CONFIRMED_USER_DATA",
                4: "UNCONFIRMED_USER_DATA", 9: "REQUEST_LINK_STATUS",
            ][function]
            : [0: "ACK", 1: "NACK", 11: "LINK_STATUS", 15: "NOT_SUPPORTED"][function]
    }
    /// Whether all stations get the frame. None of them answers.
    public var isBroadcast: Bool { destination >= 0xFFFD }

    public enum ParseResult: Sendable, Hashable {
        case frame(DNP3Frame)
        /// The bytes can become a frame when more arrive.
        case incomplete
        /// The header is right, but a block of the user data is not. A station drops
        /// the whole frame, which has so many bytes.
        case corrupt(bytesConsumed: Int)
        /// No frame begins here, and none in the first `bytesToSkip` bytes.
        case invalid(bytesToSkip: Int)
    }

    private static let headerBytes = 10

    /// Reads the frame at the start of `data`.
    public static func parse(_ data: Data) -> ParseResult {
        data.withUnsafeBytes { bytes in
            guard let first = bytes.first else { return .incomplete }
            guard first == 0x05, bytes.count < 2 || bytes[1] == 0x64 else { return .invalid(bytesToSkip: nextStart(bytes)) }
            guard bytes.count >= headerBytes else { return .incomplete }
            // The length counts the control byte, the addresses and the user data.
            guard bytes[2] >= 5, checks(bytes, 0..<8) else { return .invalid(bytesToSkip: nextStart(bytes)) }
            let count = Int(bytes[2]) - 5
            let total = headerBytes + count + (count + 15) / 16 * 2
            guard bytes.count >= total else { return .incomplete }
            var userData = Data(capacity: count)
            var start = headerBytes
            while userData.count < count {
                let end = start + min(16, count - userData.count)
                guard checks(bytes, start..<end) else { return .corrupt(bytesConsumed: total) }
                userData.append(contentsOf: bytes[start..<end])
                start = end + 2
            }
            return .frame(
                DNP3Frame(
                    control: bytes[3], destination: UInt16(bytes[4]) | UInt16(bytes[5]) << 8,
                    source: UInt16(bytes[6]) | UInt16(bytes[7]) << 8, userData: userData, bytesConsumed: total))
        }
    }

    /// Whether `data` begins with a header whose checksum is right. Other protocols do not
    /// begin like that by chance.
    public static func hasHeader(_ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            bytes.count >= headerBytes && bytes[0] == 0x05 && bytes[1] == 0x64 && bytes[2] >= 5 && checks(bytes, 0..<8)
        }
    }

    /// The distance to the next bytes, after the first, that could begin a frame.
    private static func nextStart(_ bytes: UnsafeRawBufferPointer) -> Int {
        var index = 1
        while index < bytes.count, bytes[index] != 0x05 || index + 1 < bytes.count && bytes[index + 1] != 0x64 { index += 1 }
        return index
    }

    /// Whether the two bytes after a block are its checksum, lowest byte first.
    private static func checks(_ bytes: UnsafeRawBufferPointer, _ block: Range<Int>) -> Bool {
        let sum = checksum(UnsafeRawBufferPointer(rebasing: bytes[block]))
        return bytes[block.upperBound] == UInt8(truncatingIfNeeded: sum) && bytes[block.upperBound + 1] == UInt8(sum >> 8)
    }

    /// The CRC of a block (clause 9.2.3.4).
    public static func checksum(_ block: Data) -> UInt16 { block.withUnsafeBytes(checksum) }
    private static func checksum(_ block: UnsafeRawBufferPointer) -> UInt16 {
        var sum: UInt16 = 0
        for byte in block { sum = table[Int(UInt8(truncatingIfNeeded: sum) ^ byte)] ^ sum >> 8 }
        return ~sum
    }
    private static let table: [UInt16] = (0..<256).map { index in
        // The polynomial 0x3D65 with its bits in reverse order.
        (0..<8).reduce(UInt16(index)) { sum, _ in sum & 1 == 0 ? sum >> 1 : sum >> 1 ^ 0xA6BC }
    }
}

/// Joins the frames of one direction to messages, by the rules of the transport
/// function (clause 8).
public struct DNP3Reassembler: Sendable {
    /// A longer message is dropped. Devices have buffers of 2048 bytes, or a few times that.
    public let maxBytes: Int
    private var message = Data()
    /// The frame that the message began with, and the number of the next one.
    private var first: DNP3Frame?
    private var next: UInt8 = 0

    public init(maxBytes: Int = 65_536) { self.maxBytes = maxBytes }

    /// Adds a frame, and returns the message that it completes. Frames that do not
    /// follow the one before are ignored, as a station does.
    public mutating func add(_ frame: DNP3Frame) -> DNP3Message? {
        guard let header = frame.userData.first else { return nil }
        let (isLast, isFirst, number) = (header & 0x80 != 0, header & 0x40 != 0, header & 0x3F)
        if isFirst {
            first = frame
            message = Data()
        } else {
            guard let first, number == next, first.source == frame.source, first.destination == frame.destination
            else { return nil }
        }
        next = (number + 1) & 0x3F
        guard message.count + frame.userData.count - 1 <= maxBytes else {
            reset()
            return nil
        }
        message.append(frame.userData.dropFirst())
        guard isLast, let first else { return nil }
        defer { reset() }
        return DNP3Message(message, source: first.source, destination: first.destination)
    }

    /// Forgets an incomplete message, as after a gap.
    public mutating func reset() {
        first = nil
        message = Data()
    }
}
