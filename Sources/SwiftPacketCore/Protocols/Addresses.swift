import Foundation

/// A 48-bit IEEE 802 MAC address stored inline with zero heap allocation.
public struct MACAddress: Hashable, Comparable, Sendable, CustomStringConvertible {
    private let b0: UInt8
    private let b1: UInt8
    private let b2: UInt8
    private let b3: UInt8
    private let b4: UInt8
    private let b5: UInt8

    /// Creates an address directly from six inline octets, most-significant first.
    public init(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8, _ b4: UInt8, _ b5: UInt8) {
        self.b0 = b0
        self.b1 = b1
        self.b2 = b2
        self.b3 = b3
        self.b4 = b4
        self.b5 = b5
    }

    /// Creates an address from a 48-bit big-endian integer (low 48 bits).
    public init(rawValue: UInt64) {
        self.b0 = UInt8((rawValue >> 40) & 0xFF)
        self.b1 = UInt8((rawValue >> 32) & 0xFF)
        self.b2 = UInt8((rawValue >> 24) & 0xFF)
        self.b3 = UInt8((rawValue >> 16) & 0xFF)
        self.b4 = UInt8((rawValue >> 8) & 0xFF)
        self.b5 = UInt8(rawValue & 0xFF)
    }

    /// Creates an address from exactly six bytes, or `nil` otherwise.
    public init?(_ bytes: [UInt8]) {
        guard bytes.count == 6 else { return nil }
        self.b0 = bytes[0]
        self.b1 = bytes[1]
        self.b2 = bytes[2]
        self.b3 = bytes[3]
        self.b4 = bytes[4]
        self.b5 = bytes[5]
    }

    /// Creates an address from exactly six bytes of `data`, or `nil` otherwise.
    public init?(_ data: Data) {
        guard data.count == 6 else { return nil }
        let base = data.startIndex
        self.b0 = data[base]
        self.b1 = data[base + 1]
        self.b2 = data[base + 2]
        self.b3 = data[base + 3]
        self.b4 = data[base + 4]
        self.b5 = data[base + 5]
    }

    /// Parses a colon- or hyphen-separated MAC address such as
    /// `"aa:bb:cc:dd:ee:ff"` or `"AA-BB-CC-DD-EE-FF"`, or `nil` if invalid.
    public init?(string: String) {
        let separator: Character
        if string.contains(":") {
            guard !string.contains("-") else { return nil }
            separator = ":"
        } else if string.contains("-") {
            separator = "-"
        } else {
            return nil
        }
        let parts = string.split(separator: separator, omittingEmptySubsequences: false)
        guard parts.count == 6 else { return nil }
        var octets: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 0, 0, 0)
        for (idx, part) in parts.enumerated() {
            guard part.count == 2,
                part.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                let octet = UInt8(part, radix: 16)
            else { return nil }
            switch idx {
            case 0: octets.0 = octet
            case 1: octets.1 = octet
            case 2: octets.2 = octet
            case 3: octets.3 = octet
            case 4: octets.4 = octet
            default: octets.5 = octet
            }
        }
        self.b0 = octets.0
        self.b1 = octets.1
        self.b2 = octets.2
        self.b3 = octets.3
        self.b4 = octets.4
        self.b5 = octets.5
    }

    /// The six address bytes, most-significant first.
    public var bytes: [UInt8] { [b0, b1, b2, b3, b4, b5] }

    /// The address packed into the low 48 bits of a `UInt64`, big-endian.
    public var rawValue: UInt64 {
        UInt64(b0) << 40 | UInt64(b1) << 32 | UInt64(b2) << 24
            | UInt64(b3) << 16 | UInt64(b4) << 8 | UInt64(b5)
    }

    /// The broadcast address `ff:ff:ff:ff:ff:ff`.
    public static let broadcast = MACAddress(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)

    /// The all-zeros address `00:00:00:00:00:00`.
    public static let zero = MACAddress(0, 0, 0, 0, 0, 0)

    /// Whether this is the broadcast address (`ff:ff:ff:ff:ff:ff`).
    public var isBroadcast: Bool { self == .broadcast }

    /// Whether the I/G (multicast) bit is set (least-significant bit of the
    /// first octet). Note that broadcast is also multicast per IEEE 802.
    public var isMulticast: Bool { (b0 & 0x01) != 0 }

    /// Whether the U/L (locally administered) bit is set (second-least-significant
    /// bit of the first octet).
    public var isLocallyAdministered: Bool { (b0 & 0x02) != 0 }

    public static func < (lhs: MACAddress, rhs: MACAddress) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var description: String {
        String(format: "%02x:%02x:%02x:%02x:%02x:%02x", b0, b1, b2, b3, b4, b5)
    }
}

/// A 32-bit IPv4 address stored inline as a `UInt32`.
public struct IPv4Address: Hashable, Comparable, Sendable, CustomStringConvertible {
    /// The address as a host-order integer, first octet in the most-significant byte.
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Creates an address from four octets.
    public init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        self.rawValue = UInt32(a) << 24 | UInt32(b) << 16 | UInt32(c) << 8 | UInt32(d)
    }

    /// Creates an address from exactly four bytes of `data`, or `nil` otherwise.
    public init?(_ data: Data) {
        guard data.count == 4 else { return nil }
        let b = data.startIndex
        self.rawValue =
            UInt32(data[b]) << 24 | UInt32(data[b + 1]) << 16
            | UInt32(data[b + 2]) << 8 | UInt32(data[b + 3])
    }

    /// The four octets, most-significant first.
    public var octets: [UInt8] {
        [
            UInt8((rawValue >> 24) & 0xFF),
            UInt8((rawValue >> 16) & 0xFF),
            UInt8((rawValue >> 8) & 0xFF),
            UInt8(rawValue & 0xFF),
        ]
    }

    /// The four address bytes, most-significant first — the same as ``octets``,
    /// named to match ``IPv6Address/bytes``.
    public var bytes: [UInt8] { octets }

    /// The unspecified address `0.0.0.0`.
    public static let any = IPv4Address(rawValue: 0)
    /// The loopback address `127.0.0.1`.
    public static let loopback = IPv4Address(127, 0, 0, 1)
    /// The limited broadcast address `255.255.255.255`.
    public static let broadcast = IPv4Address(rawValue: 0xFFFF_FFFF)

    /// Whether this is `0.0.0.0`.
    public var isUnspecified: Bool { rawValue == 0 }
    /// Whether this is `255.255.255.255`.
    public var isBroadcast: Bool { rawValue == 0xFFFF_FFFF }
    /// Whether this falls in `127.0.0.0/8`.
    public var isLoopback: Bool { (rawValue & 0xFF00_0000) == 0x7F00_0000 }
    /// Whether this falls in RFC 1918 private space (`10.0.0.0/8`,
    /// `172.16.0.0/12`, or `192.168.0.0/16`).
    public var isPrivate: Bool {
        (rawValue & 0xFF00_0000) == 0x0A00_0000
            || (rawValue & 0xFFF0_0000) == 0xAC10_0000
            || (rawValue & 0xFFFF_0000) == 0xC0A8_0000
    }
    /// Whether this falls in link-local `169.254.0.0/16` (RFC 3927).
    public var isLinkLocal: Bool { (rawValue & 0xFFFF_0000) == 0xA9FE_0000 }
    /// Whether this falls in multicast `224.0.0.0/4`.
    public var isMulticast: Bool { (rawValue & 0xF000_0000) == 0xE000_0000 }

    /// Parses a dotted-decimal string such as `"192.0.2.1"`, or `nil` if it is
    /// not four ASCII decimal octets.
    public init?(string: String) {
        let parts = string.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard part.count >= 1, part.count <= 3,
                part.allSatisfy({ $0.isASCII && $0.isNumber }),
                let octet = UInt16(part), octet <= 255
            else { return nil }
            value = value << 8 | UInt32(octet)
        }
        self.rawValue = value
    }

    public static func < (lhs: IPv4Address, rhs: IPv4Address) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var description: String {
        let a = (rawValue >> 24) & 0xFF
        let b = (rawValue >> 16) & 0xFF
        let c = (rawValue >> 8) & 0xFF
        let d = rawValue & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }
}

/// An IPv4 CIDR prefix such as `192.168.0.0/16`.
public struct IPv4Prefix: Hashable, Sendable, CustomStringConvertible {
    /// The canonical masked network address.
    public let networkAddress: IPv4Address
    /// Prefix length in bits (`0...32`).
    public let prefixLength: UInt8

    public init?(address: IPv4Address, prefixLength: UInt8) {
        guard prefixLength <= 32 else { return nil }
        self.prefixLength = prefixLength
        let mask = Self.mask(for: prefixLength)
        self.networkAddress = IPv4Address(rawValue: address.rawValue & mask)
    }

    public init?(string: String) {
        let parts = string.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 2,
            let address = IPv4Address(string: String(parts[0])),
            parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
            let length = UInt8(parts[1])
        else { return nil }
        self.init(address: address, prefixLength: length)
    }

    /// Whether `address` falls within this prefix.
    public func contains(_ address: IPv4Address) -> Bool {
        let mask = Self.mask(for: prefixLength)
        return (address.rawValue & mask) == networkAddress.rawValue
    }

    private static func mask(for length: UInt8) -> UInt32 {
        length == 0 ? 0 : (0xFFFF_FFFF << (32 - length))
    }

    public var description: String { "\(networkAddress)/\(prefixLength)" }
}

/// A 128-bit IPv6 address stored inline as two big-endian `UInt64` words with
/// zero heap allocation.
public struct IPv6Address: Hashable, Comparable, Sendable, CustomStringConvertible {
    /// The upper 64 bits (network prefix half, bytes 0..7 in big-endian bit order).
    public let high: UInt64
    /// The lower 64 bits (interface identifier half, bytes 8..15 in big-endian bit order).
    public let low: UInt64

    /// Creates an address directly from two big-endian 64-bit halves.
    public init(high: UInt64, low: UInt64) {
        self.high = high
        self.low = low
    }

    /// Creates an address from exactly sixteen bytes, or `nil` otherwise.
    public init?(_ bytes: [UInt8]) {
        guard bytes.count == 16 else { return nil }
        var hi: UInt64 = 0
        var lo: UInt64 = 0
        for i in 0..<8 { hi = (hi << 8) | UInt64(bytes[i]) }
        for i in 8..<16 { lo = (lo << 8) | UInt64(bytes[i]) }
        self.high = hi
        self.low = lo
    }

    /// Creates an address from exactly sixteen bytes of `data`, or `nil` otherwise.
    public init?(_ data: Data) {
        guard data.count == 16 else { return nil }
        let base = data.startIndex
        var hi: UInt64 = 0
        var lo: UInt64 = 0
        for i in 0..<8 { hi = (hi << 8) | UInt64(data[base + i]) }
        for i in 8..<16 { lo = (lo << 8) | UInt64(data[base + i]) }
        self.high = hi
        self.low = lo
    }

    /// The sixteen address bytes, most-significant first.
    public var bytes: [UInt8] {
        [
            UInt8((high >> 56) & 0xFF), UInt8((high >> 48) & 0xFF),
            UInt8((high >> 40) & 0xFF), UInt8((high >> 32) & 0xFF),
            UInt8((high >> 24) & 0xFF), UInt8((high >> 16) & 0xFF),
            UInt8((high >> 8) & 0xFF), UInt8(high & 0xFF),
            UInt8((low >> 56) & 0xFF), UInt8((low >> 48) & 0xFF),
            UInt8((low >> 40) & 0xFF), UInt8((low >> 32) & 0xFF),
            UInt8((low >> 24) & 0xFF), UInt8((low >> 16) & 0xFF),
            UInt8((low >> 8) & 0xFF), UInt8(low & 0xFF),
        ]
    }

    /// The unspecified address `::`.
    public static let any = IPv6Address(high: 0, low: 0)
    /// The loopback address `::1`.
    public static let loopback = IPv6Address(high: 0, low: 1)

    /// Whether this is `::`.
    public var isUnspecified: Bool { high == 0 && low == 0 }
    /// Whether this is `::1`.
    public var isLoopback: Bool { high == 0 && low == 1 }
    /// Whether this falls in link-local `fe80::/10`.
    public var isLinkLocal: Bool { (high & 0xFFC0_0000_0000_0000) == 0xFE80_0000_0000_0000 }
    /// Whether this falls in unique-local `fc00::/7` (RFC 4193).
    public var isUniqueLocal: Bool { (high & 0xFE00_0000_0000_0000) == 0xFC00_0000_0000_0000 }
    /// Whether this falls in multicast `ff00::/8`.
    public var isMulticast: Bool { (high >> 56) == 0xFF }
    /// Whether this is an IPv4-mapped address (`::ffff:0:0/96`).
    public var isIPv4Mapped: Bool { high == 0 && (low >> 32) == 0x0000_FFFF }

    public static func < (lhs: IPv6Address, rhs: IPv6Address) -> Bool {
        lhs.high != rhs.high ? lhs.high < rhs.high : lhs.low < rhs.low
    }

    /// Parses a textual IPv6 address such as `"2001:db8::1"` — including `::`
    /// zero-compression and a trailing embedded IPv4 tail (`"::ffff:192.0.2.1"`)
    /// — or `nil` if it is not a valid address. Pure Swift; no `inet_pton` needed.
    public init?(string: String) {
        // At most one "::" may appear.
        let halves = string.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func groups(_ text: String, allowTrailingIPv4: Bool) -> [UInt16]? {
            if text.isEmpty { return [] }
            let tokens = text.split(separator: ":", omittingEmptySubsequences: false)
            var result: [UInt16] = []
            for (index, token) in tokens.enumerated() {
                if token.contains(".") {
                    // RFC 4291: embedded IPv4 may appear only in the final position.
                    guard allowTrailingIPv4, index == tokens.count - 1,
                        let v4 = IPv4Address(string: String(token))
                    else { return nil }
                    result.append(UInt16((v4.rawValue >> 16) & 0xFFFF))
                    result.append(UInt16(v4.rawValue & 0xFFFF))
                } else {
                    guard token.count >= 1, token.count <= 4,
                        token.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                        let value = UInt16(token, radix: 16)
                    else { return nil }
                    result.append(value)
                }
            }
            return result
        }

        let allGroups: [UInt16]
        if halves.count == 2 {
            guard let head = groups(halves[0], allowTrailingIPv4: false),
                let tail = groups(halves[1], allowTrailingIPv4: true)
            else { return nil }
            let missing = 8 - head.count - tail.count
            guard missing >= 1 else { return nil }  // "::" stands for ≥1 zero group
            allGroups = head + Array(repeating: 0, count: missing) + tail
        } else {
            guard let all = groups(halves[0], allowTrailingIPv4: true) else { return nil }
            allGroups = all
        }
        guard allGroups.count == 8 else { return nil }

        self.high =
            UInt64(allGroups[0]) << 48 | UInt64(allGroups[1]) << 32
            | UInt64(allGroups[2]) << 16 | UInt64(allGroups[3])
        self.low =
            UInt64(allGroups[4]) << 48 | UInt64(allGroups[5]) << 32
            | UInt64(allGroups[6]) << 16 | UInt64(allGroups[7])
    }

    /// The address formatted per RFC 5952, compressing the longest run of zero
    /// groups to `::` and writing IPv4-mapped addresses as `::ffff:192.0.2.1`.
    public var description: String {
        if isIPv4Mapped {
            return "::ffff:\(IPv4Address(rawValue: UInt32(truncatingIfNeeded: low)))"
        }
        let groups: [UInt16] = [
            UInt16((high >> 48) & 0xFFFF), UInt16((high >> 32) & 0xFFFF),
            UInt16((high >> 16) & 0xFFFF), UInt16(high & 0xFFFF),
            UInt16((low >> 48) & 0xFFFF), UInt16((low >> 32) & 0xFFFF),
            UInt16((low >> 16) & 0xFFFF), UInt16(low & 0xFFFF),
        ]

        // Locate the longest run of consecutive zero groups (length >= 2).
        var bestStart = -1
        var bestLength = 0
        var runStart = -1
        var runLength = 0
        for (index, group) in groups.enumerated() {
            if group == 0 {
                if runStart < 0 { runStart = index }
                runLength += 1
                if runLength > bestLength {
                    bestLength = runLength
                    bestStart = runStart
                }
            } else {
                runStart = -1
                runLength = 0
            }
        }
        if bestLength < 2 { bestStart = -1 }

        func hex(_ range: Range<Int>) -> String {
            range.map { String(groups[$0], radix: 16) }.joined(separator: ":")
        }

        guard bestStart >= 0 else { return hex(0..<8) }
        let head = hex(0..<bestStart)
        let tail = hex((bestStart + bestLength)..<8)
        return "\(head)::\(tail)"
    }
}

/// An IPv6 CIDR prefix such as `2001:db8::/32` with zero-allocation bitwise
/// membership checks.
public struct IPv6Prefix: Hashable, Sendable, CustomStringConvertible {
    /// The canonical masked network address.
    public let networkAddress: IPv6Address
    /// Prefix length in bits (`0...128`).
    public let prefixLength: UInt8

    private let maskHigh: UInt64
    private let maskLow: UInt64

    public init?(address: IPv6Address, prefixLength: UInt8) {
        guard prefixLength <= 128 else { return nil }
        self.prefixLength = prefixLength
        let (mHi, mLo) = Self.masks(for: prefixLength)
        self.maskHigh = mHi
        self.maskLow = mLo
        self.networkAddress = IPv6Address(high: address.high & mHi, low: address.low & mLo)
    }

    public init?(string: String) {
        let parts = string.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 2,
            let address = IPv6Address(string: String(parts[0])),
            parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
            let length = UInt8(parts[1])
        else { return nil }
        self.init(address: address, prefixLength: length)
    }

    /// Whether `address` falls within this prefix (zero heap allocations).
    public func contains(_ address: IPv6Address) -> Bool {
        (address.high & maskHigh) == networkAddress.high
            && (address.low & maskLow) == networkAddress.low
    }

    private static func masks(for bits: UInt8) -> (UInt64, UInt64) {
        switch bits {
        case 0:
            return (0, 0)
        case 1..<64:
            return (UInt64.max << (64 - bits), 0)
        case 64:
            return (UInt64.max, 0)
        case 65..<128:
            return (UInt64.max, UInt64.max << (128 - bits))
        default:
            return (UInt64.max, UInt64.max)
        }
    }

    public var description: String { "\(networkAddress)/\(prefixLength)" }
}

extension ByteReader {
    /// Reads a six-byte MAC address inline with zero heap allocations.
    mutating func readMACAddress() throws -> MACAddress {
        let b0 = try readUInt8()
        let b1 = try readUInt8()
        let b2 = try readUInt8()
        let b3 = try readUInt8()
        let b4 = try readUInt8()
        let b5 = try readUInt8()
        return MACAddress(b0, b1, b2, b3, b4, b5)
    }

    /// Reads a four-byte IPv4 address inline with zero heap allocations.
    mutating func readIPv4Address() throws -> IPv4Address {
        IPv4Address(rawValue: try readUInt32())
    }

    /// Reads a sixteen-byte IPv6 address inline with zero heap allocations.
    mutating func readIPv6Address() throws -> IPv6Address {
        let high = try readUInt64()
        let low = try readUInt64()
        return IPv6Address(high: high, low: low)
    }
}
