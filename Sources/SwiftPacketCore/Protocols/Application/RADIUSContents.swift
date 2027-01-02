import Foundation

// MARK: - Attributes of RADIUS (RFC 2865, RFC 2866, RFC 2868, RFC 2869, RFC 3162 and RFC 5176)

/// The value of an attribute.
public enum RADIUSValue: Sendable, Hashable {
    case text(String)
    case address(IPv4Address)
    case addressV6(IPv6Address)
    /// A number, with its name if it has one.
    case number(UInt32, name: String?)
    /// A vendor and the attributes that it added.
    case vendor(UInt32, [RADIUSAttribute])
    /// Bytes without a meaning here, such as an encrypted password.
    case bytes(Data)
}

extension RADIUSAttribute {
    /// The name in the standard, or `nil` for a type that this library does not know.
    public var name: String? { Self.known[type]?.name }

    /// What the value says. Passwords stay bytes.
    public var contents: RADIUSValue {
        switch Self.known[type]?.kind {
        case .text?: return .text(text)
        case .taggedText?:
            // A byte up to 31 tells which tunnel it is about (RFC 2868 §3.3).
            let hasTag = (value.first ?? 32) < 32
            return .text(String(decoding: value.dropFirst(hasTag ? 1 : 0), as: UTF8.self))
        case .address?: return IPv4Address(value).map(RADIUSValue.address) ?? .bytes(value)
        case .addressV6?: return IPv6Address(value).map(RADIUSValue.addressV6) ?? .bytes(value)
        case .number?:
            guard value.count == 4 else { return .bytes(value) }
            let number = value.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return .number(number, name: Self.numbers[type]?[number])
        case .vendor?:
            guard value.count > 4 else { return .bytes(value) }
            let vendor = value.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return .vendor(vendor, Self.list(value.dropFirst(4)))
        case .bytes?, nil: return .bytes(value)
        }
    }

    /// Attributes one after the other, up to the first that does not fit.
    static func list(_ data: Data) -> [RADIUSAttribute] {
        var rest = data
        var found: [RADIUSAttribute] = []
        while rest.count >= 2 {
            let size = Int(rest[rest.startIndex + 1])
            guard size >= 2, size <= rest.count else { break }
            found.append(RADIUSAttribute(type: rest[rest.startIndex], value: Data(rest.prefix(size).dropFirst(2))))
            rest = rest.dropFirst(size)
        }
        return found
    }

    private enum Kind: Sendable { case text, taggedText, address, addressV6, number, vendor, bytes }

    private static let known: [UInt8: (name: String, kind: Kind)] = [
        1: ("User-Name", .text), 2: ("User-Password", .bytes), 3: ("CHAP-Password", .bytes),
        4: ("NAS-IP-Address", .address), 5: ("NAS-Port", .number), 6: ("Service-Type", .number),
        7: ("Framed-Protocol", .number), 8: ("Framed-IP-Address", .address), 9: ("Framed-IP-Netmask", .address),
        10: ("Framed-Routing", .number), 11: ("Filter-Id", .text), 12: ("Framed-MTU", .number),
        13: ("Framed-Compression", .number), 14: ("Login-IP-Host", .address), 15: ("Login-Service", .number),
        16: ("Login-TCP-Port", .number), 18: ("Reply-Message", .text), 19: ("Callback-Number", .text),
        20: ("Callback-Id", .text), 22: ("Framed-Route", .text), 23: ("Framed-IPX-Network", .number),
        24: ("State", .bytes), 25: ("Class", .bytes), 26: ("Vendor-Specific", .vendor), 27: ("Session-Timeout", .number),
        28: ("Idle-Timeout", .number), 29: ("Termination-Action", .number), 30: ("Called-Station-Id", .text),
        31: ("Calling-Station-Id", .text), 32: ("NAS-Identifier", .text), 33: ("Proxy-State", .bytes),
        34: ("Login-LAT-Service", .text), 35: ("Login-LAT-Node", .text), 36: ("Login-LAT-Group", .bytes),
        37: ("Framed-AppleTalk-Link", .number), 38: ("Framed-AppleTalk-Network", .number),
        39: ("Framed-AppleTalk-Zone", .text), 40: ("Acct-Status-Type", .number), 41: ("Acct-Delay-Time", .number),
        42: ("Acct-Input-Octets", .number), 43: ("Acct-Output-Octets", .number), 44: ("Acct-Session-Id", .text),
        45: ("Acct-Authentic", .number), 46: ("Acct-Session-Time", .number), 47: ("Acct-Input-Packets", .number),
        48: ("Acct-Output-Packets", .number), 49: ("Acct-Terminate-Cause", .number), 50: ("Acct-Multi-Session-Id", .text),
        51: ("Acct-Link-Count", .number), 52: ("Acct-Input-Gigawords", .number), 53: ("Acct-Output-Gigawords", .number),
        55: ("Event-Timestamp", .number), 60: ("CHAP-Challenge", .bytes), 61: ("NAS-Port-Type", .number),
        62: ("Port-Limit", .number), 63: ("Login-LAT-Port", .text), 64: ("Tunnel-Type", .bytes),
        65: ("Tunnel-Medium-Type", .bytes), 66: ("Tunnel-Client-Endpoint", .taggedText),
        67: ("Tunnel-Server-Endpoint", .taggedText), 68: ("Acct-Tunnel-Connection", .text), 69: ("Tunnel-Password", .bytes),
        70: ("ARAP-Password", .bytes), 71: ("ARAP-Features", .bytes), 72: ("ARAP-Zone-Access", .number),
        73: ("ARAP-Security", .number), 74: ("ARAP-Security-Data", .bytes), 75: ("Password-Retry", .number),
        76: ("Prompt", .number), 77: ("Connect-Info", .text), 78: ("Configuration-Token", .text),
        79: ("EAP-Message", .bytes), 80: ("Message-Authenticator", .bytes), 81: ("Tunnel-Private-Group-ID", .taggedText),
        82: ("Tunnel-Assignment-ID", .taggedText), 83: ("Tunnel-Preference", .bytes), 84: ("ARAP-Challenge-Response", .bytes),
        85: ("Acct-Interim-Interval", .number), 86: ("Acct-Tunnel-Packets-Lost", .number), 87: ("NAS-Port-Id", .text),
        88: ("Framed-Pool", .text), 89: ("Chargeable-User-Identity", .bytes), 90: ("Tunnel-Client-Auth-ID", .taggedText),
        91: ("Tunnel-Server-Auth-ID", .taggedText), 95: ("NAS-IPv6-Address", .addressV6),
        96: ("Framed-Interface-Id", .bytes), 97: ("Framed-IPv6-Prefix", .bytes), 98: ("Login-IPv6-Host", .addressV6),
        99: ("Framed-IPv6-Route", .text), 100: ("Framed-IPv6-Pool", .text), 101: ("Error-Cause", .number),
        168: ("Framed-IPv6-Address", .addressV6),
    ]

    private static let numbers: [UInt8: [UInt32: String]] = [
        6: [
            1: "Login", 2: "Framed", 3: "Callback-Login", 4: "Callback-Framed", 5: "Outbound", 6: "Administrative",
            7: "NAS-Prompt", 8: "Authenticate-Only", 9: "Callback-NAS-Prompt", 10: "Call-Check", 11: "Callback-Administrative",
            17: "Authorize-Only",
        ],
        40: [1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On", 8: "Accounting-Off", 15: "Failed"],
        49: [
            1: "User-Request", 2: "Lost-Carrier", 3: "Lost-Service", 4: "Idle-Timeout", 5: "Session-Timeout",
            6: "Admin-Reset", 7: "Admin-Reboot", 8: "Port-Error", 9: "NAS-Error", 10: "NAS-Request", 11: "NAS-Reboot",
            12: "Port-Unneeded", 13: "Port-Preempted", 14: "Port-Suspended", 15: "Service-Unavailable", 16: "Callback",
            17: "User-Error", 18: "Host-Request",
        ],
        61: [
            0: "Async", 1: "Sync", 2: "ISDN", 3: "ISDN-V120", 4: "ISDN-V110", 5: "Virtual", 15: "Ethernet", 16: "xDSL",
            17: "Cable", 18: "Wireless-Other", 19: "Wireless-802.11",
        ],
        101: [
            201: "Residual-Session-Context-Removed", 401: "Unsupported-Attribute", 402: "Missing-Attribute",
            403: "NAS-Identification-Mismatch", 404: "Invalid-Request", 405: "Unsupported-Service",
            406: "Unsupported-Extension", 501: "Administratively-Prohibited", 502: "Request-Not-Routable",
            503: "Session-Context-Not-Found", 504: "Session-Context-Not-Removable", 505: "Proxy-Processing-Error",
            506: "Resources-Unavailable", 507: "Request-Initiated",
        ],
    ]
}

extension RADIUS {
    /// Whether the message asks for an answer, and `nil` for a code that this library does not know.
    public var isRequest: Bool? {
        switch code {
        case 1, 4, 12, 40, 43: true
        case 2, 3, 5, 11, 41, 42, 44, 45: false
        default: nil
        }
    }

    /// The first attribute of a type.
    public func attribute(_ type: UInt8) -> RADIUSAttribute? { attributes.first { $0.type == type } }
}
