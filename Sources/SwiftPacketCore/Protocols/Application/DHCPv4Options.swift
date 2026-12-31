import Foundation

/// What the bytes of a DHCPv4 option mean (RFC 2132 and the documents that extend it).
public enum DHCPOptionValue: Sendable, Hashable {
    case address(IPv4Address)
    case addresses([IPv4Address])
    case text(String)
    case number(UInt32)
    /// Seconds. Only the time offset is ever negative.
    case seconds(Int64)
    case flag(Bool)
    /// An option that has no value, such as rapid commit.
    case present
    case messageType(UInt8)
    case parameterList([UInt8])
    case routes([Route])
    case domains([String])
    /// The type is that of a hardware address, or 0 for other text or bytes.
    case identifier(type: UInt8, Data)
    case architectures([UInt16])
    case networkInterface(type: UInt8, major: UInt8, minor: UInt8)
    case clientFQDN(flags: UInt8, name: String)
    case userClasses([String])
    case relayAgent([RelayOption])
    /// Options that only the vendor of the client knows.
    case vendorOptions([SubOption])
    /// Data by the enterprise numbers of vendors.
    case vendorClasses([UInt32: [Data]])
    case vendorData([UInt32: [SubOption]])
    case authentication(protocol: UInt8, algorithm: UInt8, replayDetection: UInt64, Data)
    /// An unknown option, or one that breaks its format.
    case other(Data)

    public struct Route: Sendable, Hashable {
        public let destination: IPv4Address
        public let prefixLength: UInt8
        public let router: IPv4Address
    }
    public struct SubOption: Sendable, Hashable {
        public let code: UInt8
        public let value: Data
    }

    /// A fact that a relay agent adds (RFC 3046).
    public struct RelayOption: Sendable, Hashable {
        public enum Value: Sendable, Hashable {
            case address(IPv4Address)
            case text(String)
            case radiusAttributes([RADIUSAttribute])
            /// Whether the client sent its request to one address.
            case flags(isUnicast: Bool)
            case virtualSubnet(type: UInt8, Data)
            case bytes(Data)
        }
        public let code: UInt8
        public let value: Value

        public var name: String? {
            [
                1: "circuit", 2: "remote", 4: "device-class", 5: "link-selection", 6: "subscriber", 7: "radius",
                8: "authentication", 9: "vendor-data", 10: "flags", 11: "server-override", 12: "relay-identifier",
                13: "access-technology", 14: "access-network", 15: "access-point-name", 16: "access-point-bssid",
                17: "operator-identifier", 18: "operator-realm", 19: "source-port", 151: "virtual-subnet",
                152: "virtual-subnet-control",
            ][code]
        }

        init(code: UInt8, bytes: Data) {
            self.code = code
            switch code {
            case 5, 11: value = IPv4Address(bytes).map(Value.address) ?? .bytes(bytes)
            case 6: value = .text(String(decoding: bytes, as: UTF8.self))
            case 7:
                let list = DHCPOptionValue.subOptions(bytes, countsHead: true)
                value = list.map { .radiusAttributes($0.map { RADIUSAttribute(type: $0.code, value: $0.value) }) } ?? .bytes(bytes)
            case 10: value = .flags(isUnicast: (bytes.first ?? 0) & 0x80 != 0)
            case 151: value = bytes.first.map { .virtualSubnet(type: $0, bytes.dropFirst()) } ?? .bytes(bytes)
            default: value = .bytes(bytes)
            }
        }
    }

    /// The meaning of the bytes of option `code`.
    public init(code: UInt8, bytes: Data) {
        self = (try? Self.parse(code, bytes)) ?? .other(bytes)
    }

    private static func parse(_ code: UInt8, _ bytes: Data) throws -> DHCPOptionValue? {
        var reader = ByteReader(bytes)
        /// Whether all bytes had a use.
        func whole(_ value: DHCPOptionValue) -> DHCPOptionValue? { reader.isAtEnd ? value : nil }
        func text() -> String {
            // Some servers end texts with a zero byte or a line feed.
            let end = bytes.lastIndex { $0 != 0 && $0 != 10 }
            return String(decoding: end.map { bytes[...$0] } ?? Data(), as: UTF8.self)
        }
        switch code {
        case 1, 16, 28, 32, 50, 54, 118: return whole(.address(try reader.readIPv4Address()))
        case 3...11, 41, 42, 44, 45, 48, 49, 65, 68...76, 92, 138, 150:
            guard !bytes.isEmpty else { return nil }
            var list: [IPv4Address] = []
            while !reader.isAtEnd { list.append(try reader.readIPv4Address()) }
            return .addresses(list)
        case 12, 14, 15, 17, 18, 40, 47, 56, 60, 62, 64, 66, 67, 100, 101, 114, 252: return .text(text())
        case 2: return whole(.seconds(Int64(Int32(bitPattern: try reader.readUInt32()))))
        case 24, 35, 38, 51, 58, 59, 91, 108: return whole(.seconds(Int64(try reader.readUInt32())))
        case 13, 22, 26, 57: return whole(.number(UInt32(try reader.readUInt16())))
        case 23, 37, 46, 52, 116: return whole(.number(UInt32(try reader.readUInt8())))
        case 19, 20, 27, 29...31, 34, 36, 39: return whole(.flag(try reader.readUInt8() == 1))
        case 53: return whole(.messageType(try reader.readUInt8()))
        case 55: return .parameterList(Array(bytes))
        case 33:
            var routes: [Route] = []
            while !reader.isAtEnd {
                routes.append(
                    Route(destination: try reader.readIPv4Address(), prefixLength: 32, router: try reader.readIPv4Address()))
            }
            return .routes(routes)
        case 121, 249:
            var routes: [Route] = []
            while !reader.isAtEnd {
                let length = try reader.readUInt8()
                guard length <= 32 else { return nil }
                let network = Array(try reader.readBytes((Int(length) + 7) / 8)) + [0, 0, 0, 0]
                routes.append(
                    Route(
                        destination: IPv4Address(network[0], network[1], network[2], network[3]), prefixLength: length,
                        router: try reader.readIPv4Address()))
            }
            return .routes(routes)
        case 61, 97: return .identifier(type: try reader.readUInt8(), reader.readRemaining())
        case 77:
            var classes: [String] = []
            while !reader.isAtEnd {
                // Many clients send one class without its length.
                guard let length = try? reader.readUInt8(), length > 0, let item = try? reader.readBytes(Int(length))
                else { return .userClasses([text()]) }
                classes.append(String(decoding: item, as: UTF8.self))
            }
            return .userClasses(classes)
        case 80: return whole(.present)
        case 81:
            let flags = try reader.readUInt8()
            try reader.skip(2)
            if flags & 4 != 0 {
                let rest = reader.readRemaining()
                return .clientFQDN(flags: flags, name: try domains(rest).joined(separator: "."))
            }
            return .clientFQDN(flags: flags, name: String(decoding: reader.readRemaining(), as: UTF8.self))
        case 82: return subOptions(bytes).map { .relayAgent($0.map { RelayOption(code: $0.code, bytes: $0.value) }) }
        case 43: return subOptions(bytes).map(DHCPOptionValue.vendorOptions)
        case 90:
            return .authentication(
                protocol: try reader.readUInt8(), algorithm: try reader.readUInt8(),
                replayDetection: try { try reader.skip(1); return try reader.readUInt64() }(), reader.readRemaining())
        case 93:
            var list: [UInt16] = []
            while !reader.isAtEnd { list.append(try reader.readUInt16()) }
            return .architectures(list)
        case 94:
            return whole(
                .networkInterface(type: try reader.readUInt8(), major: try reader.readUInt8(), minor: try reader.readUInt8()))
        case 119: return .domains(try domains(bytes))
        case 120:
            let encoding = try reader.readUInt8()
            let rest = reader.readRemaining()
            return encoding == 0 ? .domains(try domains(rest)) : encoding == 1 ? try parse(6, rest) : nil
        case 124:
            var list: [UInt32: [Data]] = [:]
            while !reader.isAtEnd {
                let number = try reader.readUInt32()
                var part = ByteReader(try reader.readBytes(Int(reader.readUInt8())))
                while !part.isAtEnd { list[number, default: []].append(try part.readBytes(Int(part.readUInt8()))) }
            }
            return .vendorClasses(list)
        case 125:
            var list: [UInt32: [SubOption]] = [:]
            while !reader.isAtEnd {
                let number = try reader.readUInt32()
                guard let part = subOptions(try reader.readBytes(Int(reader.readUInt8()))) else { return nil }
                list[number, default: []] += part
            }
            return .vendorData(list)
        default: return nil
        }
    }

    /// Codes with lengths. In RADIUS attributes the length also counts the code and itself.
    fileprivate static func subOptions(_ bytes: Data, countsHead: Bool = false) -> [SubOption]? {
        var reader = ByteReader(bytes)
        var list: [SubOption] = []
        while let code = try? reader.readUInt8() {
            // Vendors borrow the padding and the end marker of DHCP.
            if !countsHead, code == 255 { break }
            if !countsHead, code == 0 { continue }
            guard let length = try? reader.readUInt8(), !countsHead || length >= 2,
                let value = try? reader.readBytes(Int(length) - (countsHead ? 2 : 0))
            else { return nil }
            list.append(SubOption(code: code, value: value))
        }
        return list
    }

    /// Names in the form of DNS, which may point to earlier ones in the same option (RFC 3397).
    private static func domains(_ bytes: Data) throws -> [String] {
        let bytes = Array(bytes)
        var (names, position) = ([String](), 0)
        while position < bytes.count {
            var (labels, place, end, jumps) = ([String](), position, nil as Int?, 0)
            while true {
                guard place < bytes.count else { throw DecodingError.malformed("A domain name has no end") }
                let length = Int(bytes[place])
                if length == 0 {
                    place += 1
                    break
                }
                if length >= 0xc0 {
                    guard place + 1 < bytes.count, jumps < 16 else { throw DecodingError.malformed("A pointer leads nowhere") }
                    end = end ?? place + 2
                    place = (length & 0x3f) << 8 | Int(bytes[place + 1])
                    jumps += 1
                    continue
                }
                guard length < 64, place + 1 + length <= bytes.count else { throw DecodingError.invalidLength(length) }
                labels.append(String(decoding: bytes[(place + 1)..<(place + 1 + length)], as: UTF8.self))
                place += 1 + length
            }
            names.append(labels.joined(separator: "."))
            position = end ?? place
        }
        return names
    }
}

extension DHCPOption {
    private static let names: [UInt8: String] = [
        1: "subnet-mask", 2: "time-offset", 3: "router", 4: "time-server", 5: "name-server", 6: "dns-server",
        7: "log-server", 8: "cookie-server", 9: "lpr-server", 10: "impress-server", 11: "resource-location-server",
        12: "host-name", 13: "boot-size", 14: "merit-dump", 15: "domain-name", 16: "swap-server", 17: "root-path",
        18: "extensions-path", 19: "ip-forwarding", 20: "source-routing", 21: "policy-filter", 22: "max-reassembly",
        23: "ttl", 24: "path-mtu-timeout", 25: "path-mtu-table", 26: "mtu", 27: "all-subnets-local", 28: "broadcast",
        29: "mask-discovery", 30: "mask-supplier", 31: "router-discovery", 32: "router-solicitation",
        33: "static-route", 34: "trailers", 35: "arp-timeout", 36: "ethernet-encapsulation", 37: "tcp-ttl",
        38: "tcp-keepalive", 39: "tcp-keepalive-garbage", 40: "nis-domain", 41: "nis-server", 42: "ntp-server",
        43: "vendor-data", 44: "netbios-server", 45: "netbios-datagram-server", 46: "netbios-node",
        47: "netbios-scope", 48: "x-font-server", 49: "x-display-manager", 50: "requested-address",
        51: "lease-time", 52: "overload", 53: "message-type", 54: "server-identifier", 55: "parameter-list",
        56: "message", 57: "max-size", 58: "renewal-time", 59: "rebinding-time", 60: "vendor-class",
        61: "client-identifier", 64: "nis+-domain", 65: "nis+-server", 66: "tftp-server", 67: "boot-file",
        69: "smtp-server", 70: "pop3-server", 77: "user-class", 80: "rapid-commit", 81: "client-fqdn",
        82: "relay-agent", 90: "authentication", 91: "last-transaction", 92: "associated-address",
        93: "architecture", 94: "network-interface", 97: "machine-identifier", 100: "posix-timezone",
        101: "tz-timezone", 108: "ipv6-only", 114: "captive-portal", 116: "auto-configure", 118: "subnet-selection",
        119: "domain-search", 120: "sip-server", 121: "classless-route", 124: "vendor-identifying-class",
        125: "vendor-identifying-data", 138: "capwap-controller", 150: "tftp-address",
        249: "microsoft-classless-route", 252: "wpad",
    ]
    /// A short name of the option.
    public var name: String? { Self.names[code] }
    /// What ``value`` means. Use ``DHCPv4/optionValue(_:)`` for an option that may be split.
    public var content: DHCPOptionValue { DHCPOptionValue(code: code, bytes: value) }
}

extension DHCPv4 {
    /// The meaning of an option, with the parts of a split one together.
    public func optionValue(_ code: UInt8) -> DHCPOptionValue? {
        option(code).map { DHCPOptionValue(code: code, bytes: $0) }
    }

    /// The name of the boot server, from option 66 or the header.
    public var bootServerName: String? { text(66, 44..<108, overload: 2) }
    /// The file to boot from, from option 67 or the header.
    public var bootFile: String? { text(67, 108..<236, overload: 1) }

    private func text(_ code: UInt8, _ range: Range<Int>, overload: UInt8) -> String? {
        if case .text(let name)? = optionValue(code) { return name }
        // Options may take the place of the text.
        guard layerContents.count >= range.upperBound, (option(52)?.first ?? 0) & overload == 0 else { return nil }
        let field = layerContents.dropFirst(range.lowerBound).prefix(range.count).prefix { $0 != 0 }
        return field.isEmpty ? nil : String(decoding: field, as: UTF8.self)
    }
}
