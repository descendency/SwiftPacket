import Foundation

/// One DHCP option (a raw tag/value pair).
public struct DHCPOption: Sendable, Hashable {
    public let code: UInt8
    public let value: Data

    public init(code: UInt8, value: Data) {
        self.code = code
        self.value = value
    }
}

/// A DHCPv4 / BOOTP message (RFC 2131), UDP ports 67/68.
public struct DHCPv4: Layer {
    public static let layerType = LayerType.dhcpv4

    /// 1 = request (BOOTREQUEST), 2 = reply (BOOTREPLY).
    public let op: UInt8
    public let hardwareType: UInt8
    public let hops: UInt8
    public let transactionID: UInt32
    public let seconds: UInt16
    public let broadcast: Bool
    /// The client's current address (`ciaddr`).
    public let clientAddress: IPv4Address
    /// The address being offered/assigned (`yiaddr`).
    public let yourAddress: IPv4Address
    /// The next server (`siaddr`).
    public let serverAddress: IPv4Address
    /// The relay agent (`giaddr`).
    public let gatewayAddress: IPv4Address
    /// The client hardware address, trimmed to its declared length.
    public let clientHardwareAddress: Data
    /// All options in order (padding and end markers excluded), including
    /// those that option 52 (overload) places in the `file` and `sname` fields.
    /// An option split into several parts (RFC 3396) appears once per part;
    /// ``option(_:)`` joins them.
    public let options: [DHCPOption]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public init(
        op: UInt8 = 1,
        hardwareType: UInt8 = 1,
        hops: UInt8 = 0,
        transactionID: UInt32,
        seconds: UInt16 = 0,
        broadcast: Bool = false,
        clientAddress: IPv4Address = .any,
        yourAddress: IPv4Address = .any,
        serverAddress: IPv4Address = .any,
        gatewayAddress: IPv4Address = .any,
        clientHardwareAddress: Data = Data(),
        options: [DHCPOption] = []
    ) {
        self.op = op
        self.hardwareType = hardwareType
        self.hops = hops
        self.transactionID = transactionID
        self.seconds = seconds
        self.broadcast = broadcast
        self.clientAddress = clientAddress
        self.yourAddress = yourAddress
        self.serverAddress = serverAddress
        self.gatewayAddress = gatewayAddress
        self.clientHardwareAddress = clientHardwareAddress
        self.options = options
        self.bytes = Data()
    }

    fileprivate init(
        op: UInt8, hardwareType: UInt8, hops: UInt8, transactionID: UInt32, seconds: UInt16,
        broadcast: Bool, clientAddress: IPv4Address, yourAddress: IPv4Address,
        serverAddress: IPv4Address, gatewayAddress: IPv4Address, clientHardwareAddress: Data,
        options: [DHCPOption], bytes: Data
    ) {
        self.op = op
        self.hardwareType = hardwareType
        self.hops = hops
        self.transactionID = transactionID
        self.seconds = seconds
        self.broadcast = broadcast
        self.clientAddress = clientAddress
        self.yourAddress = yourAddress
        self.serverAddress = serverAddress
        self.gatewayAddress = gatewayAddress
        self.clientHardwareAddress = clientHardwareAddress
        self.options = options
        self.bytes = bytes
    }

    /// The value of the option with the given code. If the option appears more
    /// than once, the values are joined in order (RFC 3396).
    public func option(_ code: UInt8) -> Data? {
        guard var value = firstInstance(of: code) else { return nil }
        var isFirst = true
        for option in options where option.code == code {
            if !isFirst { value.append(option.value) }
            isFirst = false
        }
        return value
    }

    /// For options of a fixed length, which are never split: a repeated one is
    /// a duplicate.
    private func firstInstance(of code: UInt8) -> Data? {
        options.first { $0.code == code }?.value
    }

    /// The DHCP message type (option 53): 1 DISCOVER … 8 INFORM, and more for lease queries.
    public var messageType: UInt8? { option(53)?.first }

    public var messageTypeName: String {
        switch messageType {
        case 1: return "DISCOVER"
        case 2: return "OFFER"
        case 3: return "REQUEST"
        case 4: return "DECLINE"
        case 5: return "ACK"
        case 6: return "NAK"
        case 7: return "RELEASE"
        case 8: return "INFORM"
        case 9: return "FORCERENEW"
        case 10: return "LEASEQUERY"
        case 11: return "LEASEUNASSIGNED"
        case 12: return "LEASEUNKNOWN"
        case 13: return "LEASEACTIVE"
        case 14: return "BULKLEASEQUERY"
        case 15: return "LEASEQUERYDONE"
        case 16: return "ACTIVELEASEQUERY"
        case 17: return "LEASEQUERYSTATUS"
        case 18: return "TLS"
        default: return "BOOTP"
        }
    }

    /// The client MAC, when the hardware address is Ethernet-sized.
    public var clientMAC: MACAddress? { MACAddress(clientHardwareAddress) }
    /// The requested IP address (option 50).
    public var requestedAddress: IPv4Address? { firstInstance(of: 50).flatMap(IPv4Address.init) }
    /// The server identifier (option 54).
    public var serverIdentifier: IPv4Address? { firstInstance(of: 54).flatMap(IPv4Address.init) }
    /// The client hostname (option 12).
    public var hostname: String? {
        option(12).map { String(decoding: $0, as: UTF8.self) }
    }
    /// The lease time in seconds (option 51).
    public var leaseTime: UInt32? {
        guard let value = firstInstance(of: 51), value.count == 4 else { return nil }
        var reader = ByteReader(value)
        return try? reader.readUInt32()
    }
    /// Ordered DHCPv4 option codes present in this packet (useful for OS fingerprinting).
    public var optionSequence: [UInt8] {
        options.map(\.code)
    }
    /// The DHCPv4 Parameter Request List (option 55) option codes in wire order.
    public var parameterRequestList: [UInt8] {
        guard let raw = option(55) else { return [] }
        return Array(raw)
    }
    /// The Vendor Class Identifier (option 60) as UTF-8, if present.
    public var vendorClassIdentifier: String? {
        option(60).map { String(decoding: $0, as: UTF8.self) }
    }
    /// Fingerbank-format DHCPv4 fingerprint: comma-separated decimal option 55
    /// Parameter Request List (e.g. `"1,3,6,15,28,51,58,59"`), or `""` when
    /// option 55 is absent.
    public var fingerprint: String {
        parameterRequestList.map(String.init).joined(separator: ",")
    }
}

/// Decodes a DHCPv4/BOOTP message.
public struct DHCPv4Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let op = try reader.readUInt8()
        let hardwareType = try reader.readUInt8()
        let hardwareLength = Int(try reader.readUInt8())
        let hops = try reader.readUInt8()
        let transactionID = try reader.readUInt32()
        let seconds = try reader.readUInt16()
        let flags = try reader.readUInt16()
        let clientAddress = try reader.readIPv4Address()
        let yourAddress = try reader.readIPv4Address()
        let serverAddress = try reader.readIPv4Address()
        let gatewayAddress = try reader.readIPv4Address()
        let chaddr = try reader.readBytes(16)
        let serverName = try reader.readBytes(64)
        let bootFile = try reader.readBytes(128)

        // Options begin after the magic cookie 99.130.83.99.
        var options: [DHCPOption] = []
        if reader.remaining >= 4, try reader.readUInt32() == 0x6382_5363 {
            options = Self.parseOptions(&reader)
            // Overload: 1 = file, 2 = sname, 3 = both, read in that order
            // (RFC 2131 §4.1).
            let overload = options.first { $0.code == 52 }?.value.first ?? 0
            if overload == 1 || overload == 3 {
                var fieldReader = ByteReader(bootFile)
                options += Self.parseOptions(&fieldReader)
            }
            if overload == 2 || overload == 3 {
                var fieldReader = ByteReader(serverName)
                options += Self.parseOptions(&fieldReader)
            }
        }

        let layer = DHCPv4(
            op: op,
            hardwareType: hardwareType,
            hops: hops,
            transactionID: transactionID,
            seconds: seconds,
            broadcast: flags & 0x8000 != 0,
            clientAddress: clientAddress,
            yourAddress: yourAddress,
            serverAddress: serverAddress,
            gatewayAddress: gatewayAddress,
            clientHardwareAddress: chaddr.prefix(min(hardwareLength, 16)),
            options: options,
            bytes: data
        )
        return DecodeResult(layer: layer, next: .done)
    }

    private static func parseOptions(_ reader: inout ByteReader) -> [DHCPOption] {
        var options: [DHCPOption] = []
        while let code = try? reader.readUInt8() {
            if code == 0 { continue }  // pad
            if code == 255 { break }  // end
            guard let length = try? reader.readUInt8(),
                let value = try? reader.readBytes(Int(length))
            else { break }
            options.append(DHCPOption(code: code, value: value))
        }
        return options
    }
}

// MARK: - Serialization

extension DHCPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 300)
        writer.writeUInt8(op)
        writer.writeUInt8(hardwareType)
        writer.writeUInt8(UInt8(min(clientHardwareAddress.count, 16)))
        writer.writeUInt8(hops)
        writer.writeUInt32(transactionID)
        writer.writeUInt16(seconds)
        writer.writeUInt16(broadcast ? 0x8000 : 0)
        writer.writeUInt32(clientAddress.rawValue)
        writer.writeUInt32(yourAddress.rawValue)
        writer.writeUInt32(serverAddress.rawValue)
        writer.writeUInt32(gatewayAddress.rawValue)
        var chaddr = clientHardwareAddress.prefix(16)
        if chaddr.count < 16 { chaddr.append(Data(repeating: 0, count: 16 - chaddr.count)) }
        writer.writeBytes(chaddr)
        writer.writeBytes(Data(repeating: 0, count: 64 + 128))  // sname + file
        if !self.options.isEmpty {
            writer.writeUInt32(0x6382_5363)  // DHCP magic cookie
            for opt in self.options {
                // A value over 255 bytes is split into several options (RFC 3396).
                var rest = opt.value
                repeat {
                    let part = rest.prefix(255)
                    writer.writeUInt8(opt.code)
                    writer.writeUInt8(UInt8(part.count))
                    writer.writeBytes(part)
                    rest = rest.dropFirst(255)
                } while !rest.isEmpty
            }
            writer.writeUInt8(255)  // end option
        }
        buffer.prepend(writer.data)
    }
}
