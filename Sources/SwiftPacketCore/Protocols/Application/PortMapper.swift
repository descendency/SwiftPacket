import Foundation

// MARK: - Port mapper and rpcbind (RFC 1833, program 100000)

/// What the port mapper tells of one service.
public struct RPCBinding: Sendable, Hashable {
    public let program: UInt32
    public let version: UInt32
    /// `tcp`, `udp`, `tcp6`, `udp6`, or another name of a transport.
    public var network: String
    /// The port, and the address if the service has one of its own. `nil` for a transport without
    /// ports, such as a local socket, whose name is then in ``universalAddress``.
    public var port: UInt16?
    public var address: String?
    /// The address in the form of versions 3 and 4, such as `10.0.0.1.8.1`.
    public var universalAddress: String?
    public var owner: String?
}

/// What a client asks the port mapper.
public enum PortMapperCall: Sendable, Hashable {
    case null
    case set(RPCBinding)
    case unset(RPCBinding)
    /// `GETPORT` of version 2, and `GETADDR` and `GETVERSADDR` of the later ones.
    case lookup(RPCBinding)
    case dump
    /// Calls a procedure of another service without asking for its port first.
    case indirect(program: UInt32, version: UInt32, procedure: UInt32, arguments: Data)
    /// `GETADDRLIST`, which wants the addresses for all transports.
    case addressList(RPCBinding)
    case other(Data)

    public init(version: UInt32, procedure: UInt32, _ arguments: Data) throws {
        var reader = ByteReader(arguments)
        switch (version, procedure) {
        case (_, 0): self = .null
        case (_, 1): self = .set(try reader.readBinding(version))
        case (_, 2): self = .unset(try reader.readBinding(version))
        case (_, 3), (4, 9): self = .lookup(try reader.readBinding(version))
        case (_, 4): self = .dump
        case (_, 5), (4, 10):
            self = .indirect(
                program: try reader.readUInt32(), version: try reader.readUInt32(), procedure: try reader.readUInt32(),
                arguments: try reader.readXDROpaque())
        case (4, 11): self = .addressList(try reader.readBinding(version))
        default: self = .other(reader.readRemaining())
        }
    }

    /// The name of a procedure in RFC 1833, `nil` for an unknown one.
    public static func name(version: UInt32, procedure: UInt32) -> String? {
        let names: [String] =
            version == 2
            ? ["NULL", "SET", "UNSET", "GETPORT", "DUMP", "CALLIT"]
            : [
                "NULL", "SET", "UNSET", "GETADDR", "DUMP", version == 3 ? "CALLIT" : "BCAST", "GETTIME", "UADDR2TADDR",
                "TADDR2UADDR",
            ] + (version == 4 ? ["GETVERSADDR", "INDIRECT", "GETADDRLIST", "GETSTAT"] : [])
        return names.indices.contains(Int(procedure)) ? names[Int(procedure)] : nil
    }
}

/// What the port mapper answers.
public enum PortMapperReply: Sendable, Hashable {
    case null
    /// Whether it did what the client asked.
    case done(Bool)
    /// Where the service is. Port 0 and an empty address mean that it is not registered.
    case port(UInt16)
    case address(String)
    case bindings([RPCBinding])
    /// The port or address of the service that was called, and its results.
    case indirect(port: UInt16?, address: String?, results: Data)
    /// Seconds since 1970.
    case time(UInt32)
    case other(Data)

    public init(version: UInt32, procedure: UInt32, _ results: Data) throws {
        var reader = ByteReader(results)
        switch (version, procedure) {
        case (_, 0): self = .null
        case (_, 1), (_, 2): self = .done(try reader.readXDRBool())
        case (2, 3): self = .port(UInt16(truncatingIfNeeded: try reader.readUInt32()))
        case (_, 3), (4, 9): self = .address(try reader.readXDRText())
        case (_, 4): self = .bindings(try reader.readXDRList { try $0.readBinding(version) })
        case (2, 5):
            self = .indirect(
                port: UInt16(truncatingIfNeeded: try reader.readUInt32()), address: nil, results: try reader.readXDROpaque())
        case (_, 5), (4, 10):
            let address = try reader.readXDRText()
            self = .indirect(
                port: RPCBinding.split(address)?.port, address: address, results: try reader.readXDROpaque())
        case (_, 6): self = .time(try reader.readUInt32())
        default: self = .other(reader.readRemaining())
        }
    }
}

extension RPCBinding {
    /// The address and the port in an address of versions 3 and 4, whose last two numbers are
    /// the two bytes of the port.
    public static func split(_ universal: String) -> (address: String, port: UInt16)? {
        let parts = universal.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 3, let high = UInt8(parts[parts.count - 2]), let low = UInt8(parts[parts.count - 1])
        else { return nil }
        return (parts.dropLast(2).joined(separator: "."), UInt16(high) << 8 | UInt16(low))
    }
}

extension ByteReader {
    fileprivate mutating func readBinding(_ version: UInt32) throws -> RPCBinding {
        let (program, number) = (try readUInt32(), try readUInt32())
        if version == 2 {
            let transport = try readUInt32()
            let network = transport == 6 ? "tcp" : transport == 17 ? "udp" : String(transport)
            let port = UInt16(truncatingIfNeeded: try readUInt32())
            return RPCBinding(program: program, version: number, network: network, port: port)
        }
        let (network, universal, owner) = (try readXDRText(), try readXDRText(), try readXDRText())
        let place = RPCBinding.split(universal)
        return RPCBinding(
            program: program, version: number, network: network, port: place?.port, address: place?.address,
            universalAddress: universal, owner: owner)
    }
}
