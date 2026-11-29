import Cpcap
import Foundation
import SwiftPacketCore

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// An IP address assigned to a network interface (IPv4 or IPv6).
public enum InterfaceIPAddress: Sendable, Hashable, CustomStringConvertible {
    case ipv4(IPv4Address)
    case ipv6(IPv6Address)

    public var description: String {
        switch self {
        case .ipv4(let addr): return addr.description
        case .ipv6(let addr): return addr.description
        }
    }
}

/// One address assignment reported by libpcap for an interface (`pcap_addr_t`).
public struct InterfaceAddress: Sendable, Hashable {
    public let address: InterfaceIPAddress
    public let netmask: InterfaceIPAddress?
    public let broadcast: InterfaceIPAddress?
    public let destination: InterfaceIPAddress?
}

/// A network interface discovered via libpcap, suitable for opening a
/// ``LiveCapture``.
public struct Interface: Sendable, Hashable {
    /// The interface name to pass to ``LiveCapture`` (for example `"en0"`).
    public let name: String
    /// A human-friendly description, when libpcap provides one.
    public let descriptionText: String?
    /// Whether this is a loopback interface.
    public let isLoopback: Bool
    /// Whether the interface is administratively up.
    public let isUp: Bool
    /// Whether the interface is running (link present).
    public let isRunning: Bool
    /// IPv4 and IPv6 addresses currently assigned to this interface.
    public let addresses: [InterfaceAddress]
}

/// Enumerates capture-capable network interfaces.
public enum Devices {
    /// Lists the available capture interfaces.
    /// - Throws: ``PcapError`` if enumeration fails.
    public static func all() throws -> [Interface] {
        var list: UnsafeMutablePointer<pcap_if_t>?
        let (status, message) = withPcapErrorBuffer { errbuf in
            pcap_findalldevs(&list, errbuf)
        }
        guard status == 0 else {
            throw PcapError(
                kind: PcapError.Kind(pcapStatus: status),
                message: message.isEmpty ? "pcap_findalldevs failed" : message, code: status)
        }
        defer {
            if let list { pcap_freealldevs(list) }
        }

        var interfaces: [Interface] = []
        var cursor = list
        while let device = cursor?.pointee {
            let flags = device.flags
            var addresses: [InterfaceAddress] = []
            var addrCursor = device.addresses
            while let entry = addrCursor?.pointee {
                if let ip = parseSockaddr(entry.addr) {
                    addresses.append(
                        InterfaceAddress(
                            address: ip,
                            netmask: parseSockaddr(entry.netmask),
                            broadcast: parseSockaddr(entry.broadaddr),
                            destination: parseSockaddr(entry.dstaddr)
                        )
                    )
                }
                addrCursor = entry.next
            }
            interfaces.append(
                Interface(
                    name: device.name.map { String(cString: $0) } ?? "",
                    descriptionText: device.description.map { String(cString: $0) },
                    isLoopback: (flags & UInt32(PCAP_IF_LOOPBACK)) != 0,
                    isUp: (flags & UInt32(PCAP_IF_UP)) != 0,
                    isRunning: (flags & UInt32(PCAP_IF_RUNNING)) != 0,
                    addresses: addresses
                )
            )
            cursor = device.next
        }
        return interfaces
    }

    private static func parseSockaddr(_ pointer: UnsafeMutablePointer<sockaddr>?)
        -> InterfaceIPAddress?
    {
        guard let pointer else { return nil }
        let family = Int32(pointer.pointee.sa_family)
        if family == AF_INET {
            let raw = UnsafeRawPointer(pointer).load(as: sockaddr_in.self)
            let addr = UInt32(bigEndian: raw.sin_addr.s_addr)
            return .ipv4(IPv4Address(rawValue: addr))
        }
        if family == AF_INET6 {
            var raw = UnsafeRawPointer(pointer).load(as: sockaddr_in6.self)
            let data = withUnsafeBytes(of: &raw.sin6_addr) { Data($0) }
            if let v6 = IPv6Address(data) {
                return .ipv6(v6)
            }
        }
        return nil
    }
}
