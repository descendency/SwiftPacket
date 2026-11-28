import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// Modern flow/handshake fingerprints. JA3/JA3S already live on the TLS hello
// types; this adds the JA4 family, SSH's HASSH, and the Community ID flow hash.

private func sha256Prefix12(_ string: String) -> String {
    SHA256.hash(data: Data(string.utf8))
        .map { String(format: "%02x", $0) }
        .joined()
        .prefix(12)
        .description
}

private func ja4Version(_ version: UInt16) -> String {
    switch version {
    case 0x0304: return "13"
    case 0x0303: return "12"
    case 0x0302: return "11"
    case 0x0301: return "10"
    case 0x0300: return "s3"
    default: return "00"
    }
}

private func hex4(_ value: UInt16) -> String { String(format: "%04x", value) }

/// Transport prefix for JA4/JA4S fingerprints.
public enum JA4Transport: String, Sendable {
    /// TCP (TLS).
    case tcp = "t"
    /// QUIC (UDP).
    case quic = "q"
    /// DTLS (UDP).
    case dtls = "d"
}

private func ja4ALPN(_ value: String?) -> String {
    guard let value, let firstByte = value.utf8.first, let lastByte = value.utf8.last else {
        return "00"
    }
    let isAlnum: (UInt8) -> Bool = { b in
        (0x30...0x39).contains(b) || (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b)
    }
    if isAlnum(firstByte) && isAlnum(lastByte) {
        return "\(Character(UnicodeScalar(firstByte)))\(Character(UnicodeScalar(lastByte)))"
    }
    let firstHex = String(format: "%02x", firstByte)
    let lastHex = String(format: "%02x", lastByte)
    return "\(firstHex.first!)\(lastHex.last!)"
}

extension TLSClientHello {
    /// The JA4 TLS client fingerprint (FoxIO spec) over TCP (`t` prefix), e.g.
    /// `t13d0306h2_<12hex>_<12hex>`.
    public var ja4: String {
        ja4(transport: .tcp)
    }

    /// Computes the JA4 fingerprint for the specified transport (`.tcp`, `.quic`, `.dtls`).
    ///
    /// GREASE values are excluded, the cipher list is sorted for the `b` hash,
    /// and the extension list for the `c` hash excludes SNI (`0x0000`) and
    /// ALPN (`0x0010`). When `signatureAlgorithms` is empty, no trailing `_`
    /// is appended to the `c` hash input (per FoxIO JA4 specification).
    public func ja4(transport: JA4Transport) -> String {
        let ciphers = cipherSuites.filter { !isGREASE($0) }
        let extensions = extensionTypes.filter { !isGREASE($0) }

        // Section a.
        let version = supportedVersions.filter { !isGREASE($0) }.max() ?? legacyVersion
        let sni = serverName != nil ? "d" : "i"
        let cipherCount = String(format: "%02d", min(ciphers.count, 99))
        let extCount = String(format: "%02d", min(extensions.count, 99))
        let alpn = ja4ALPN(alpnProtocols.first)
        let a = "\(transport.rawValue)\(ja4Version(version))\(sni)\(cipherCount)\(extCount)\(alpn)"

        // Section b: sorted ciphers.
        let b =
            ciphers.isEmpty
            ? "000000000000"
            : sha256Prefix12(ciphers.sorted().map(hex4).joined(separator: ","))

        // Section c: sorted extensions (minus SNI/ALPN) [+ "_" + sig algs in order].
        let hashedExtensions = extensions.filter { $0 != 0x0000 && $0 != 0x0010 }.sorted()
        let c: String
        if hashedExtensions.isEmpty && signatureAlgorithms.isEmpty {
            c = "000000000000"
        } else {
            let extString = hashedExtensions.map(hex4).joined(separator: ",")
            if signatureAlgorithms.isEmpty {
                c = sha256Prefix12(extString)
            } else {
                let sigString = signatureAlgorithms.map(hex4).joined(separator: ",")
                c = sha256Prefix12("\(extString)_\(sigString)")
            }
        }

        return "\(a)_\(b)_\(c)"
    }
}

extension TLSServerHello {
    /// The JA4S TLS server fingerprint (FoxIO spec) over TCP (`t` prefix), e.g.
    /// `t120400_c02f_<12hex>`.
    public var ja4s: String {
        ja4s(transport: .tcp)
    }

    /// Computes the JA4S server fingerprint for the specified transport.
    public func ja4s(transport: JA4Transport) -> String {
        let version = supportedVersion ?? legacyVersion
        let extCount = String(format: "%02d", min(extensionTypes.count, 99))
        let alpn = ja4ALPN(alpnProtocol)
        let a = "\(transport.rawValue)\(ja4Version(version))\(extCount)\(alpn)"
        let b = hex4(cipherSuite)
        let c =
            extensionTypes.isEmpty
            ? "000000000000"
            : sha256Prefix12(extensionTypes.map(hex4).joined(separator: ","))
        return "\(a)_\(b)_\(c)"
    }
}

extension SSHKEXInit {
    /// The HASSH fingerprint of an SSH client's KEXINIT: the MD5 of
    /// `kex;ciphers;macs;compression` using the client-to-server lists.
    public var hassh: String {
        md5Hex(
            [
                kexAlgorithms.joined(separator: ","),
                encryptionAlgorithmsClientToServer.joined(separator: ","),
                macAlgorithmsClientToServer.joined(separator: ","),
                compressionAlgorithmsClientToServer.joined(separator: ","),
            ].joined(separator: ";"))
    }

    /// The HASSH-Server fingerprint of an SSH server's KEXINIT: the MD5 of
    /// `kex;ciphers;macs;compression` using the server-to-client lists.
    public var hasshServer: String {
        md5Hex(
            [
                kexAlgorithms.joined(separator: ","),
                encryptionAlgorithmsServerToClient.joined(separator: ","),
                macAlgorithmsServerToClient.joined(separator: ","),
                compressionAlgorithmsServerToClient.joined(separator: ","),
            ].joined(separator: ";"))
    }
}

/// Maps an ICMPv4 type to its Community ID v1 paired counterpart (Corelight spec).
private func icmpv4Equivalent(_ type: UInt8) -> UInt8? {
    switch type {
    case 8: return 0    // Echo Request <-> Echo Reply
    case 0: return 8
    case 13: return 14  // Timestamp <-> Timestamp Reply
    case 14: return 13
    case 15: return 16  // Info Request <-> Info Reply
    case 16: return 15
    case 17: return 18  // Address Mask Request <-> Reply
    case 18: return 17
    case 9: return 10   // Router Adv <-> Router Sol
    case 10: return 9
    default: return nil
    }
}

/// Maps an ICMPv6 type to its Community ID v1 paired counterpart (Corelight spec).
private func icmpv6Equivalent(_ type: UInt8) -> UInt8? {
    switch type {
    case 128: return 129  // Echo Request <-> Echo Reply
    case 129: return 128
    case 130: return 131  // MLD Listener Query <-> Report
    case 131: return 130
    case 133: return 134  // Router Sol <-> Router Adv
    case 134: return 133
    case 135: return 136  // Neighbor Sol <-> Neighbor Adv
    case 136: return 135
    case 139: return 140  // Node Info Query <-> Response
    case 140: return 139
    case 144: return 145  // Home Agent Address Discovery Request <-> Reply
    case 145: return 144
    case 146: return 147  // Mobile Prefix Sol <-> Adv
    case 147: return 146
    default: return nil
    }
}

private func computeCommunityID(
    sourceIP: [UInt8], destinationIP: [UInt8], proto: IPProtocol,
    port1: UInt16?, port2: UInt16?, oneWay: Bool = false, seed: UInt16 = 0
) -> String {
    let srcEndpoint = Endpoint(kind: sourceIP.count == 4 ? .ipv4 : .ipv6, bytes: sourceIP)
    let dstEndpoint = Endpoint(kind: destinationIP.count == 4 ? .ipv4 : .ipv6, bytes: destinationIP)
    let flip: Bool
    if oneWay {
        flip = false
    } else if Endpoint.precedes(dstEndpoint, srcEndpoint) {
        flip = true
    } else if srcEndpoint == dstEndpoint, let p1 = port1, let p2 = port2, p2 < p1 {
        flip = true
    } else {
        flip = false
    }

    let ipA = flip ? destinationIP : sourceIP
    let ipB = flip ? sourceIP : destinationIP
    let pA = flip ? port2 : port1
    let pB = flip ? port1 : port2

    var bytes = [UInt8]()
    bytes.append(UInt8(seed >> 8))
    bytes.append(UInt8(seed & 0xFF))
    bytes += ipA
    bytes += ipB
    bytes.append(proto.rawValue)
    bytes.append(0)  // padding

    if let pA, let pB {
        bytes.append(UInt8(pA >> 8))
        bytes.append(UInt8(pA & 0xFF))
        bytes.append(UInt8(pB >> 8))
        bytes.append(UInt8(pB & 0xFF))
    }

    let digest = Insecure.SHA1.hash(data: Data(bytes))
    return "1:" + Data(digest).base64EncodedString()
}

extension ConnectionKey {
    /// The Community ID flow hash (v1) for this connection, given its L4
    /// protocol. Deterministic and direction-insensitive, matching Zeek /
    /// Suricata so flows correlate across tools.
    ///
    /// - Parameters:
    ///   - proto: the IP protocol (TCP/UDP/SCTP contribute ports per spec;
    ///     others do not).
    ///   - seed: the Community ID seed (default 0).
    public func communityID(proto: IPProtocol, seed: UInt16 = 0) -> String {
        let portBearing: Set<IPProtocol> = [.tcp, .udp, .sctp]
        let p1: UInt16?
        let p2: UInt16?
        if portBearing.contains(proto), let transport {
            p1 = transport.source.port
            p2 = transport.destination.port
        } else {
            p1 = nil
            p2 = nil
        }
        return computeCommunityID(
            sourceIP: network.source.bytes, destinationIP: network.destination.bytes,
            proto: proto, port1: p1, port2: p2, seed: seed)
    }

    /// Computes Community ID v1 using the protocol stored in this key, or `nil`
    /// if ``proto`` was not set.
    public func communityID(seed: UInt16 = 0) -> String? {
        guard let proto else { return nil }
        return communityID(proto: proto, seed: seed)
    }
}

extension Packet {
    /// The Community ID flow hash (v1) for this packet's connection, or `nil`
    /// if it has no IP layer. Supports TCP, UDP, SCTP, ICMPv4, ICMPv6 (with
    /// request/reply type pairing per the Corelight spec), and arbitrary IP
    /// protocols.
    public func communityID(seed: UInt16 = 0) -> String? {
        guard let networkFlow, let proto = ipProtocol else { return nil }

        if proto == .icmp, let icmp = layer(ICMPv4.self) {
            let p1 = UInt16(icmp.type)
            if let eq = icmpv4Equivalent(icmp.type) {
                return computeCommunityID(
                    sourceIP: networkFlow.source.bytes, destinationIP: networkFlow.destination.bytes,
                    proto: .icmp, port1: p1, port2: UInt16(eq), oneWay: false, seed: seed)
            }
            return computeCommunityID(
                sourceIP: networkFlow.source.bytes, destinationIP: networkFlow.destination.bytes,
                proto: .icmp, port1: p1, port2: UInt16(icmp.code), oneWay: true, seed: seed)
        }

        if proto == .icmpv6, let icmp6 = layer(ICMPv6.self) {
            let p1 = UInt16(icmp6.type)
            if let eq = icmpv6Equivalent(icmp6.type) {
                return computeCommunityID(
                    sourceIP: networkFlow.source.bytes, destinationIP: networkFlow.destination.bytes,
                    proto: .icmpv6, port1: p1, port2: UInt16(eq), oneWay: false, seed: seed)
            }
            return computeCommunityID(
                sourceIP: networkFlow.source.bytes, destinationIP: networkFlow.destination.bytes,
                proto: .icmpv6, port1: p1, port2: UInt16(icmp6.code), oneWay: true, seed: seed)
        }

        guard let connectionKey else { return nil }
        return connectionKey.communityID(proto: proto, seed: seed)
    }
}
