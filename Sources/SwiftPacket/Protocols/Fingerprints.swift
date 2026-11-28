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
    case 0x0304, 0xFEFC: return "13"
    case 0x0303, 0xFEFD: return "12"
    case 0x0302: return "11"
    case 0x0301, 0xFEFF: return "10"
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

        // Section a: DTLS wire versions count downward (0xFEFF=1.0, 0xFEFD=1.2, 0xFEFC=1.3).
        let cleanVersions = supportedVersions.filter { !isGREASE($0) }
        let version: UInt16
        if transport == .dtls {
            version = cleanVersions.min() ?? legacyVersion
        } else {
            version = cleanVersions.max() ?? legacyVersion
        }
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

/// Computes Corelight Community ID v1 flow hashes (`1:<base64(SHA1)>`) from raw
/// 5-tuple inputs — a pure function of address bytes, protocol, and ports/ICMP
/// type+code so consumers working with neutral address types (like SwiftFlow)
/// can hash flows without building a `Packet`.
public enum CommunityID {
    /// Maps an ICMPv4 or ICMPv6 message `(type, code)` to its Community ID v1
    /// port-slot equivalents per the Corelight spec.
    ///
    /// Paired request/reply types return `(type, counterpart, isOneWay: false)`
    /// so both directions fold to one ID; unpaired types return
    /// `(type, code, isOneWay: true)`.
    public static func icmpPortEquivalents(
        type: UInt8, code: UInt8, isICMPv6: Bool
    ) -> (source: UInt16, destination: UInt16, isOneWay: Bool) {
        if let counterpart = isICMPv6 ? icmpv6Equivalent(type) : icmpv4Equivalent(type) {
            return (UInt16(type), UInt16(counterpart), false)
        }
        return (UInt16(type), UInt16(code), true)
    }

    /// Computes a Community ID v1 flow hash, or `nil` if `sourceIP` and
    /// `destinationIP` are not the same valid IP address family (both 4 bytes
    /// for IPv4 or both 16 bytes for IPv6).
    ///
    /// - Parameters:
    ///   - proto: IP protocol number. TCP (6), UDP (17), and SCTP (132) hash
    ///     ports when provided; ICMP (1) and ICMPv6 (58) fold `icmpType` /
    ///     `icmpCode` via ``icmpPortEquivalents(type:code:isICMPv6:)``; other
    ///     protocols hash the portless form.
    ///   - sourceIP: Raw network-order source IP bytes (4 or 16).
    ///   - destinationIP: Raw network-order destination IP bytes (4 or 16).
    ///   - sourcePort: Optional transport source port.
    ///   - destinationPort: Optional transport destination port.
    ///   - icmpType: Optional ICMP/ICMPv6 message type.
    ///   - icmpCode: Optional ICMP/ICMPv6 message code (defaults to 0 when `icmpType` is set).
    ///   - seed: Community ID seed (default `0`).
    public static func compute(
        proto: IPProtocol,
        sourceIP: [UInt8],
        destinationIP: [UInt8],
        sourcePort: UInt16? = nil,
        destinationPort: UInt16? = nil,
        icmpType: UInt8? = nil,
        icmpCode: UInt8? = nil,
        seed: UInt16 = 0
    ) -> String? {
        guard (sourceIP.count == 4 || sourceIP.count == 16),
            sourceIP.count == destinationIP.count
        else { return nil }

        if (proto == .icmp || proto == .icmpv6), let icmpType {
            let folded = icmpPortEquivalents(
                type: icmpType, code: icmpCode ?? 0, isICMPv6: proto == .icmpv6)
            return computeCommunityID(
                sourceIP: sourceIP, destinationIP: destinationIP, proto: proto,
                port1: folded.source, port2: folded.destination,
                oneWay: folded.isOneWay, seed: seed)
        }

        let portBearing: Set<IPProtocol> = [.tcp, .udp, .sctp]
        if portBearing.contains(proto), let sourcePort, let destinationPort {
            return computeCommunityID(
                sourceIP: sourceIP, destinationIP: destinationIP, proto: proto,
                port1: sourcePort, port2: destinationPort, oneWay: false, seed: seed)
        }

        return computeCommunityID(
            sourceIP: sourceIP, destinationIP: destinationIP, proto: proto,
            port1: nil, port2: nil, oneWay: false, seed: seed)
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

// MARK: - JA4T / JA4TS (TCP SYN / SYN-ACK Fingerprints — SP-20)

extension TCP {
    /// FoxIO JA4T TCP SYN fingerprint: `<window>_<option_kinds>_<mss>_<wscale>`.
    ///
    /// Pure function of the TCP header (intended for SYN segments). Missing
    /// options, MSS, or window scale render as `"00"`.
    public var ja4t: String {
        let opts = parsedOptions
        let optStr = opts.isEmpty ? "00" : opts.map { String($0.kind) }.joined(separator: "-")
        let mssStr = mss.map(String.init) ?? "00"
        let wsStr = windowScale.map(String.init) ?? "00"
        return "\(window)_\(optStr)_\(mssStr)_\(wsStr)"
    }

    /// FoxIO JA4TS TCP SYN-ACK fingerprint: `<window>_<option_kinds>_<mss>_<wscale>`.
    ///
    /// Pure function of the TCP SYN-ACK header (same structural format as ``ja4t``).
    public var ja4ts: String {
        ja4t
    }
}

// MARK: - JA4X (X.509 Certificate Fingerprint — SP-21)

private func derOIDHex(_ dottedOID: String) -> String? {
    let arcs = dottedOID.split(separator: ".").compactMap { UInt64($0) }
    guard arcs.count >= 2, arcs[0] <= 2 else { return nil }
    guard arcs[0] == 2 || arcs[1] < 40 else { return nil }
    var bytes: [UInt8] = []
    func appendVLQ(_ value: UInt64) {
        var chunks: [UInt8] = [UInt8(value & 0x7F)]
        var v = value >> 7
        while v > 0 {
            chunks.append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        bytes.append(contentsOf: chunks.reversed())
    }
    appendVLQ(arcs[0] * 40 + arcs[1])
    for arc in arcs.dropFirst(2) {
        appendVLQ(arc)
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
}

private func ja4xHashOIDs(_ oids: [String]) -> String {
    let hexList = oids.compactMap(derOIDHex)
    guard !hexList.isEmpty else { return "000000000000" }
    return sha256Prefix12(hexList.joined(separator: ","))
}

extension X509Certificate {
    /// FoxIO JA4X X.509 certificate fingerprint:
    /// `<issuer_rdn_oids_hash>_<subject_rdn_oids_hash>_<extension_oids_hash>`.
    ///
    /// Each section is the first 12 hex characters of the SHA-256 of the
    /// comma-joined DER-encoded OID hex strings (in wire order), or
    /// `"000000000000"` when that list is empty.
    public var ja4x: String {
        let issuerHash = ja4xHashOIDs(issuer.attributes.map(\.oid))
        let subjectHash = ja4xHashOIDs(subject.attributes.map(\.oid))
        let extHash = ja4xHashOIDs(extensionOIDs)
        return "\(issuerHash)_\(subjectHash)_\(extHash)"
    }
}

// MARK: - JA4H (HTTP Client Fingerprint — SP-22)

extension HTTPMessage {
    /// FoxIO JA4H HTTP client fingerprint (`<a>_<b>_<c>_<d>`), or `nil` for
    /// HTTP responses.
    ///
    /// Follows the FoxIO JA4H specification:
    /// - `a`: `<method2><version2><c|n><r|n><headerCount2><lang4>`
    /// - `b`: 12-char SHA-256 of comma-joined header names (excluding `Cookie`
    ///   and `Referer`), in wire order by default (pass `sortHeaders: true` if
    ///   a sorted-header variant is desired).
    /// - `c`: 12-char SHA-256 of comma-joined sorted cookie names.
    /// - `d`: 12-char SHA-256 of comma-joined sorted `name=value` cookie pairs.
    public var ja4h: String? {
        ja4h(sortHeaders: false)
    }

    /// Computes JA4H for an HTTP request message, optionally sorting header names
    /// in section `b`. Returns `nil` for responses.
    public func ja4h(sortHeaders: Bool) -> String? {
        guard case let .request(method, _, version) = kind else { return nil }

        // Method: first 2 ASCII characters lowercased, padded with '0' if < 2.
        let lowerMethod = method.lowercased()
        let method2: String
        if lowerMethod.count >= 2 {
            method2 = String(lowerMethod.prefix(2))
        } else {
            method2 = lowerMethod + String(repeating: "0", count: 2 - lowerMethod.count)
        }

        // HTTP version digits: "HTTP/1.1" -> "11", "HTTP/1.0" -> "10", "HTTP/2" -> "20", etc.
        let ver2: String
        if version.hasPrefix("HTTP/") {
            let suffix = version.dropFirst(5)
            switch suffix {
            case "1.1": ver2 = "11"
            case "1.0": ver2 = "10"
            case "2", "2.0": ver2 = "20"
            case "3", "3.0": ver2 = "30"
            case "0.9": ver2 = "09"
            default: ver2 = "00"
            }
        } else {
            ver2 = "00"
        }

        var hasCookie = false
        var hasReferer = false
        var countedHeaderNames: [String] = []
        var cookieEntries: [(name: String, pair: String)] = []

        for h in headers {
            if h.name.caseInsensitiveCompare("Cookie") == .orderedSame {
                hasCookie = true
                for rawPair in h.value.split(separator: ";") {
                    let trimmed = rawPair.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty else { continue }
                    if let eq = trimmed.firstIndex(of: "=") {
                        let cName = String(trimmed[..<eq]).trimmingCharacters(in: .whitespaces)
                        let cVal = String(trimmed[trimmed.index(after: eq)...]).trimmingCharacters(
                            in: .whitespaces)
                        if !cName.isEmpty {
                            cookieEntries.append((name: cName, pair: "\(cName)=\(cVal)"))
                        }
                    } else {
                        cookieEntries.append((name: trimmed, pair: trimmed))
                    }
                }
            } else if h.name.caseInsensitiveCompare("Referer") == .orderedSame {
                hasReferer = true
            } else {
                countedHeaderNames.append(h.name)
            }
        }

        let cookieFlag = hasCookie ? "c" : "n"
        let refererFlag = hasReferer ? "r" : "n"
        let headerCount2 = String(format: "%02d", min(countedHeaderNames.count, 99))

        // Primary Accept-Language: first 4 lowercased ASCII alphanumerics, padded with '0'.
        let lang4: String
        if let rawLang = header("Accept-Language") {
            let primary = rawLang.split(whereSeparator: { $0 == "," || $0 == ";" }).first ?? ""
            let alnum = primary.lowercased().filter { ch in
                guard let a = ch.asciiValue else { return false }
                return (0x30...0x39).contains(a) || (0x61...0x7A).contains(a)
            }
            if alnum.count >= 4 {
                lang4 = String(alnum.prefix(4))
            } else {
                lang4 = alnum + String(repeating: "0", count: 4 - alnum.count)
            }
        } else {
            lang4 = "0000"
        }

        let a = "\(method2)\(ver2)\(cookieFlag)\(refererFlag)\(headerCount2)\(lang4)"

        let bNames = sortHeaders ? countedHeaderNames.sorted() : countedHeaderNames
        let b =
            bNames.isEmpty
            ? "000000000000"
            : sha256Prefix12(bNames.joined(separator: ","))

        let c: String
        let d: String
        if cookieEntries.isEmpty {
            c = "000000000000"
            d = "000000000000"
        } else {
            let sortedNames = cookieEntries.map(\.name).sorted()
            let sortedPairs = cookieEntries.map(\.pair).sorted()
            c = sha256Prefix12(sortedNames.joined(separator: ","))
            d = sha256Prefix12(sortedPairs.joined(separator: ","))
        }

        return "\(a)_\(b)_\(c)_\(d)"
    }
}

// MARK: - JA4SSH Stateless Primitives (SP-23)

/// Stateless FoxIO JA4SSH formatting and mode-calculation primitives.
///
/// Multi-packet session windowing (e.g., 200-packet sampling intervals) belongs
/// in the stateful flow engine (such as SwiftFlow); SwiftPacket supplies the
/// canonical mode and formatting helpers.
public enum JA4SSH {
    /// Computes the statistical mode of non-zero SSH TCP payload lengths,
    /// breaking ties toward the smaller length per the FoxIO JA4SSH spec.
    /// Returns `0` when `lengths` contains no positive values.
    public static func mode(of lengths: [Int]) -> Int {
        var counts: [Int: Int] = [:]
        for length in lengths where length > 0 {
            counts[length, default: 0] += 1
        }
        var bestLen = 0
        var bestCount = 0
        for (len, count) in counts {
            if count > bestCount || (count == bestCount && len < bestLen) {
                bestCount = count
                bestLen = len
            }
        }
        return bestLen
    }

    /// Formats a FoxIO JA4SSH fingerprint string:
    /// `c<clientMode>s<serverMode>_c<clientPackets>s<serverPackets>_c<clientAckPackets>s<serverAckPackets>`.
    public static func fingerprint(
        clientModePacketLength: Int,
        serverModePacketLength: Int,
        clientPackets: Int,
        serverPackets: Int,
        clientAckPackets: Int,
        serverAckPackets: Int
    ) -> String {
        "c\(max(0, clientModePacketLength))s\(max(0, serverModePacketLength))"
            + "_c\(max(0, clientPackets))s\(max(0, serverPackets))"
            + "_c\(max(0, clientAckPackets))s\(max(0, serverAckPackets))"
    }
}
