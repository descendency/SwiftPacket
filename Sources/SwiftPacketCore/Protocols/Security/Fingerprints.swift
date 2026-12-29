import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// Modern flow/handshake fingerprints. JA3/JA3S already live on the TLS hello
// types; this adds the JA4 family, SSH's HASSH, and the Community ID flow hash.

private func ja4Version(_ version: UInt16) -> String {
    switch version {
    case 0x0304: return "13"
    case 0x0303: return "12"
    case 0x0302: return "11"
    case 0x0301: return "10"
    case 0x0300: return "s3"
    case 0xFEFC: return "d3"
    case 0xFEFD: return "d2"
    case 0xFEFF: return "d1"
    default: return "00"
    }
}

/// What JA4 writes instead of the hash of an empty list.
private let ja4EmptyHash = "000000000000"

extension BufferWriter {
    /// Appends a JA4 count: two digits, at most 99.
    fileprivate mutating func appendJA4Count(_ count: Int) {
        if count < 10 { append("0") }
        appendDecimal(UInt64(min(count, 99)))
    }

    /// Appends the first and the last character of an ALPN value, or of its
    /// hexadecimal form if they are not both letters or digits.
    fileprivate mutating func appendJA4ALPN(_ value: Data?) {
        guard let value, let first = value.first, let last = value.last else {
            append("00")
            return
        }
        func isAlphanumeric(_ byte: UInt8) -> Bool {
            (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
        }
        if isAlphanumeric(first), isAlphanumeric(last) {
            append(first)
            append(last)
        } else {
            append(Self.hexDigit(first >> 4))
            append(Self.hexDigit(last & 15))
        }
    }

    /// Appends four digits per value, joined by commas, e.g. `1301,c02f`.
    fileprivate mutating func appendHexList(_ values: some Sequence<UInt16>) {
        append(values, separator: ",") { $0.appendHex($1) }
    }
}

/// Passes the `values` that `isIncluded` accepts to `body`, sorted.
private func withSorted(
    _ values: [UInt16], where isIncluded: (UInt16) -> Bool, _ body: (UnsafeMutableBufferPointer<UInt16>) -> Void
) {
    withUnsafeTemporaryAllocation(of: UInt16.self, capacity: values.count) { buffer in
        var count = 0
        for value in values where isIncluded(value) {
            buffer[count] = value
            count += 1
        }
        var included = UnsafeMutableBufferPointer(rebasing: buffer[..<count])
        included.sort()
        body(included)
    }
}

/// Transport prefix for JA4/JA4S fingerprints.
public enum JA4Transport: String, Sendable {
    /// TCP (TLS).
    case tcp = "t"
    /// QUIC (UDP).
    case quic = "q"
    /// DTLS (UDP).
    case dtls = "d"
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
    /// ALPN (`0x0010`). DTLS versions are written `d1`, `d2` and `d3`, so a
    /// DTLS 1.3 fingerprint starts with `dd3`. When `signatureAlgorithms` is
    /// empty, no trailing `_` is appended to the `c` hash input (per FoxIO JA4
    /// specification).
    public func ja4(transport: JA4Transport) -> String {
        // DTLS versions count downward (0xFEFF is 1.0, 0xFEFD is 1.2, 0xFEFC is 1.3).
        var version: UInt16?
        for offered in supportedVersions where !isGREASE(offered) {
            guard let best = version else {
                version = offered
                continue
            }
            version = transport == .dtls ? min(best, offered) : max(best, offered)
        }
        let count = { (values: [UInt16]) in values.reduce(0) { $0 + (isGREASE($1) ? 0 : 1) } }

        return BufferWriter.string(capacity: 36) { text in
            text.append(transport.rawValue)
            text.append(ja4Version(version ?? legacyVersion))
            text.append(extensionTypes.contains(0x0000) ? "d" : "i")
            text.appendJA4Count(count(cipherSuites))
            text.appendJA4Count(count(extensionTypes))
            text.appendJA4ALPN(firstALPNValue)

            // Section b: sorted ciphers.
            text.append("_")
            withSorted(cipherSuites, where: { !isGREASE($0) }) { ciphers in
                if ciphers.isEmpty {
                    text.append(ja4EmptyHash)
                } else {
                    text.appendSHA256Prefix(capacity: 5 * ciphers.count) { $0.appendHexList(ciphers) }
                }
            }

            // Section c: sorted extensions (minus SNI/ALPN) [+ "_" + sig algs in order].
            text.append("_")
            let hasAlgorithms = count(signatureAlgorithms) > 0
            withSorted(extensionTypes, where: { !isGREASE($0) && $0 != 0x0000 && $0 != 0x0010 }) { extensions in
                guard !extensions.isEmpty || hasAlgorithms else {
                    text.append(ja4EmptyHash)
                    return
                }
                text.appendSHA256Prefix(capacity: 5 * (extensions.count + signatureAlgorithms.count) + 1) { list in
                    list.appendHexList(extensions)
                    if hasAlgorithms {
                        list.append("_")
                        list.appendHexList(signatureAlgorithms.lazy.filter { !isGREASE($0) })
                    }
                }
            }
        }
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
        BufferWriter.string(capacity: 25) { text in
            text.append(transport.rawValue)
            text.append(ja4Version(supportedVersion ?? legacyVersion))
            text.appendJA4Count(extensionTypes.count)
            text.appendJA4ALPN(alpnValue)
            text.append("_")
            text.appendHex(cipherSuite)
            text.append("_")
            if extensionTypes.isEmpty {
                text.append(ja4EmptyHash)
            } else {
                text.appendSHA256Prefix(capacity: 5 * extensionTypes.count) { $0.appendHexList(extensionTypes) }
            }
        }
    }
}

extension SSHKEXInit {
    /// The HASSH fingerprint of an SSH client's KEXINIT: the MD5 of
    /// `kex;ciphers;macs;compression` using the client-to-server lists.
    public var hassh: String {
        Self.hassh(
            kexAlgorithms, encryptionAlgorithmsClientToServer, macAlgorithmsClientToServer,
            compressionAlgorithmsClientToServer)
    }

    /// The HASSH-Server fingerprint of an SSH server's KEXINIT: the MD5 of
    /// `kex;ciphers;macs;compression` using the server-to-client lists.
    public var hasshServer: String {
        Self.hassh(
            kexAlgorithms, encryptionAlgorithmsServerToClient, macAlgorithmsServerToClient,
            compressionAlgorithmsServerToClient)
    }

    private static func hassh(_ lists: [String]...) -> String {
        let capacity = lists.reduce(0) { $1.reduce($0 + 1) { $0 + $1.utf8.count + 1 } }
        return BufferWriter.md5(capacity: capacity) { text in
            text.append(lists, separator: ";") { text, names in
                text.append(names, separator: ",") { $0.append($1) }
            }
        }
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

        let kind: Endpoint.Kind = sourceIP.count == 4 ? .ipv4 : .ipv6
        var ports: Flow?
        if let sourcePort, let destinationPort {
            ports = Flow(source: Endpoint(port: sourcePort), destination: Endpoint(port: destinationPort))
        }
        return compute(
            proto: proto,
            network: Flow(
                source: Endpoint(kind: kind, bytes: sourceIP),
                destination: Endpoint(kind: kind, bytes: destinationIP)),
            transport: ports, icmp: icmpType.map { ($0, icmpCode ?? 0) }, seed: seed)
    }

    static func compute(
        proto: IPProtocol, network: Flow, transport: Flow?, icmp: (type: UInt8, code: UInt8)?, seed: UInt16
    ) -> String {
        var ports: (source: UInt16, destination: UInt16)?
        var isOneWay = false
        switch proto {
        case .icmp, .icmpv6:
            if let icmp {
                let folded = icmpPortEquivalents(type: icmp.type, code: icmp.code, isICMPv6: proto == .icmpv6)
                ports = (folded.source, folded.destination)
                isOneWay = folded.isOneWay
            }
        case .tcp, .udp, .sctp:
            if let source = transport?.source.port, let destination = transport?.destination.port {
                ports = (source, destination)
            }
        default:
            break
        }

        // Both directions hash the lower address (then port) first.
        var (first, second) = (network.source, network.destination)
        if !isOneWay {
            let isReversed =
                Endpoint.precedes(second, first)
                || (first == second && ports.map { $0.destination < $0.source } ?? false)
            if isReversed {
                swap(&first, &second)
                ports = ports.map { ($0.destination, $0.source) }
            }
        }

        let digest = BufferWriter.withBytes(capacity: 8 + first.byteCount + second.byteCount) { bytes in
            bytes.append(bigEndian: seed)
            first.write(to: &bytes)
            second.write(to: &bytes)
            bytes.append(proto.rawValue)
            bytes.append(0 as UInt8)  // padding
            if let ports {
                bytes.append(bigEndian: ports.source)
                bytes.append(bigEndian: ports.destination)
            }
        } _: { bytes in
            var hash = Insecure.SHA1()
            hash.update(bufferPointer: bytes)
            return hash.finalize()
        }
        return BufferWriter.string(capacity: 30) { text in
            text.append("1:")
            digest.withUnsafeBytes { text.appendBase64($0) }
        }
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
        CommunityID.compute(proto: proto, network: network, transport: transport, icmp: nil, seed: seed)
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
        guard let flow = pairedFlow, let proto = flow.proto else { return nil }

        var icmp: (UInt8, UInt8)?
        if proto == .icmp {
            icmp = layer(ICMPv4.self).map { ($0.type, $0.code) }
        } else if proto == .icmpv6 {
            icmp = layer(ICMPv6.self).map { ($0.type, $0.code) }
        }
        return CommunityID.compute(
            proto: proto, network: flow.network, transport: flow.transport, icmp: icmp, seed: seed)
    }
}

// MARK: - JA4T / JA4TS (TCP SYN / SYN-ACK Fingerprints — SP-20)

extension TCP {
    /// FoxIO JA4T TCP SYN fingerprint: `<window>_<option_kinds>_<mss>_<wscale>`.
    ///
    /// Pure function of the TCP header (intended for SYN segments). Missing
    /// options, MSS, or window scale render as `"00"`. The End of Option List
    /// and the zero padding after it count as one option `0` per byte.
    public var ja4t: String {
        let opts = parsedOptions
        let parsedLength = opts.reduce(0) { $0 + ($1.kind == 1 ? 1 : 2 + $1.data.count) }
        let endOfListCount = options.dropFirst(parsedLength).prefix { $0 == 0 }.count
        let kinds = opts.map { String($0.kind) } + Array(repeating: "0", count: endOfListCount)
        let optStr = kinds.isEmpty ? "00" : kinds.joined(separator: "-")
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

extension BufferWriter {
    fileprivate mutating func appendJA4XHash(_ encodedOIDs: some Collection<Data>) {
        guard !encodedOIDs.isEmpty else {
            append(ja4EmptyHash)
            return
        }
        appendSHA256Prefix(capacity: encodedOIDs.reduce(0) { $0 + 2 * $1.count + 1 }) { text in
            text.append(encodedOIDs, separator: ",") { text, oid in
                oid.withUnsafeBytes { for byte in $0 { text.appendHex(byte) } }
            }
        }
    }
}

extension X509Certificate {
    /// FoxIO JA4X X.509 certificate fingerprint:
    /// `<issuer_rdn_oids_hash>_<subject_rdn_oids_hash>_<extension_oids_hash>`.
    ///
    /// Each section is the first 12 hex characters of the SHA-256 of the
    /// comma-joined DER-encoded OID hex strings (in wire order), or
    /// `"000000000000"` when that list is empty.
    public var ja4x: String {
        BufferWriter.string(capacity: 38) { text in
            text.appendJA4XHash(issuer.attributes.lazy.map(\.encodedOID))
            text.append("_")
            text.appendJA4XHash(subject.attributes.lazy.map(\.encodedOID))
            text.append("_")
            text.appendJA4XHash(encodedExtensionOIDs)
        }
    }
}

// MARK: - JA4H (HTTP Client Fingerprint — SP-22)

/// The cookies of a request, with the spaces around names and values removed.
private struct CookieList {
    struct Cookie {
        var name: Range<Int>
        /// `name=value`, or the name alone if there was no `=`.
        var pair: Range<Int>
    }

    private var text: [UInt8] = []
    private var cookies: [Cookie] = []

    var isEmpty: Bool { cookies.isEmpty }
    /// Enough room for all names or pairs and the commas in between.
    var capacity: Int { text.count + cookies.count }

    mutating func add(header value: String) {
        func trimmed(_ bytes: Substring.UTF8View) -> Substring.UTF8View {
            let isSpace = { (byte: UInt8) in byte == 0x20 || byte == 0x09 }
            var rest = bytes.drop(while: isSpace)
            while let last = rest.last, isSpace(last) { rest.removeLast() }
            return rest
        }
        for part in value.utf8.split(separator: UInt8(ascii: ";")) {
            let equals = part.firstIndex(of: UInt8(ascii: "="))
            let name = trimmed(part[..<(equals ?? part.endIndex)])
            guard !name.isEmpty else { continue }
            let start = text.count
            text.append(contentsOf: name)
            let nameEnd = text.count
            if let equals {
                text.append(UInt8(ascii: "="))
                text.append(contentsOf: trimmed(part[part.index(after: equals)...]))
            }
            cookies.append(Cookie(name: start..<nameEnd, pair: start..<text.count))
        }
    }

    func write(_ part: KeyPath<Cookie, Range<Int>>, to writer: inout BufferWriter) {
        let sorted = cookies.map { $0[keyPath: part] }.sorted {
            text[$0].lexicographicallyPrecedes(text[$1])
        }
        text.withUnsafeBytes { bytes in
            writer.append(sorted, separator: ",") { $0.append(UnsafeRawBufferPointer(rebasing: bytes[$1])) }
        }
    }
}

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

        func lowercased(_ byte: UInt8) -> UInt8 { (0x41...0x5A).contains(byte) ? byte | 0x20 : byte }

        var cookies = CookieList()
        var hasCookie = false
        var hasReferer = false
        var headerNames: [String] = []
        // Only build a separate list when names must be sorted or excluded.
        let collect = sortHeaders || headers.contains {
            $0.name.equalsIgnoringASCIICase("Cookie") || $0.name.equalsIgnoringASCIICase("Referer")
        }
        if collect {
            headerNames.reserveCapacity(headers.count)
            for header in headers {
                if header.name.equalsIgnoringASCIICase("Cookie") {
                    hasCookie = true
                    cookies.add(header: header.value)
                } else if header.name.equalsIgnoringASCIICase("Referer") {
                    hasReferer = true
                } else {
                    headerNames.append(header.name)
                }
            }
            if sortHeaders { headerNames.sort() }
        }

        return BufferWriter.string(capacity: 51) { text in
            // The first two letters of the method, padded with zeros.
            var padding = 2
            for byte in method.utf8.prefix(2) where byte < 0x80 {
                text.append(lowercased(byte))
                padding -= 1
            }
            for _ in 0..<padding { text.append("0") }

            // "HTTP/1.1" is 11, "HTTP/2" is 20, and so on.
            switch version {
            case "HTTP/1.1": text.append("11")
            case "HTTP/1.0": text.append("10")
            case "HTTP/2", "HTTP/2.0": text.append("20")
            case "HTTP/3", "HTTP/3.0": text.append("30")
            case "HTTP/0.9": text.append("09")
            default: text.append("00")
            }
            text.append(hasCookie ? "c" : "n")
            text.append(hasReferer ? "r" : "n")
            text.appendJA4Count(collect ? headerNames.count : headers.count)

            // The first four letters and digits of the preferred language,
            // padded with zeros.
            padding = 4
            let languages = header("Accept-Language")?.utf8.drop { $0 == 0x2C || $0 == 0x3B }
            for byte in languages?.prefix(while: { $0 != 0x2C && $0 != 0x3B }) ?? "".utf8[...] {
                let letter = lowercased(byte)
                guard (0x30...0x39).contains(letter) || (0x61...0x7A).contains(letter) else { continue }
                text.append(letter)
                padding -= 1
                if padding == 0 { break }
            }
            for _ in 0..<padding { text.append("0") }

            text.append("_")
            if !collect && !headers.isEmpty {
                text.appendSHA256Prefix(capacity: headers.reduce(0) { $0 + $1.name.utf8.count + 1 }) { names in
                    names.append(headers, separator: ",") { $0.append($1.name) }
                }
            } else if headerNames.isEmpty {
                text.append(ja4EmptyHash)
            } else {
                text.appendSHA256Prefix(capacity: headerNames.reduce(0) { $0 + $1.utf8.count + 1 }) { names in
                    names.append(headerNames, separator: ",") { $0.append($1) }
                }
            }
            for part in [\CookieList.Cookie.name, \.pair] {
                text.append("_")
                if cookies.isEmpty {
                    text.append(ja4EmptyHash)
                } else {
                    text.appendSHA256Prefix(capacity: cookies.capacity) { cookies.write(part, to: &$0) }
                }
            }
        }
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
