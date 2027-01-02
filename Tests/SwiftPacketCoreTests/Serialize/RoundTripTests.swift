import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketTestSupport

// Decode ↔ serialize agreement for every `SerializableLayer`.
//
// Decoders and serializers are separate hand-written code; this table makes
// them agree. For each layer it checks:
//
//  1. bytes → decode → serialize (fix-ups off) reproduces the bytes, and so
//     does serializing a copy *rebuilt from the decoded fields* through the
//     public initializer (the field-based serializer, not the byte replay);
//  2. craft (random, boundary-ish field values) → serialize with fix-ups →
//     decode gives back every public field, and re-serializing the decoded
//     layer, with or without fix-ups, reproduces the same bytes;
//  3. where the layer carries a checksum, the serialized bytes validate.
//
// Layers that cannot be crafted (no public initializer) are decode-only:
// their serialization replays the captured bytes, which (1) verifies. Where a
// rebuild from fields is knowingly lossy, the vector says so (`.differs`), and
// the test fails if that ever stops being true, so the note stays honest.
//
// `completeness` fails when a new `SerializableLayer` conformance appears in
// the sources without a case here.

private let noFixups = SerializeOptions(fixLengths: false, computeChecksums: false)
private let fixups = SerializeOptions(fixLengths: true, computeChecksums: true)

// MARK: - Random field values

extension SplitMix64 {
    fileprivate mutating func u8() -> UInt8 { UInt8(truncatingIfNeeded: next()) }
    fileprivate mutating func u16() -> UInt16 { UInt16(truncatingIfNeeded: next()) }
    fileprivate mutating func u32() -> UInt32 { UInt32(truncatingIfNeeded: next()) }
    fileprivate mutating func u64() -> UInt64 { next() }
    fileprivate mutating func bool() -> Bool { next() & 1 == 1 }
    /// Uniform in `range`, but hitting both ends far more often than uniform
    /// sampling would (boundary values are where codecs disagree).
    fileprivate mutating func int(_ range: ClosedRange<Int>) -> Int {
        switch next() % 8 {
        case 0: return range.lowerBound
        case 1: return range.upperBound
        default:
            let span = UInt64(range.upperBound - range.lowerBound) + 1
            return range.lowerBound + Int(next() % span)
        }
    }
    fileprivate mutating func data(_ count: ClosedRange<Int>) -> Data {
        Data((0..<int(count)).map { _ in u8() })
    }
    fileprivate mutating func mac() -> MACAddress { MACAddress(rawValue: next() & 0xFFFF_FFFF_FFFF) }
    fileprivate mutating func ipv4() -> IPv4Address { IPv4Address(rawValue: u32()) }
    fileprivate mutating func ipv6() -> IPv6Address { IPv6Address(high: next(), low: next()) }
    fileprivate mutating func maybe<T>(_ make: (inout SplitMix64) -> T) -> T? {
        bool() ? make(&self) : nil
    }
    fileprivate mutating func pick<T>(_ values: [T]) -> T { values[Int(next() % UInt64(values.count))] }
}

// MARK: - Field comparison

/// A Data-aware structural rendering, so two values compare by content.
private func render(_ value: Any) -> String {
    if let data = value as? Data { return "Data\(Array(data))" }
    let mirror = Mirror(reflecting: value)
    switch mirror.displayStyle {
    case .optional:
        return mirror.children.first.map { "some(\(render($0.value)))" } ?? "nil"
    case .collection, .set:
        return "[" + mirror.children.map { render($0.value) }.joined(separator: ", ") + "]"
    case .dictionary:
        return "[" + mirror.children.map { render($0.value) }.sorted().joined(separator: ", ") + "]"
    case .struct, .class, .tuple, .enum:
        if mirror.children.isEmpty { return String(describing: value) }
        let inner = mirror.children.map { "\($0.label ?? "_"): \(render($0.value))" }
        return "\(type(of: value))(" + inner.joined(separator: ", ") + ")"
    default:
        return String(describing: value)
    }
}

private func fieldDifferences<L>(_ a: L, _ b: L, _ fields: [PartialKeyPath<L>]) -> [String] {
    fields.compactMap { path in
        let lhs = render(a[keyPath: path])
        let rhs = render(b[keyPath: path])
        return lhs == rhs ? nil : "\(path): \(lhs) ≠ \(rhs)"
    }
}

private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

// MARK: - The table

/// What rebuilding a decoded vector from its public fields gives.
private enum Rebuild {
    /// The field-based serializer reproduces the bytes exactly.
    case identical
    /// Knowingly lossy: the bytes carry something the public fields do not.
    case differs(String)
}

private struct Vector {
    let name: String
    let bytes: Data
    var rebuild: Rebuild = .identical
}

private protocol RoundTripCase {
    var typeName: String { get }
    /// Documented asymmetries (also listed in CHANGELOG `### Fixed` notes).
    var notes: [String] { get }
    var vectorCount: Int { get }
    var isCraftable: Bool { get }
    func checkBytes() throws -> [String]
    func checkCraft() throws -> [String]
}

private struct Case<L: Layer & SerializableLayer>: RoundTripCase {
    var decode: (Data) throws -> L
    var vectors: [Vector] = []
    /// Reconstructs the layer from its public fields via a public initializer.
    var rebuild: ((L) -> L)?
    /// A random layer and the payload bytes that follow it.
    var craft: ((inout SplitMix64) -> (layer: L, payload: Data))?
    var iterations = 300
    /// Public fields compared between crafted and decoded layers (fields the
    /// serializer fixes up, such as lengths and checksums, are left out here
    /// and covered by `fixed`).
    var fields: [PartialKeyPath<L>] = []
    /// Enclosing layers giving transport checksums their pseudo-header.
    var context: [any SerializableLayer] = []
    /// Checks a crafted layer's fix-ups (length/checksum) on the decoded copy.
    var fixed: ((_ decoded: L, _ wire: Data) -> [String])?
    var notes: [String] = []

    var typeName: String { String(describing: L.self) }
    var vectorCount: Int { vectors.count }
    var isCraftable: Bool { craft != nil }

    init(
        _ layerType: L.Type,
        decoder: (any LayerDecoder)? = nil,
        decode: ((Data) throws -> L)? = nil
    ) {
        if let decode {
            self.decode = decode
        } else {
            let decoder = decoder!
            self.decode = { data in
                let layer = try decoder.decode(data).layer
                guard let typed = layer as? L else {
                    throw DecodingError.malformed("decoded \(type(of: layer)), expected \(L.self)")
                }
                return typed
            }
        }
    }

    private func serialize(_ layer: L, payload: Data, options: SerializeOptions) throws -> Data {
        var buffer = SerializeBuffer()
        if !payload.isEmpty {
            try Payload(payload).serialize(into: &buffer, context: SerializationContext(), options: options)
        }
        try layer.serialize(into: &buffer, context: SerializationContext(layers: context), options: options)
        return buffer.bytes
    }

    func checkBytes() throws -> [String] {
        var issues: [String] = []
        for vector in vectors {
            let decoded = try decode(vector.bytes)
            let replayed = try serialize(decoded, payload: decoded.layerPayload, options: noFixups)
            if replayed != vector.bytes {
                issues.append("\(vector.name): decode→serialize \(hex(replayed)) ≠ \(hex(vector.bytes))")
            }
            guard let rebuild else { continue }
            let rebuilt = try serialize(rebuild(decoded), payload: decoded.layerPayload, options: noFixups)
            switch vector.rebuild {
            case .identical where rebuilt != vector.bytes:
                issues.append("\(vector.name): rebuilt from fields \(hex(rebuilt)) ≠ \(hex(vector.bytes))")
            case .differs(let why) where rebuilt == vector.bytes:
                issues.append("\(vector.name): documented as lossy (\(why)) but now round-trips; update the table")
            default:
                break
            }
        }
        return issues
    }

    func checkCraft() throws -> [String] {
        guard let craft else { return [] }
        var issues: [String] = []
        var rng = SplitMix64(seed: UInt64(truncatingIfNeeded: typeName.hashValueStable))
        for iteration in 0..<iterations {
            let (layer, payload) = craft(&rng)
            let wire = try serialize(layer, payload: payload, options: fixups)
            let decoded: L
            do {
                decoded = try decode(wire)
            } catch {
                issues.append("#\(iteration): crafted bytes \(hex(wire)) do not decode: \(error)")
                continue
            }
            var problems = fieldDifferences(layer, decoded, fields)
            if decoded.layerPayload != payload {
                problems.append("payload \(hex(decoded.layerPayload)) ≠ \(hex(payload))")
            }
            problems += fixed?(decoded, wire) ?? []
            for options in [noFixups, fixups] {
                let again = try serialize(decoded, payload: decoded.layerPayload, options: options)
                if again != wire {
                    problems.append(
                        "re-serialize (fixLengths \(options.fixLengths), checksums \(options.computeChecksums)) "
                            + "\(hex(again)) ≠ \(hex(wire))")
                }
            }
            if let rebuild {
                let rebuilt = try serialize(rebuild(decoded), payload: decoded.layerPayload, options: noFixups)
                if rebuilt != wire { problems.append("rebuilt from fields \(hex(rebuilt)) ≠ \(hex(wire))") }
            }
            if !problems.isEmpty {
                issues.append("#\(iteration) \(hex(wire)): " + problems.joined(separator: "; "))
                if issues.count >= 5 { break }
            }
        }
        return issues
    }
}

extension String {
    /// FNV-1a, so seeds do not change from run to run (`hashValue` does).
    fileprivate var hashValueStable: UInt64 {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in utf8 {
            hash = (hash ^ UInt64(byte)) &* 0x100_0000_01b3
        }
        return hash
    }
}

private func bytes(_ hexString: String) -> Data {
    let clean = hexString.filter { !$0.isWhitespace }
    var out = Data()
    var index = clean.startIndex
    while index < clean.endIndex {
        let next = clean.index(index, offsetBy: 2)
        out.append(UInt8(clean[index..<next], radix: 16)!)
        index = next
    }
    return out
}

/// Joins byte strings without a long `+` chain (which Swift 6.0 can be slow to type-check).
private func concat(_ parts: Data...) -> Data {
    parts.reduce(into: Data()) { $0.append($1) }
}

private func checksumOK(_ ok: Bool, _ what: String = "checksum") -> [String] {
    ok ? [] : ["\(what) does not validate"]
}

private let v4Source = IPv4Address(192, 0, 2, 1)
private let v4Destination = IPv4Address(198, 51, 100, 2)
private let v6Source = IPv6Address(string: "2001:db8::1")!
private let v6Destination = IPv6Address(string: "2001:db8::2")!

// MARK: - Cases

private func allCases() -> [any RoundTripCase] {
    var cases: [any RoundTripCase] = []

    // ---------------------------------------------------------------- Link
    var ethernet = Case(Ethernet.self, decoder: EthernetDecoder())
    ethernet.vectors = [Vector(name: "IPv4 frame", bytes: bytes("ffffffffffff 001122334455 0800 4500"))]
    ethernet.rebuild = { Ethernet(destination: $0.destination, source: $0.source, etherType: $0.etherType) }
    ethernet.craft = { r in
        (Ethernet(destination: r.mac(), source: r.mac(), etherType: EtherType(rawValue: UInt16(r.int(1536...0xFFFF)))),
         r.data(0...40))
    }
    ethernet.fields = [\.destination, \.source, \.etherType]
    cases.append(ethernet)

    var vlan = Case(Dot1Q.self, decoder: Dot1QDecoder())
    vlan.vectors = [Vector(name: "PCP 7, DEI, VID 4095", bytes: bytes("ffff 0800 45"))]
    vlan.rebuild = {
        Dot1Q(priority: $0.priority, dropEligible: $0.dropEligible, vlanID: $0.vlanID, etherType: $0.etherType)
    }
    vlan.craft = { r in
        (Dot1Q(priority: UInt8(r.int(0...7)), dropEligible: r.bool(), vlanID: UInt16(r.int(0...4095)),
               etherType: EtherType(rawValue: UInt16(r.int(1536...0xFFFF)))), r.data(0...20))
    }
    vlan.fields = [\.priority, \.dropEligible, \.vlanID, \.etherType]
    cases.append(vlan)

    var mpls = Case(MPLS.self, decoder: MPLSDecoder())
    mpls.vectors = [Vector(name: "two labels over IPv4", bytes: bytes("00010040 000641ff 45000014"))]
    mpls.rebuild = { MPLS(labels: $0.labels) }
    mpls.craft = { r in
        let count = r.int(1...4)
        let labels = (0..<count).map { i in
            MPLSLabel(label: r.u32() & 0xFFFFF, trafficClass: UInt8(r.int(0...7)), bottomOfStack: i == count - 1,
                      ttl: r.u8())
        }
        return (MPLS(labels: labels), r.bool() ? bytes("45000014") : Data())
    }
    mpls.fields = [\.labels]
    cases.append(mpls)

    var llc = Case(LLC.self, decoder: LLCDecoder())
    llc.vectors = [
        Vector(name: "SNAP IPv4", bytes: bytes("aaaa03 000000 0800 45")),
        Vector(name: "STP U-frame", bytes: bytes("424203 0000")),
        Vector(name: "I-frame, 2-byte control", bytes: bytes("f0f0 0a1b ff")),
        Vector(name: "I-frame whose 2-byte control looks like a U-frame", bytes: bytes("f0f0 0003 ff"),
               rebuild: .differs("control 0x0003 is ambiguous between a 1-byte U-frame and a 2-byte I-frame")),
    ]
    llc.rebuild = { LLC(dsap: $0.dsap, ssap: $0.ssap, control: $0.control, oui: $0.oui, snapType: $0.snapType) }
    llc.craft = { r in
        let snap = r.bool()
        // U-frames: 1-byte control with low bits 11; I/S-frames: 2 bytes, high byte's low bits not 11.
        let control: UInt16
        if r.bool() {
            control = UInt16(r.u8() | 0x03)
        } else {
            let high = UInt16(r.u8() & 0xFC) | UInt16(r.int(0...2))
            control = high << 8 | UInt16(r.u8())
        }
        let sap = snap ? UInt8(0xAA) : r.pick([0x42, 0xF0, 0xFE, 0x06])
        return (LLC(dsap: sap, ssap: sap, control: control, oui: snap ? r.u32() & 0xFF_FFFF : nil,
                    snapType: snap ? EtherType(rawValue: r.u16()) : nil), r.data(0...10))
    }
    llc.fields = [\.dsap, \.ssap, \.control, \.oui, \.snapType]
    llc.notes = ["LLC: a 2-byte I/S control field whose value is ≤ 0xFF with low bits 11 re-serializes as a 1-byte U-frame control (the field cannot express which form was on the wire)."]
    cases.append(llc)

    var arp = Case(ARP.self, decoder: ARPDecoder())
    arp.vectors = [
        Vector(name: "IPv4 request", bytes: bytes("0001 0800 06 04 0001 001122334455 c0000201 000000000000 c0000202")),
        Vector(name: "odd sizes", bytes: bytes("0006 86dd 02 03 0002 aabb 010203 ccdd 040506")),
    ]
    arp.rebuild = {
        ARP(hardwareType: $0.hardwareType, protocolType: $0.protocolType, operation: $0.operation,
            senderHardwareAddress: $0.senderHardwareAddress, senderProtocolAddress: $0.senderProtocolAddress,
            targetHardwareAddress: $0.targetHardwareAddress, targetProtocolAddress: $0.targetProtocolAddress)
    }
    arp.craft = { r in
        let hw = r.int(0...8)
        let proto = r.int(0...16)
        return (ARP(hardwareType: r.u16(), protocolType: r.u16(), operation: r.u16(),
                    senderHardwareAddress: r.data(hw...hw), senderProtocolAddress: r.data(proto...proto),
                    targetHardwareAddress: r.data(hw...hw), targetProtocolAddress: r.data(proto...proto)), Data())
    }
    arp.fields = [\.hardwareType, \.protocolType, \.hardwareSize, \.protocolSize, \.operation,
                  \.senderHardwareAddress, \.senderProtocolAddress, \.targetHardwareAddress, \.targetProtocolAddress]
    cases.append(arp)

    var loopback = Case(Loopback.self, decoder: LoopbackDecoder())
    loopback.vectors = [
        Vector(name: "host-order AF_INET", bytes: bytes("02000000 45")),
        Vector(name: "network-order AF_INET6 (OpenBSD DLT_LOOP)", bytes: bytes("0000001e 60"),
               rebuild: .differs("the header's byte order is not a field; crafted headers are little-endian")),
    ]
    loopback.rebuild = { Loopback(family: $0.family) }
    loopback.craft = { r in (Loopback(family: r.pick([2, 24, 28, 30, 10, 23])), r.data(0...10)) }
    loopback.fields = [\.family]
    loopback.notes = ["Loopback: big-endian (DLT_LOOP) headers decode, but a layer rebuilt from fields is written little-endian; decoded layers replay their bytes."]
    cases.append(loopback)

    var ppp = Case(PPP.self, decoder: PPPDecoder())
    ppp.vectors = [
        Vector(name: "IPv4", bytes: bytes("0021 45")),
        Vector(name: "HDLC-framed", bytes: bytes("ff03 0021 45"),
               rebuild: .differs("HDLC address/control bytes are not a field")),
        Vector(name: "compressed protocol", bytes: bytes("21 45"),
               rebuild: .differs("protocol-field compression is not a field")),
    ]
    ppp.rebuild = { PPP(protocolNumber: $0.protocolNumber) }
    ppp.craft = { r in
        // Valid PPP protocol numbers have an even high byte and an odd low byte.
        (PPP(protocolNumber: UInt16(r.u8() & 0xFE) << 8 | UInt16(r.u8() | 0x01)), r.data(0...10))
    }
    ppp.fields = [\.protocolNumber]
    ppp.notes = ["PPP: HDLC framing (FF 03) and 1-byte compressed protocol numbers decode, but a layer rebuilt from fields writes the plain 2-byte form; decoded layers replay their bytes."]
    cases.append(ppp)

    var pppoe = Case(PPPoE.self, decoder: PPPoEDecoder())
    pppoe.vectors = [Vector(name: "session", bytes: bytes("11 00 1234 0003 002145"))]
    pppoe.rebuild = {
        PPPoE(version: $0.version, type: $0.type, code: $0.code, sessionID: $0.sessionID, length: $0.length)
    }
    pppoe.craft = { r in
        (PPPoE(version: UInt8(r.int(0...15)), type: UInt8(r.int(0...15)), code: r.u8(), sessionID: r.u16()),
         r.data(0...40))
    }
    pppoe.fields = [\.version, \.type, \.code, \.sessionID]
    pppoe.fixed = { decoded, wire in decoded.length == wire.count - 6 ? [] : ["length \(decoded.length)"] }
    cases.append(pppoe)

    var eapol = Case(EAPOL.self, decoder: EAPOLDecoder())
    eapol.vectors = [
        Vector(name: "EAPOL-Start", bytes: bytes("01 01 0000")),
        Vector(name: "EAP packet", bytes: bytes("02 00 0005 0201000501")),
    ]
    eapol.notes = ["EAPOL: decode-only (no public initializer); serialization replays the captured header, patching the length when fixLengths is set."]
    cases.append(eapol)

    var stp = Case(STP.self, decoder: STPDecoder())
    stp.vectors = [
        Vector(name: "config BPDU",
               bytes: bytes("0000 00 00 00 8000001122334455 00000004 8000aabbccddeeff 8001 0000 1400 0200 0f00"))
    ]
    stp.notes = ["STP: decode-only (no public initializer); serialization replays the captured BPDU."]
    cases.append(stp)

    var lldp = Case(LLDP.self, decoder: LLDPDecoder())
    lldp.vectors = [
        Vector(name: "chassis, port, TTL, end",
               bytes: bytes("0207 04 001122334455 0404 05 657430 0602 0078 0000"))
    ]
    lldp.notes = ["LLDP: decode-only (no public initializer); serialization replays the captured TLVs."]
    cases.append(lldp)

    var cdp = Case(CDP.self, decoder: CDPDecoder())
    cdp.vectors = [Vector(name: "device ID", bytes: bytes("02 b4 0000 0001 0007 52310a"))]
    cdp.notes = ["CDP: decode-only (no public initializer); serialization replays the captured TLVs."]
    cases.append(cdp)

    var eap = Case(EAP.self, decoder: EAPDecoder())
    eap.vectors = [Vector(name: "identity response", bytes: bytes("02 01 000a 01 616c696365"))]
    eap.notes = ["EAP: decode-only (no public initializer); serialization replays the captured message."]
    cases.append(eap)

    var sll = Case(LinuxSLL.self, decoder: LinuxSLLDecoder())
    sll.vectors = [Vector(name: "outgoing IPv4", bytes: bytes("0004 0001 0006 001122334455 0000 0800 45"))]
    sll.notes = ["LinuxSLL: decode-only (no public initializer); serialization replays the captured header."]
    cases.append(sll)

    var pflog = Case(PFLog.self, decoder: PFLogDecoder())
    var pfHeader = Data([61, 2, 0, 1])  // length, AF_INET, pass, reason
    pfHeader += Data("en0".utf8)
    pfHeader += Data(repeating: 0, count: 13)  // ifname[16]
    pfHeader += Data(repeating: 0, count: 16)  // ruleset[16]
    pfHeader += Data([0, 0, 0, 7, 0xFF, 0xFF, 0xFF, 0xFF])  // rulenr, subrulenr
    pfHeader += Data(repeating: 0, count: 8)  // uid, pid
    pfHeader += Data(repeating: 0, count: 8)  // rule uid, rule pid
    pfHeader += Data([1, 0, 0, 0])  // dir, pad[3]
    pflog.vectors = [Vector(name: "pass in on en0", bytes: pfHeader + bytes("45"))]
    pflog.notes = ["PFLog: decode-only (no public initializer); serialization replays the captured header."]
    cases.append(pflog)

    var vnTag = Case(VNTag.self, decoder: VNTagDecoder())
    vnTag.vectors = [Vector(name: "from the switch, to a list", bytes: bytes("c005 a009 0800 45"))]
    vnTag.rebuild = {
        VNTag(
            isFromSwitch: $0.isFromSwitch, isPointer: $0.isPointer, destinationInterface: $0.destinationInterface,
            isLooped: $0.isLooped, version: $0.version, sourceInterface: $0.sourceInterface, etherType: $0.etherType)
    }
    vnTag.craft = { r in
        let (destination, source) = (UInt16(r.int(0...0x3FFF)), UInt16(r.int(0...0x0FFF)))
        let type = EtherType(rawValue: UInt16(r.int(1536...0xFFFF)))
        let tag = VNTag(
            isFromSwitch: r.bool(), isPointer: r.bool(), destinationInterface: destination, isLooped: r.bool(),
            version: UInt8(r.int(0...3)), sourceInterface: source, etherType: type)
        return (tag, r.data(0...20))
    }
    vnTag.fields = [
        \.isFromSwitch, \.isPointer, \.destinationInterface, \.isLooped, \.version, \.sourceInterface, \.etherType,
    ]
    cases.append(vnTag)

    var pbb = Case(PBB.self, decoder: PBBDecoder())
    pbb.vectors = [
        Vector(name: "service 66051", bytes: bytes("b8 010203")), Vector(name: "reserved bits", bytes: bytes("07 000001")),
    ]
    pbb.craft = { r in
        let service = UInt32(r.int(0...0xFF_FFFF))
        let tag = PBB(
            priority: UInt8(r.int(0...7)), isDropEligible: r.bool(), usesCustomerAddress: r.bool(), serviceID: service)
        return (tag, r.data(0...40))
    }
    pbb.fields = [\.priority, \.isDropEligible, \.usesCustomerAddress, \.serviceID]
    cases.append(pbb)

    var fddi = Case(FDDI.self, decoder: FDDIDecoder())
    fddi.vectors = [Vector(name: "LLC frame", bytes: bytes("50 ffffffffffff 001122334455 aaaa03"))]
    fddi.rebuild = { FDDI(frameControl: $0.frameControl, destination: $0.destination, source: $0.source) }
    fddi.craft = { r in (FDDI(frameControl: r.u8(), destination: r.mac(), source: r.mac()), r.data(0...40)) }
    fddi.fields = [\.frameControl, \.destination, \.source]
    cases.append(fddi)

    var nflog = Case(NFLog.self, decoder: NFLogDecoder())
    nflog.vectors = [
        Vector(name: "group 42 with a prefix", bytes: bytes("02 00 002a 0700 0a00 412000 00 0500 0900 45"))
    ]
    nflog.notes = ["NFLog: decode-only (no public initializer); serialization replays the captured header."]
    cases.append(nflog)

    // ---------------------------------------------------------------- Network
    var ipv4 = Case(IPv4.self, decoder: IPv4Decoder())
    ipv4.vectors = [
        Vector(name: "UDP, DF", bytes: bytes("4500 001d 1c46 4000 4011 0000 c0000201 c6336402 0035003500090000ff")),
        Vector(name: "options, reserved flag set, fragment",
               bytes: bytes("46b4 001c abcd a005 0106 1234 0a000001 0a000002 01010000 ffffffff")),
    ]
    ipv4.rebuild = {
        IPv4(version: $0.version, headerLength: $0.headerLength, dscp: $0.dscp, ecn: $0.ecn,
             totalLength: $0.totalLength, identification: $0.identification, dontFragment: $0.dontFragment,
             moreFragments: $0.moreFragments, fragmentOffset: $0.fragmentOffset, ttl: $0.ttl, proto: $0.proto,
             headerChecksum: $0.headerChecksum, sourceAddress: $0.sourceAddress,
             destinationAddress: $0.destinationAddress, options: $0.options)
    }
    // Patch: the second vector sets the reserved ("evil") flag bit, which has no field.
    ipv4.vectors[1].rebuild = .differs("the reserved flag bit (0x8000) has no field")
    ipv4.craft = { r in
        let words = r.int(0...10)
        return (IPv4(dscp: UInt8(r.int(0...63)), ecn: UInt8(r.int(0...3)), identification: r.u16(),
                     dontFragment: r.bool(), moreFragments: r.bool(), fragmentOffset: UInt16(r.int(0...0x1FFF)),
                     ttl: r.u8(), proto: IPProtocol(rawValue: r.u8()), sourceAddress: r.ipv4(),
                     destinationAddress: r.ipv4(), options: r.data(words * 4...words * 4)), r.data(0...60))
    }
    ipv4.fields = [\.version, \.headerLength, \.dscp, \.ecn, \.identification, \.dontFragment, \.moreFragments,
                   \.fragmentOffset, \.ttl, \.proto, \.sourceAddress, \.destinationAddress, \.options]
    ipv4.fixed = { decoded, wire in
        checksumOK(decoded.isChecksumValid) + (decoded.totalLength == wire.count ? [] : ["totalLength"])
    }
    ipv4.notes = ["IPv4: the reserved flag bit is not a field; a decoded header keeps it when re-serialized, a rebuilt one does not."]
    cases.append(ipv4)

    var ipv6 = Case(IPv6.self, decoder: IPv6Decoder())
    ipv6.vectors = [
        Vector(name: "UDP", bytes: concat(bytes("6abcdef1 0008 11 40"), Data(v6Source.bytes),
                                          Data(v6Destination.bytes), bytes("0035003500080000")))
    ]
    ipv6.rebuild = {
        IPv6(version: $0.version, trafficClass: $0.trafficClass, flowLabel: $0.flowLabel,
             payloadLength: $0.payloadLength, nextHeader: $0.nextHeader, hopLimit: $0.hopLimit,
             sourceAddress: $0.sourceAddress, destinationAddress: $0.destinationAddress)
    }
    ipv6.craft = { r in
        (IPv6(trafficClass: r.u8(), flowLabel: r.u32() & 0xFFFFF, nextHeader: IPProtocol(rawValue: r.pick([6, 17, 58, 59, 132])),
              hopLimit: r.u8(), sourceAddress: r.ipv6(), destinationAddress: r.ipv6()), r.data(0...60))
    }
    ipv6.fields = [\.version, \.trafficClass, \.flowLabel, \.nextHeader, \.hopLimit, \.sourceAddress,
                   \.destinationAddress]
    ipv6.fixed = { decoded, wire in decoded.payloadLength == wire.count - 40 ? [] : ["payloadLength"] }
    cases.append(ipv6)

    func extensionCase<E: Layer & SerializableLayer>(
        _ type: E.Type, decoder: any LayerDecoder, make: @escaping (IPProtocol, Data) -> E,
        options: KeyPath<E, Data>, nextHeader: KeyPath<E, IPProtocol>
    ) -> Case<E> {
        var c = Case(type, decoder: decoder)
        c.vectors = [
            Vector(name: "PadN", bytes: bytes("3a00 01040000 0000") + bytes("8000")),
            Vector(name: "two words", bytes: bytes("1101 0502 00000000 0000000000000000") + bytes("00")),
        ]
        c.rebuild = { make($0[keyPath: nextHeader], $0[keyPath: options]) }
        c.craft = { r in
            let words = r.int(0...4)
            return (make(IPProtocol(rawValue: r.pick([6, 17, 58])), r.data(words * 8 + 6...words * 8 + 6)), r.data(0...20))
        }
        c.fields = [nextHeader, options]
        return c
    }
    cases.append(extensionCase(IPv6HopByHop.self, decoder: IPv6HopByHopDecoder(),
                               make: { IPv6HopByHop(nextHeader: $0, options: $1) },
                               options: \.options, nextHeader: \.nextHeader))
    cases.append(extensionCase(IPv6DestinationOptions.self, decoder: IPv6DestinationOptionsDecoder(),
                               make: { IPv6DestinationOptions(nextHeader: $0, options: $1) },
                               options: \.options, nextHeader: \.nextHeader))

    var routing = Case(IPv6Routing.self, decoder: IPv6RoutingDecoder())
    routing.vectors = [Vector(name: "type 0, one address",
                              bytes: bytes("3b02 0001 00000000") + Data(v6Destination.bytes))]
    routing.rebuild = {
        IPv6Routing(nextHeader: $0.nextHeader, routingType: $0.routingType, segmentsLeft: $0.segmentsLeft,
                    routingData: $0.routingData)
    }
    routing.craft = { r in
        let words = r.int(0...4)
        return (IPv6Routing(nextHeader: IPProtocol(rawValue: r.pick([6, 17, 59])), routingType: r.u8(),
                            segmentsLeft: r.u8(), routingData: r.data(words * 8 + 4...words * 8 + 4)), r.data(0...20))
    }
    routing.fields = [\.nextHeader, \.routingType, \.segmentsLeft, \.routingData]
    cases.append(routing)

    var fragment = Case(IPv6Fragment.self, decoder: IPv6FragmentDecoder())
    fragment.vectors = [
        Vector(name: "first fragment", bytes: bytes("11 00 0001 deadbeef 0035")),
        Vector(name: "reserved bits set", bytes: bytes("11 ff fff9 deadbeef 0035"),
               rebuild: .differs("the reserved byte and reserved flag bits have no field")),
    ]
    fragment.rebuild = {
        IPv6Fragment(nextHeader: $0.nextHeader, fragmentOffset: $0.fragmentOffset, moreFragments: $0.moreFragments,
                     identification: $0.identification)
    }
    fragment.craft = { r in
        (IPv6Fragment(nextHeader: IPProtocol(rawValue: r.u8()), fragmentOffset: UInt16(r.int(0...0x1FFF)),
                      moreFragments: r.bool(), identification: r.u32()), r.data(0...20))
    }
    fragment.fields = [\.nextHeader, \.fragmentOffset, \.moreFragments, \.identification]
    fragment.notes = ["IPv6Fragment: reserved bits are not fields; decoded headers now replay their bytes (previously they were dropped on re-serialization)."]
    cases.append(fragment)

    var icmp4 = Case(ICMPv4.self, decoder: ICMPv4Decoder())
    icmp4.vectors = [Vector(name: "echo request", bytes: bytes("0800 f7fd 0001 0001 61"))]
    icmp4.rebuild = {
        ICMPv4(type: $0.type, code: $0.code, checksum: $0.checksum, restOfHeader: $0.restOfHeader)
    }
    icmp4.craft = { r in (ICMPv4(type: r.u8(), code: r.u8(), restOfHeader: r.u32()), r.data(0...40)) }
    icmp4.fields = [\.type, \.code, \.restOfHeader]
    icmp4.fixed = { decoded, _ in checksumOK(decoded.isChecksumValid) }
    cases.append(icmp4)

    var icmp6 = Case(ICMPv6.self, decoder: ICMPv6Decoder())
    icmp6.vectors = [Vector(name: "echo request", bytes: bytes("8000 1234 0001 0002 61"))]
    icmp6.rebuild = { ICMPv6(type: $0.type, code: $0.code, checksum: $0.checksum) }
    icmp6.craft = { r in (ICMPv6(type: r.u8(), code: r.u8()), r.data(0...40)) }
    icmp6.fields = [\.type, \.code]
    icmp6.context = [IPv6(nextHeader: .icmpv6, sourceAddress: v6Source, destinationAddress: v6Destination)]
    icmp6.fixed = { decoded, _ in
        checksumOK(decoded.isChecksumValid(source: v6Source, destination: v6Destination))
    }
    cases.append(icmp6)

    var igmp = Case(IGMP.self, decoder: IGMPDecoder())
    igmp.vectors = [
        Vector(name: "v2 report", bytes: bytes("16 00 08c3 effffffa")),
        Vector(name: "v3 report", bytes: bytes("22 00 f9f6 0000 0001 04 00 0001 e0000016 c0000201")),
        Vector(name: "v3 report with aux data", bytes: bytes("22 00 0000 0000 0001 04 01 0000 e0000016 01020304"),
               rebuild: .differs("auxiliary data is not a field")),
        Vector(name: "v3 query", bytes: bytes("11 64 0000 e0000016 02 7d 0001 c0000201"),
               rebuild: .differs("v3 query fields after the group address are not fields")),
    ]
    igmp.rebuild = {
        IGMP(type: $0.type, maxResponseTime: $0.maxResponseTime, checksum: $0.checksum,
             groupAddress: $0.groupAddress, groupRecords: $0.groupRecords)
    }
    igmp.craft = { r in
        let v3 = r.bool()
        if v3 {
            let records = (0..<r.int(0...3)).map { _ in
                IGMPGroupRecord(recordType: r.u8(), multicastAddress: r.ipv4(),
                                sourceAddresses: (0..<r.int(0...3)).map { _ in r.ipv4() })
            }
            return (IGMP(type: 0x22, maxResponseTime: r.u8(), groupRecords: records), Data())
        }
        return (IGMP(type: r.pick([0x11, 0x12, 0x16, 0x17]), maxResponseTime: r.u8(), groupAddress: r.ipv4()), Data())
    }
    igmp.fields = [\.type, \.maxResponseTime, \.groupAddress, \.groupRecords]
    igmp.fixed = { _, wire in checksumOK(internetChecksum(wire) == 0) }
    igmp.notes = ["IGMP: v3 query trailers and v3 record auxiliary data are not fields; decoded messages keep them (now also when recomputing the checksum)."]
    cases.append(igmp)

    // ---------------------------------------------------------------- Transport
    let v4Context: (IPProtocol) -> [any SerializableLayer] = {
        [IPv4(proto: $0, sourceAddress: v4Source, destinationAddress: v4Destination)]
    }

    var udp = Case(UDP.self, decoder: UDPDecoder())
    udp.vectors = [Vector(name: "DNS query", bytes: bytes("d431 0035 000c 1c2f 61626364"))]
    udp.rebuild = {
        UDP(sourcePort: $0.sourcePort, destinationPort: $0.destinationPort, length: $0.length, checksum: $0.checksum)
    }
    udp.craft = { r in
        (UDP(sourcePort: UInt16(r.int(0...0xFFFF)), destinationPort: UInt16(r.int(0...0xFFFF))), r.data(0...80))
    }
    udp.fields = [\.sourcePort, \.destinationPort]
    udp.context = v4Context(.udp)
    udp.fixed = { decoded, wire in
        checksumOK(decoded.isChecksumValid(source: v4Source, destination: v4Destination))
            + (decoded.length == wire.count ? [] : ["length"])
    }
    cases.append(udp)

    var tcp = Case(TCP.self, decoder: TCPDecoder())
    tcp.vectors = [
        Vector(name: "SYN with MSS", bytes: bytes("c350 0050 00000001 00000000 6002 ffff 0000 0000 020405b4")),
        Vector(name: "reserved bits set", bytes: bytes("c350 0050 00000001 00000002 5e18 0100 abcd 0000 61"),
               rebuild: .differs("the three reserved header bits have no field")),
    ]
    tcp.rebuild = {
        TCP(sourcePort: $0.sourcePort, destinationPort: $0.destinationPort, sequenceNumber: $0.sequenceNumber,
            acknowledgmentNumber: $0.acknowledgmentNumber, headerLength: $0.headerLength, window: $0.window,
            checksum: $0.checksum, urgentPointer: $0.urgentPointer, options: $0.options, ns: $0.ns, cwr: $0.cwr,
            ece: $0.ece, urg: $0.urg, ack: $0.ack, psh: $0.psh, rst: $0.rst, syn: $0.syn, fin: $0.fin)
    }
    tcp.craft = { r in
        let words = r.int(0...10)
        return (TCP(sourcePort: UInt16(r.int(0...0xFFFF)), destinationPort: UInt16(r.int(0...0xFFFF)),
                    sequenceNumber: r.u32(), acknowledgmentNumber: r.u32(), window: r.u16(), urgentPointer: r.u16(),
                    options: r.data(words * 4...words * 4), ns: r.bool(), cwr: r.bool(), ece: r.bool(),
                    urg: r.bool(), ack: r.bool(), psh: r.bool(), rst: r.bool(), syn: r.bool(), fin: r.bool()),
                r.data(0...80))
    }
    tcp.fields = [\.sourcePort, \.destinationPort, \.sequenceNumber, \.acknowledgmentNumber, \.headerLength,
                  \.window, \.urgentPointer, \.options, \.flags]
    tcp.context = v4Context(.tcp)
    tcp.fixed = { decoded, _ in checksumOK(decoded.isChecksumValid(source: v4Source, destination: v4Destination)) }
    tcp.notes = ["TCP: the reserved header bits are not fields; a decoded header now keeps them when re-serialized."]
    cases.append(tcp)

    var udpLite = Case(UDPLite.self, decoder: UDPLiteDecoder())
    udpLite.vectors = [Vector(name: "coverage 8", bytes: bytes("1388 1389 0008 abcd 616263"))]
    udpLite.rebuild = {
        UDPLite(sourcePort: $0.sourcePort, destinationPort: $0.destinationPort, checksumCoverage: $0.checksumCoverage,
                checksum: $0.checksum)
    }
    udpLite.craft = { r in
        // RFC 3828: coverage is 0 (everything) or 8...length; anything else is discarded on receipt.
        let payload = r.data(0...40)
        return (UDPLite(sourcePort: r.u16(), destinationPort: r.u16(),
                        checksumCoverage: r.bool() ? 0 : r.int(8...8 + payload.count)), payload)
    }
    udpLite.fields = [\.sourcePort, \.destinationPort, \.checksumCoverage]
    udpLite.context = v4Context(.udpLite)
    udpLite.fixed = { decoded, _ in
        checksumOK(decoded.isChecksumValid(source: v4Source, destination: v4Destination))
    }
    cases.append(udpLite)

    var sctp = Case(SCTP.self, decoder: SCTPDecoder())
    sctp.vectors = [
        Vector(name: "odd-length DATA chunk", bytes: bytes("0b59 0b59 00000000 00000000 0003 0007 616263 00")),
    ]
    sctp.rebuild = {
        SCTP(sourcePort: $0.sourcePort, destinationPort: $0.destinationPort, verificationTag: $0.verificationTag,
             checksum: $0.checksum, chunks: $0.chunks)
    }
    sctp.craft = { r in
        let chunks = (0..<r.int(0...4)).map { _ in SCTPChunk(type: r.u8(), flags: r.u8(), value: r.data(0...13)) }
        return (SCTP(sourcePort: r.u16(), destinationPort: r.u16(), verificationTag: r.u32(), chunks: chunks), Data())
    }
    sctp.fields = [\.sourcePort, \.destinationPort, \.verificationTag, \.chunks]
    sctp.fixed = { decoded, _ in checksumOK(decoded.isChecksumValid, "CRC-32C") }
    cases.append(sctp)

    var rudp = Case(RUDP.self, decoder: RUDPDecoder())
    rudp.vectors = [
        Vector(name: "SYN", bytes: bytes("80 06 01 00 1234 61")),
        Vector(name: "8-byte header", bytes: bytes("c0 08 05 04 abcd 0102 61")),
    ]
    rudp.rebuild = {
        RUDP(syn: $0.syn, ack: $0.ack, eak: $0.eak, rst: $0.rst, nul: $0.nul, chk: $0.chk, tcs: $0.tcs,
             sequenceNumber: $0.sequenceNumber, ackNumber: $0.ackNumber, checksum: $0.checksum)
    }
    rudp.vectors[1].rebuild = .differs("header bytes past the six fixed ones are not fields")
    rudp.craft = { r in
        (RUDP(syn: r.bool(), ack: r.bool(), eak: r.bool(), rst: r.bool(), nul: r.bool(), chk: r.bool(), tcs: r.bool(),
              sequenceNumber: r.u8(), ackNumber: r.u8()), r.data(0...20))
    }
    rudp.fields = [\.syn, \.ack, \.eak, \.rst, \.nul, \.chk, \.tcs, \.headerLength, \.sequenceNumber, \.ackNumber]
    // Without CHK, the checksum covers only the six header bytes.
    rudp.fixed = { decoded, wire in
        checksumOK(internetChecksum(decoded.chk ? wire : Data(wire.prefix(6))) == 0)
    }
    rudp.notes = ["RUDP: header bytes past the fixed six are not fields; a decoded header now keeps them when re-serialized."]
    cases.append(rudp)

    // ---------------------------------------------------------------- Tunnels
    var gre = Case(GRE.self, decoder: GREDecoder())
    gre.vectors = [
        Vector(name: "keyed", bytes: bytes("2000 0800 0000002a 45")),
        Vector(name: "checksum, key, sequence", bytes: bytes("b000 6558 0000 0000 00000001 00000002 ff")),
        Vector(name: "PPTP (version 1)", bytes: bytes("3081 880b 0001 1234 00000005 00000004 ff")),
    ]
    gre.rebuild = {
        GRE(checksumPresent: $0.checksumPresent, keyPresent: $0.keyPresent, sequencePresent: $0.sequencePresent,
            acknowledgmentPresent: $0.acknowledgmentPresent, version: $0.version, protocolType: $0.protocolType,
            checksum: $0.checksum, key: $0.key, sequenceNumber: $0.sequenceNumber,
            acknowledgmentNumber: $0.acknowledgmentNumber)
    }
    gre.craft = { r in
        if r.bool() {
            // Enhanced GRE (PPTP): key always present, no checksum.
            let seq = r.bool()
            let ack = r.bool()
            return (GRE(keyPresent: true, sequencePresent: seq, acknowledgmentPresent: ack, version: 1,
                        protocolType: EtherType(rawValue: 0x880B), key: r.u32(), sequenceNumber: seq ? r.u32() : nil,
                        acknowledgmentNumber: ack ? r.u32() : nil), r.data(0...20))
        }
        let cks = r.bool()
        let key = r.bool()
        let seq = r.bool()
        return (GRE(checksumPresent: cks, keyPresent: key, sequencePresent: seq, protocolType: EtherType(rawValue: r.u16()),
                    key: key ? r.u32() : nil, sequenceNumber: seq ? r.u32() : nil), r.data(0...21))
    }
    gre.fields = [\.checksumPresent, \.keyPresent, \.sequencePresent, \.acknowledgmentPresent, \.version,
                  \.protocolType, \.key, \.sequenceNumber, \.acknowledgmentNumber]
    gre.fixed = { decoded, wire in
        decoded.checksumPresent ? checksumOK(internetChecksum(wire) == 0, "GRE checksum") : []
    }
    cases.append(gre)

    var vxlan = Case(VXLAN.self, decoder: VXLANDecoder())
    vxlan.vectors = [
        Vector(name: "VNI 0xABCDEF", bytes: bytes("08000000 abcdef00 ff")),
        Vector(name: "reserved bits set", bytes: bytes("0c0000ff 00002a01 ff"),
               rebuild: .differs("reserved flag and field bits have no field")),
    ]
    vxlan.rebuild = { VXLAN(vni: $0.vni, vniValid: $0.vniValid) }
    vxlan.craft = { r in (VXLAN(vni: r.u32() & 0xFF_FFFF, vniValid: r.bool()), r.data(0...20)) }
    vxlan.fields = [\.vni, \.vniValid]
    vxlan.notes = ["VXLAN: reserved bits are not fields; decoded headers now replay their bytes."]
    cases.append(vxlan)

    var etherIP = Case(EtherIP.self, decoder: EtherIPDecoder())
    etherIP.vectors = [
        Vector(name: "version 3", bytes: bytes("3000 ff")),
        Vector(name: "reserved bits set", bytes: bytes("3f01 ff"), rebuild: .differs("reserved bits have no field")),
    ]
    etherIP.rebuild = { EtherIP(version: $0.version) }
    etherIP.craft = { r in (EtherIP(version: UInt8(r.int(0...15))), r.data(0...20)) }
    etherIP.fields = [\.version]
    etherIP.notes = ["EtherIP: reserved bits are not fields; decoded headers now replay their bytes."]
    cases.append(etherIP)

    var erspan = Case(ERSPAN.self, decoder: ERSPANDecoder())
    erspan.vectors = [
        Vector(name: "type II", bytes: bytes("1064 a00a 00012345 ff")),
        Vector(name: "type III with subheader",
               bytes: bytes("2064 a00a 11223344 0000 0009 00000000 00000077 ff"),
               rebuild: .identical),
    ]
    erspan.rebuild = {
        ERSPAN(version: $0.version, vlan: $0.vlan, cos: $0.cos, sessionID: $0.sessionID, index: $0.index,
               timestamp: $0.timestamp, direction: $0.direction)
    }
    erspan.craft = { r in
        let v3 = r.bool()
        let index = v3 ? (r.bool() ? 0 : r.u32()) : r.u32() & 0xF_FFFF
        return (ERSPAN(version: v3 ? 2 : 1, vlan: UInt16(r.int(0...0xFFF)), cos: UInt8(r.int(0...7)),
                       sessionID: UInt16(r.int(0...0x3FF)), index: index,
                       timestamp: v3 ? r.u32() : nil, direction: v3 ? r.bool() : nil), r.data(0...20))
    }
    erspan.fields = [\.version, \.vlan, \.cos, \.sessionID, \.index, \.timestamp, \.direction]
    cases.append(erspan)

    var geneve = Case(Geneve.self, decoder: GeneveDecoder())
    geneve.vectors = [
        Vector(name: "one option", bytes: bytes("0200 6558 00002a00 0102 03 01 aabbccdd ff")),
        Vector(name: "OAM, critical, no options", bytes: bytes("40c0 0800 fffffe00 45")),
    ]
    geneve.rebuild = {
        Geneve(version: $0.version, isOAM: $0.isOAM, hasCriticalOption: $0.hasCriticalOption,
               protocolType: $0.protocolType, vni: $0.vni, options: $0.options)
    }
    geneve.craft = { r in
        let options = (0..<r.int(0...3)).map { _ in
            let words = r.int(0...3)
            return GeneveOption(optionClass: r.u16(), type: r.u8(), value: r.data(words * 4...words * 4))
        }
        return (Geneve(version: UInt8(r.int(0...3)), isOAM: r.bool(), hasCriticalOption: r.bool(),
                       protocolType: EtherType(rawValue: r.u16()), vni: r.u32() & 0xFF_FFFF, options: options),
                r.data(0...20))
    }
    geneve.fields = [\.version, \.isOAM, \.hasCriticalOption, \.protocolType, \.vni, \.options]
    cases.append(geneve)

    var l2tp = Case(L2TP.self, decoder: L2TPDecoder())
    l2tp.vectors = [
        Vector(name: "data, no options", bytes: bytes("0002 1234 5678 ff03")),
        Vector(name: "control with length and sequence", bytes: bytes("c802 000e 0001 0002 0003 0004 0102")),
        Vector(name: "offset field", bytes: bytes("0202 1234 5678 0002 0000 ff03")),
    ]
    l2tp.rebuild = {
        L2TP(isControl: $0.isControl, hasLength: $0.hasLength, hasSequence: $0.hasSequence, hasOffset: $0.hasOffset,
             isPriority: $0.isPriority, version: $0.version, length: $0.length, tunnelID: $0.tunnelID,
             sessionID: $0.sessionID, ns: $0.ns, nr: $0.nr)
    }
    l2tp.vectors[2].rebuild = .differs("offset padding bytes are not a field; a rebuilt header writes a zero offset")
    l2tp.craft = { r in
        let hasLength = r.bool()
        let hasSequence = r.bool()
        return (L2TP(isControl: r.bool(), hasLength: hasLength, hasSequence: hasSequence, hasOffset: r.bool(),
                     isPriority: r.bool(), version: 2, tunnelID: r.u16(), sessionID: r.u16(),
                     ns: hasSequence ? r.u16() : nil, nr: hasSequence ? r.u16() : nil), r.data(0...20))
    }
    l2tp.fields = [\.isControl, \.hasLength, \.hasSequence, \.hasOffset, \.isPriority, \.version, \.tunnelID,
                   \.sessionID, \.ns, \.nr]
    l2tp.fixed = { decoded, wire in
        decoded.hasLength && decoded.length != UInt16(wire.count) ? ["length \(String(describing: decoded.length))"] : []
    }
    cases.append(l2tp)

    var gtp = Case(GTPv1.self, decoder: GTPv1Decoder())
    gtp.vectors = [
        Vector(name: "G-PDU", bytes: bytes("30ff 0004 00000001 45000014"), rebuild: .identical),
        Vector(name: "sequence number", bytes: bytes("32ff 0008 00000001 1234 00 00 45000014")),
        Vector(name: "extension header", bytes: bytes("34ff 000c 00000001 0000 00 85 01 0102 00 45000014"),
               rebuild: .differs("extension headers are not fields")),
    ]
    gtp.rebuild = {
        GTPv1(version: $0.version, protocolType: $0.protocolType, messageType: $0.messageType,
              messageLength: $0.messageLength, teid: $0.teid, sequenceNumber: $0.sequenceNumber,
              npduNumber: $0.npduNumber)
    }
    gtp.craft = { r in
        (GTPv1(protocolType: r.bool(), messageType: r.u8(), teid: r.u32(), sequenceNumber: r.maybe { $0.u16() },
               npduNumber: r.maybe { $0.u8() }), r.data(0...40))
    }
    gtp.fields = [\.version, \.protocolType, \.messageType, \.teid, \.sequenceNumber, \.npduNumber]
    gtp.fixed = { decoded, wire in Int(decoded.messageLength) == wire.count - 8 ? [] : ["messageLength"] }
    gtp.notes = ["GTPv1: when only one of sequence number / N-PDU number is present, the other is written as zero (the optional word is all or nothing on the wire) and decodes as nil; extension headers are not fields but decoded headers keep them, now also under fixLengths."]
    cases.append(gtp)

    var wireGuard = Case(WireGuard.self, decoder: WireGuardDecoder())
    wireGuard.vectors = [
        Vector(name: "transport data", bytes: bytes("04000000 01020304 0000000000000005") + Data(repeating: 0xAB, count: 16))
    ]
    wireGuard.notes = ["WireGuard: decode-only (no public initializer); serialization replays the captured message."]
    cases.append(wireGuard)

    // ---------------------------------------------------------------- Security
    var esp = Case(ESP.self, decoder: ESPDecoder())
    esp.vectors = [Vector(name: "SPI and sequence", bytes: bytes("00001000 00000001 deadbeefcafe"))]
    esp.rebuild = { ESP(spi: $0.spi, sequenceNumber: $0.sequenceNumber, encrypted: $0.encrypted) }
    esp.craft = { r in (ESP(spi: r.u32(), sequenceNumber: r.u32()), r.data(0...40)) }
    esp.fields = [\.spi, \.sequenceNumber]
    cases.append(esp)

    var ah = Case(AH.self, decoder: AHDecoder())
    ah.vectors = [
        Vector(name: "96-bit ICV", bytes: bytes("06 04 0000 00001000 00000001 000102030405060708090a0b 45")),
        Vector(name: "reserved set", bytes: bytes("06 04 ffff 00001000 00000001 000102030405060708090a0b 45"),
               rebuild: .differs("the reserved field has no field")),
    ]
    ah.rebuild = { AH(nextHeader: $0.nextHeader, spi: $0.spi, sequenceNumber: $0.sequenceNumber, icv: $0.icv) }
    ah.craft = { r in
        let words = r.int(0...6)
        return (AH(nextHeader: IPProtocol(rawValue: r.u8()), spi: r.u32(), sequenceNumber: r.u32(),
                   icv: r.data(words * 4...words * 4)), r.data(0...20))
    }
    ah.fields = [\.nextHeader, \.spi, \.sequenceNumber, \.icv]
    ah.notes = ["AH: the reserved field is not a field; decoded headers now replay their bytes."]
    cases.append(ah)

    // ---------------------------------------------------------------- Routing
    var vrrp = Case(VRRP.self, decoder: VRRPDecoder())
    vrrp.vectors = [
        Vector(name: "v2 with auth data", bytes: bytes("21 01 64 01 01 01 0000 c0000209 6162636465666768"),
               rebuild: .differs("v2 authentication type and data are not fields")),
        Vector(name: "v3", bytes: bytes("31 0a fe 02 0064 0000 c0000209 c000020a")),
    ]
    vrrp.rebuild = {
        VRRP(version: $0.version, type: $0.type, virtualRouterID: $0.virtualRouterID, priority: $0.priority,
             advertisementInterval: $0.advertisementInterval, checksum: $0.checksum, addresses: $0.addresses)
    }
    vrrp.craft = { r in
        let v3 = r.bool()
        return (VRRP(version: v3 ? 3 : 2, type: 1, virtualRouterID: r.u8(), priority: r.u8(),
                     advertisementInterval: v3 ? UInt16(r.int(0...0xFFF)) : UInt16(r.u8()),
                     addresses: (0..<r.int(0...5)).map { _ in r.ipv4() }), Data())
    }
    vrrp.fields = [\.version, \.type, \.virtualRouterID, \.priority, \.advertisementInterval, \.addresses]
    vrrp.fixed = { _, wire in checksumOK(internetChecksum(wire) == 0) }
    vrrp.notes = ["VRRP: v2 authentication type/data are not fields; decoded messages keep them (now also when recomputing the checksum)."]
    cases.append(vrrp)

    var ospf = Case(OSPF.self, decoder: OSPFDecoder())
    ospf.vectors = [
        Vector(name: "v2 hello",
               bytes: bytes("02 01 002c c0a80101 00000000 0000 0000 0000000000000000 ffffff00 000a 02 01 00000028 c0a80101 00000000")),
        Vector(name: "v2 with digest",
               bytes: bytes("02 05 0018 c0a80101 00000000 0000 0002 0000 01 10 00000001 000102030405060708090a0b0c0d0e0f")),
    ]
    ospf.notes = ["OSPF: decode-only (no public initializer); serialization replays the captured packet."]
    cases.append(ospf)

    var bfd = Case(BFD.self, decoder: BFDDecoder())
    bfd.vectors = [Vector(name: "up", bytes: bytes("20 c0 03 18 00000001 00000002 000f4240 000f4240 00000000"))]
    bfd.notes = ["BFD: decode-only (no public initializer); serialization replays the captured packet."]
    cases.append(bfd)

    // ---------------------------------------------------------------- Wireless
    var radiotap = Case(Radiotap.self, decoder: RadiotapDecoder())
    radiotap.vectors = [
        Vector(name: "flags, rate, channel, signal", bytes: bytes("00 00 0f00 2e000000 10 02 6c09 a000 d6 00 80")),
        Vector(name: "frame with FCS", bytes: bytes("00 00 0900 02000000 10 d4000000aabbccddeeff 01020304")),
    ]
    radiotap.rebuild = {
        Radiotap(version: $0.version, flags: $0.flags, rate: $0.rate, channelFrequency: $0.channelFrequency,
                 channelFlags: $0.channelFlags, antennaSignal: $0.antennaSignal)
    }
    radiotap.craft = { r in
        let channel = r.bool()
        return (Radiotap(flags: r.maybe { $0.u8() & 0xEF }, rate: r.maybe { $0.u8() },
                         channelFrequency: channel ? r.u16() : nil, channelFlags: channel ? r.u16() : nil,
                         antennaSignal: r.maybe { Int8(bitPattern: $0.u8()) }), r.data(0...20))
    }
    radiotap.fields = [\.version, \.headerLength, \.present, \.flags, \.rate, \.channelFrequency, \.channelFlags, \.antennaSignal]
    radiotap.fixed = { decoded, _ in decoded.headerLength == decoded.layerContents.count ? [] : ["headerLength"] }
    radiotap.notes = ["Radiotap: only the fields the public initializer takes can be crafted; decoded headers replay their bytes."]
    cases.append(radiotap)

    var dot11 = Case(Dot11.self, decoder: Dot11Decoder())
    let a1 = MACAddress(0x02, 0, 0, 0, 0, 1)
    let a2 = MACAddress(0x02, 0, 0, 0, 0, 2)
    let a3 = MACAddress(0x02, 0, 0, 0, 0, 3)
    let a4 = MACAddress(0x02, 0, 0, 0, 0, 4)
    dot11.vectors = [
        Vector(name: "beacon",
               bytes: concat(bytes("8000 0000"), Data(MACAddress.broadcast.bytes), Data(a2.bytes), Data(a2.bytes),
                             bytes("1000"), bytes("0000000000000000 6400 0104 0000"))),
        Vector(name: "WDS QoS data",
               bytes: concat(bytes("8803 2c00"), Data(a1.bytes), Data(a2.bytes), Data(a3.bytes), bytes("2000"),
                             Data(a4.bytes), bytes("0500 aaaa03000000 0800"))),
    ]
    dot11.rebuild = {
        Dot11(frameType: $0.frameType, subtype: $0.subtype, toDS: $0.toDS, fromDS: $0.fromDS, retry: $0.retry,
              isProtected: $0.isProtected, durationID: $0.durationID, address1: $0.address1, address2: $0.address2,
              address3: $0.address3, sequenceControl: $0.sequenceControl, address4: $0.address4,
              qosControl: $0.qosControl)
    }
    dot11.craft = { r in
        // Management and data frames: three addresses and a sequence control;
        // WDS (to+from DS) adds address 4; QoS data subtypes add QoS control.
        let isData = r.bool()
        let toDS = isData && r.bool()
        let fromDS = isData && r.bool()
        let subtype = isData ? UInt8(r.pick([0, 8])) : UInt8(r.pick([0, 4, 5, 8, 11]))
        return (Dot11(frameType: isData ? 2 : 0, subtype: subtype, toDS: toDS, fromDS: fromDS, retry: r.bool(),
                      isProtected: r.bool(), durationID: r.u16(), address1: r.mac(), address2: r.mac(),
                      address3: r.mac(), sequenceControl: r.u16(), address4: toDS && fromDS ? r.mac() : nil,
                      qosControl: isData && subtype == 8 ? r.u16() : nil), r.data(0...20))
    }
    dot11.fields = [\.frameType, \.subtype, \.toDS, \.fromDS, \.retry, \.isProtected, \.durationID, \.address1,
                    \.address2, \.address3, \.sequenceControl, \.address4, \.qosControl]
    dot11.notes = ["Dot11: frame-control bits other than type/subtype/ToDS/FromDS/Retry/Protected (more fragments, power management, more data, +HTC/order) are not fields; decoded frames replay their bytes."]
    cases.append(dot11)

    // ---------------------------------------------------------------- Application
    var dns = Case(DNS.self, decoder: DNSDecoder())
    dns.vectors = [
        Vector(name: "query", bytes: bytes("abcd 0100 0001 0000 0000 0000 076578616d706c6503636f6d00 0001 0001")),
        Vector(name: "compressed answer",
               bytes: bytes("abcd 8180 0001 0001 0000 0000 076578616d706c6503636f6d00 0001 0001 c00c 0001 0001 0000003c 0004 5db8d822"),
               rebuild: .differs("name compression is not a field; rebuilt messages write names uncompressed")),
    ]
    dns.rebuild = {
        DNS(id: $0.id, isResponse: $0.isResponse, opcode: $0.opcode, authoritativeAnswer: $0.authoritativeAnswer,
            truncated: $0.truncated, recursionDesired: $0.recursionDesired, recursionAvailable: $0.recursionAvailable,
            responseCode: $0.responseCode, questions: $0.questions, answers: $0.answers, authorities: $0.authorities,
            additionals: $0.additionals)
    }
    dns.craft = { r in
        func name(_ r: inout SplitMix64) -> String {
            (0..<r.int(1...3)).map { _ in String((0..<r.int(1...10)).map { _ in r.pick(Array("abcxyz019-")) }) }
                .joined(separator: ".")
        }
        let questions = (0..<r.int(0...2)).map { _ in DNSQuestion(name: name(&r), type: r.pick([1, 28, 15]), recordClass: 1) }
        let answers = (0..<r.int(0...2)).map { _ in
            DNSResourceRecord(name: name(&r), type: 16, recordClass: 1, ttl: r.u32(), rdata: r.data(0...20))
        }
        return (DNS(id: r.u16(), isResponse: r.bool(), opcode: UInt8(r.int(0...15)), authoritativeAnswer: r.bool(),
                    truncated: r.bool(), recursionDesired: r.bool(), recursionAvailable: r.bool(),
                    responseCode: UInt8(r.int(0...15)), questions: questions, answers: answers), Data())
    }
    dns.fields = [\.id, \.isResponse, \.opcode, \.authoritativeAnswer, \.truncated, \.recursionDesired,
                  \.recursionAvailable, \.responseCode, \.questions, \.answers, \.authorities, \.additionals]
    dns.notes = ["DNS: the Z flag bits and name compression are not fields; decoded messages replay their bytes, rebuilt ones write names uncompressed."]
    cases.append(dns)

    var dhcp4 = Case(DHCPv4.self, decoder: DHCPv4Decoder())
    var dhcpBytes = bytes("01 01 06 00 deadbeef 0000 8000 00000000 c0000232 00000000 00000000 aabbccddeeff")
    dhcpBytes += Data(repeating: 0, count: 10 + 64 + 128)
    dhcpBytes += bytes("63825363 350103 0c046d616331 ff")
    dhcp4.vectors = [Vector(name: "REQUEST", bytes: dhcpBytes)]
    dhcp4.rebuild = {
        DHCPv4(op: $0.op, hardwareType: $0.hardwareType, hops: $0.hops, transactionID: $0.transactionID,
               seconds: $0.seconds, broadcast: $0.broadcast, clientAddress: $0.clientAddress,
               yourAddress: $0.yourAddress, serverAddress: $0.serverAddress, gatewayAddress: $0.gatewayAddress,
               clientHardwareAddress: $0.clientHardwareAddress, options: $0.options)
    }
    dhcp4.craft = { r in
        let options = (0..<r.int(1...4)).map { _ in DHCPOption(code: UInt8(r.int(1...254)), value: r.data(0...12)) }
        return (DHCPv4(op: UInt8(r.int(1...2)), hardwareType: r.u8(), hops: r.u8(), transactionID: r.u32(),
                       seconds: r.u16(), broadcast: r.bool(), clientAddress: r.ipv4(), yourAddress: r.ipv4(),
                       serverAddress: r.ipv4(), gatewayAddress: r.ipv4(), clientHardwareAddress: r.data(6...6),
                       options: options), Data())
    }
    dhcp4.fields = [\.op, \.hardwareType, \.hops, \.transactionID, \.seconds, \.broadcast, \.clientAddress,
                    \.yourAddress, \.serverAddress, \.gatewayAddress, \.clientHardwareAddress, \.options]
    cases.append(dhcp4)

    var dhcp6 = Case(DHCPv6.self, decoder: DHCPv6Decoder())
    dhcp6.vectors = [Vector(name: "SOLICIT", bytes: bytes("01 abcdef 0001 000a 00030001aabbccddeeff 0008 0002 0000"))]
    dhcp6.rebuild = { DHCPv6(messageType: $0.messageType, transactionID: $0.transactionID, options: $0.options) }
    dhcp6.craft = { r in
        // Relay messages (12, 13) have a different header the initializer cannot express.
        (DHCPv6(messageType: UInt8(r.int(1...11)), transactionID: r.u32() & 0xFF_FFFF,
                options: (0..<r.int(0...4)).map { _ in DHCPv6Option(code: r.u16(), value: r.data(0...16)) }), Data())
    }
    dhcp6.fields = [\.messageType, \.transactionID, \.options]
    dhcp6.notes = ["DHCPv6: relay messages (RELAY-FORW/RELAY-REPL) use a hop-count/link-address/peer-address header that the field initializer cannot express; crafting one writes a client/server header instead."]
    cases.append(dhcp6)

    var ntp = Case(NTP.self, decoder: NTPDecoder())
    ntp.vectors = [Vector(name: "client", bytes: concat(bytes("e3 00 06 ec 00000000 00000000 00000000"),
                                                        Data(repeating: 0, count: 24), bytes("e3c1b2a100000000")))]
    ntp.rebuild = {
        NTP(leapIndicator: $0.leapIndicator, version: $0.version, mode: $0.mode, stratum: $0.stratum, poll: $0.poll,
            precision: $0.precision, rootDelay: $0.rootDelay, rootDispersion: $0.rootDispersion,
            referenceID: $0.referenceID, referenceTimestamp: $0.referenceTimestamp,
            originTimestamp: $0.originTimestamp, receiveTimestamp: $0.receiveTimestamp,
            transmitTimestamp: $0.transmitTimestamp)
    }
    ntp.craft = { r in
        (NTP(leapIndicator: UInt8(r.int(0...3)), version: UInt8(r.int(0...7)), mode: UInt8(r.int(0...5)),
             stratum: r.u8(), poll: Int8(bitPattern: r.u8()), precision: Int8(bitPattern: r.u8()), rootDelay: r.u32(),
             rootDispersion: r.u32(), referenceID: r.u32(), referenceTimestamp: r.u64(), originTimestamp: r.u64(),
             receiveTimestamp: r.u64(), transmitTimestamp: r.u64()), Data())
    }
    ntp.fields = [\.leapIndicator, \.version, \.mode, \.stratum, \.poll, \.precision, \.rootDelay, \.rootDispersion,
                  \.referenceID, \.referenceTimestamp, \.originTimestamp, \.receiveTimestamp, \.transmitTimestamp]
    ntp.notes = ["NTP: control and private messages (modes 6 and 7) are decode-only; the field initializer writes a time message."]
    cases.append(ntp)

    var radius = Case(RADIUS.self, decoder: RADIUSDecoder())
    radius.vectors = [Vector(name: "Access-Request",
                             bytes: concat(bytes("01 2a 001b"), Data(repeating: 0x11, count: 16), bytes("0107616c696365")))]
    radius.notes = ["RADIUS: decode-only (no public initializer); serialization replays the captured packet."]
    cases.append(radius)

    var syslog = Case(Syslog.self, decoder: SyslogDecoder())
    syslog.vectors = [Vector(name: "RFC 3164", bytes: Data("<34>Oct 11 22:14:15 host su: test".utf8))]
    syslog.notes = ["Syslog: decode-only (no public initializer); serialization replays the captured message."]
    cases.append(syslog)

    var linuxsll2Replay = Case(LinuxSLL2.self, decoder: LinuxSLL2Decoder())
    linuxsll2Replay.vectors = [Vector(name: "LinuxSLL2 capture", bytes: bytes("0800 0000 00000001 0001 00 06 0011223344550000 4500"))]
    linuxsll2Replay.notes = ["LinuxSLL2: decode-only. Replays captured layer bytes."]
    cases.append(linuxsll2Replay)

    var netflowReplay = Case(NetFlow.self, decoder: NetFlowDecoder())
    netflowReplay.vectors = [Vector(name: "NetFlow capture", bytes: bytes("000a 0010 00000001 00000002 00000003"))]
    netflowReplay.notes = ["NetFlow: decode-only. Replays captured layer bytes."]
    cases.append(netflowReplay)

    var sflowReplay = Case(SFlow.self, decoder: SFlowDecoder())
    sflowReplay.vectors = [Vector(name: "SFlow capture", bytes: bytes("00000005 00000001 c0000201 00000000 00000001 00000002 00000000"))]
    sflowReplay.notes = ["SFlow: decode-only. Replays captured layer bytes."]
    cases.append(sflowReplay)

    var sipReplay = Case(SIP.self, decoder: SIPDecoder())
    sipReplay.vectors = [Vector(name: "SIP capture", bytes: Data("SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".utf8))]
    sipReplay.notes = ["SIP: decode-only. Replays captured layer bytes."]
    cases.append(sipReplay)

    var coapReplay = Case(CoAP.self, decoder: CoAPDecoder())
    coapReplay.vectors = [Vector(name: "CoAP GET", bytes: bytes("41 01 7d35 20 b1 61 ff 01"))]
    coapReplay.notes = ["CoAP: decode-only. Replays captured layer bytes."]
    cases.append(coapReplay)

    var kerberosReplay = Case(Kerberos.self, decoder: KerberosDecoder())
    kerberosReplay.vectors = [
        Vector(name: "KRB-ERROR", bytes: bytes("7e 11 30 0f a0 03 020105 a1 03 02011e a6 03 020119"))
    ]
    kerberosReplay.notes = ["Kerberos: decode-only. Replays captured layer bytes."]
    cases.append(kerberosReplay)

    var tlsReplay = Case(TLS.self, decoder: TLSDecoder())
    tlsReplay.vectors = [Vector(name: "TLS capture", bytes: bytes("15 0303 0002 0100"))]
    tlsReplay.notes = ["TLS: decode-only. Replays captured layer bytes."]
    cases.append(tlsReplay)

    var dtlsReplay = Case(DTLS.self, decoder: DTLSDecoder())
    dtlsReplay.vectors = [Vector(name: "DTLS capture", bytes: bytes("15 fefd 0000 000000000001 0002 0100"))]
    dtlsReplay.notes = ["DTLS: decode-only. Replays captured layer bytes."]
    cases.append(dtlsReplay)

    var quicReplay = Case(QUIC.self, decoder: QUICDecoder())
    quicReplay.vectors = [Vector(name: "QUIC capture", bytes: bytes("c0 00000000 00 00 00000001"))]
    quicReplay.notes = ["QUIC: decode-only. Replays captured layer bytes."]
    cases.append(quicReplay)

    // ---------------------------------------------------------------- Decode model
    var payload = Case(Payload.self, decode: { data in
        guard let layer = Packet.decode(data, startingAt: .payload, using: .standard).layers.first as? Payload else {
            throw DecodingError.malformed("no payload layer")
        }
        return layer
    })
    payload.vectors = [Vector(name: "bytes", bytes: bytes("00ff7f80"))]
    payload.rebuild = { Payload($0.bytes) }
    payload.craft = { r in (Payload(r.data(1...64)), Data()) }  // empty bytes decode to no layer at all
    payload.iterations = 50
    payload.fields = [\.bytes]
    cases.append(payload)

    var failure = Case(DecodeFailure.self, decode: { data in
        guard let layer = Packet.decode(data, startingAt: .ipv4, using: .standard).layers.last as? DecodeFailure else {
            throw DecodingError.malformed("no decode failure")
        }
        return layer
    })
    failure.vectors = [Vector(name: "truncated IPv4", bytes: bytes("4500"))]
    failure.rebuild = { DecodeFailure(unconsumed: $0.unconsumed, reason: $0.reason, failedLayerType: $0.failedLayerType) }
    failure.notes = ["DecodeFailure: serializes its unconsumed bytes verbatim; it is produced by decoding, so there is no craft case."]
    cases.append(failure)

    return cases
}

// MARK: - Whole stacks

private struct Stack {
    let name: String
    let first: LayerType
    let layers: [any SerializableLayer]
    let summary: String
}

private func representativeStacks() -> [Stack] {
    let mac1 = MACAddress(0x02, 0x00, 0x00, 0x00, 0x00, 0x01)
    let mac2 = MACAddress(0x02, 0x00, 0x00, 0x00, 0x00, 0x02)
    let inner4 = IPv4(identification: 7, proto: .icmp, sourceAddress: IPv4Address(10, 0, 0, 1),
                      destinationAddress: IPv4Address(10, 0, 0, 2))
    let dnsQuery = DNS(id: 0xBEEF, questions: [DNSQuestion(name: "example.org", type: 28)])
    return [
        Stack(name: "Ethernet/VLAN/IPv4/TCP", first: .ethernet, layers: [
            Ethernet(destination: mac1, source: mac2, etherType: .vlan),
            Dot1Q(priority: 5, vlanID: 100, etherType: .ipv4),
            IPv4(dscp: 46, identification: 0x1234, ttl: 63, proto: .tcp, sourceAddress: v4Source,
                 destinationAddress: v4Destination, options: Data([0x94, 0x04, 0x00, 0x00])),
            TCP(sourcePort: 65535, destinationPort: 443, sequenceNumber: 0xFFFF_FFFF, acknowledgmentNumber: 1,
                window: 1024, options: Data([0x02, 0x04, 0x05, 0xB4, 0x01, 0x03, 0x03, 0x07]), psh: true,
                syn: true),
            Payload(Data("hello".utf8)),
        ], summary: "Ethernet | 802.1Q | IPv4 | TCP | Payload"),
        Stack(name: "Ethernet/IPv6/Hop-by-Hop/Destination Options/UDP/DNS", first: .ethernet, layers: [
            Ethernet(destination: mac1, source: mac2, etherType: .ipv6),
            IPv6(trafficClass: 0xB8, flowLabel: 0xFFFFF, nextHeader: .hopByHop, hopLimit: 1,
                 sourceAddress: v6Source, destinationAddress: v6Destination),
            IPv6HopByHop(nextHeader: .destinationOptions, options: Data([0x05, 0x02, 0x00, 0x00, 0x01, 0x00])),
            IPv6DestinationOptions(nextHeader: .udp),
            UDP(sourcePort: 53000, destinationPort: 53),
            dnsQuery,
        ], summary: "Ethernet | IPv6 | IPv6HopByHop | IPv6DestinationOptions | UDP | DNS"),
        Stack(name: "VXLAN over IPv4/UDP carrying Ethernet/IPv4/ICMP", first: .ethernet, layers: [
            Ethernet(destination: mac1, source: mac2, etherType: .ipv4),
            IPv4(proto: .udp, sourceAddress: v4Source, destinationAddress: v4Destination),
            UDP(sourcePort: 49152, destinationPort: 4789),
            VXLAN(vni: 0xFFFFFF),
            Ethernet(destination: mac2, source: mac1, etherType: .ipv4),
            inner4,
            ICMPv4(type: 8, restOfHeader: 0x0001_0002),
            Payload(Data([1, 2, 3])),
        ], summary: "Ethernet | IPv4 | UDP | VXLAN | Ethernet | IPv4 | ICMPv4 | Payload"),
        Stack(name: "GRE with checksum, key, and sequence carrying IPv4/UDP", first: .ipv4, layers: [
            IPv4(proto: .gre, sourceAddress: v4Source, destinationAddress: v4Destination),
            GRE(checksumPresent: true, keyPresent: true, sequencePresent: true, protocolType: .ipv4, key: 42,
                sequenceNumber: 7),
            IPv4(proto: .udp, sourceAddress: IPv4Address(10, 0, 0, 1), destinationAddress: IPv4Address(10, 0, 0, 2)),
            UDP(sourcePort: 1, destinationPort: 65535),
            Payload(Data([0xFF, 0x00, 0x7F])),
        ], summary: "IPv4 | GRE | IPv4 | UDP | Payload"),
        Stack(name: "Radiotap/802.11 QoS data/LLC/IPv4/UDP", first: .radiotap, layers: [
            Radiotap(flags: 0x00, rate: 0x6C, channelFrequency: 5180, channelFlags: 0x0140, antennaSignal: -42),
            Dot11(frameType: 2, subtype: 8, toDS: true, durationID: 44, address1: mac1, address2: mac2,
                  address3: mac1, sequenceControl: 0x1230, qosControl: 0x0005),
            LLC(snapType: .ipv4),
            IPv4(proto: .udp, sourceAddress: v4Source, destinationAddress: v4Destination),
            UDP(sourcePort: 40000, destinationPort: 9999),
            Payload(Data("data".utf8)),
        ], summary: "Radiotap | 802.11 | LLC | IPv4 | UDP | Payload"),
        Stack(name: "MPLS/PPPoE-free GTP-U tunnel: IPv4/UDP/GTPv1/IPv4/ICMP", first: .ipv4, layers: [
            IPv4(proto: .udp, sourceAddress: v4Source, destinationAddress: v4Destination),
            UDP(sourcePort: 2152, destinationPort: 2152),
            GTPv1(teid: 0xDEAD_BEEF, sequenceNumber: 9),
            inner4,
            ICMPv4(type: 0),
        ], summary: "IPv4 | UDP | GTPv1 | IPv4 | ICMPv4"),
    ]
}

// MARK: - Tests

@Suite("Serialization round trips — every SerializableLayer")
struct RoundTripTests {
    @Test("the table covers every SerializableLayer conformance in the sources")
    func completeness() throws {
        let pattern = try NSRegularExpression(pattern: #"extension\s+(\w+)\s*:\s*SerializableLayer\b"#)
        var declared = Set<String>()
        for (_, text) in try SourceTree.swiftSources(module: "SwiftPacketCore") {
            for match in pattern.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                declared.insert(String(text[Range(match.range(at: 1), in: text)!]))
            }
        }
        #expect(declared.count >= 50, "source scan found too few conformances; is the path right?")
        let covered = Set(allCases().map(\.typeName))
        #expect(declared.subtracting(covered).isEmpty, "no round-trip case for: \(declared.subtracting(covered).sorted())")
        #expect(covered.subtracting(declared).isEmpty, "cases for non-conformers: \(covered.subtracting(declared).sorted())")
        #expect(covered.count == allCases().count, "duplicate cases")
    }

    @Test("bytes → decode → serialize reproduces the bytes (and a rebuild from fields does too)")
    func bytesRoundTrip() throws {
        for testCase in allCases() {
            let issues = try testCase.checkBytes()
            #expect(issues.isEmpty, "\(testCase.typeName):\n\(issues.joined(separator: "\n"))")
        }
    }

    @Test("every case has a wire vector, and is either craftable or documented as decode-only")
    func casesAreExercised() {
        for testCase in allCases() {
            #expect(testCase.vectorCount > 0, "\(testCase.typeName) has no byte vector")
            #expect(testCase.isCraftable || !testCase.notes.isEmpty,
                    "\(testCase.typeName) has no craft generator and no note saying why")
        }
    }

    @Test("craft → serialize → decode preserves every public field; re-serializing is stable; checksums validate")
    func craftRoundTrip() throws {
        for testCase in allCases() {
            let issues = try testCase.checkCraft()
            #expect(issues.isEmpty, "\(testCase.typeName):\n\(issues.joined(separator: "\n"))")
        }
    }

    @Test("representative stacks: craft → serialize → Packet.decode → Packet.serializedData is byte-identical")
    func stacksRoundTrip() throws {
        for stack in representativeStacks() {
            let wire = try serializeLayers(stack.layers, options: fixups)
            let packet = Packet.decode(wire, startingAt: stack.first, using: .standard)
            #expect(packet.summary == stack.summary, "\(stack.name)")
            #expect(try packet.serializedData(options: noFixups) == wire, "\(stack.name): fix-ups off")
            // Lengths and checksums are already right, so fixing them up again changes nothing.
            #expect(try packet.serializedData(options: fixups) == wire, "\(stack.name): fix-ups on")
            #expect(packet.isNetworkChecksumValid != false, "\(stack.name): IPv4 header checksum")
            #expect(packet.isTransportChecksumValid != false, "\(stack.name): transport checksum")
        }
    }

    @Test("a captured short frame keeps its Ethernet padding through Packet.serializedData")
    func ethernetPadding() throws {
        // 14 + 20 + 20 = 54 bytes, padded to the 60-byte minimum frame.
        let frame = concat(
            bytes("020000000001 020000000002 0800"),
            bytes("4500 0028 0001 4000 4006 0000 c0000201 c6336402"),
            bytes("c350 0050 00000001 00000001 5010 ffff 0000 0000"),
            Data(repeating: 0, count: 6))
        let packet = Packet.decode(frame, startingAt: .ethernet, using: .standard)
        #expect(packet.summary == "Ethernet | IPv4 | TCP")
        #expect(try packet.serializedData(options: noFixups) == frame)
    }

    @Test("MPLS stacks built with default MPLSLabel arguments decode as a stack")
    func mplsDefaultBottomOfStack() throws {
        // `MPLSLabel.init` defaults `bottomOfStack` to true; the serializer
        // derives the bit from position, so this is a three-label stack.
        let mpls = MPLS(labels: [MPLSLabel(label: 16), MPLSLabel(label: 17), MPLSLabel(label: 18)])
        let wire = try serializeLayers(
            [mpls, IPv4(proto: .udp, sourceAddress: v4Source, destinationAddress: v4Destination)])
        let decoded = try #require(Packet.decode(wire, startingAt: .mpls, using: .standard).layer(MPLS.self))
        #expect(decoded.labels.map(\.label) == [16, 17, 18])
        #expect(decoded.labels.map(\.bottomOfStack) == [false, false, true])
    }
}

@Test("Incomplete next records survive TLS and DTLS packet reserialization")
func preserveRecordTail() throws {
    for (type, wire) in [
        (LayerType.tls, bytes("15 0303 0002 0100 17 0303")),
        (LayerType.dtls, bytes("15 fefd 0000 000000000001 0002 0100 17 fefd")),
    ] {
        let packet = Packet.decode(wire, startingAt: type, using: .standard)
        #expect(packet.layer(Payload.self)?.layerContents == wire.suffix(3))
        let layers = packet.layers.compactMap { $0 as? any SerializableLayer }
        #expect(try serializeLayers(layers, options: noFixups) == wire)
    }
}
