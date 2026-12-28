import Cpcap
import Foundation
import SwiftPacketCore

/// A compiled BPF filter program that can be evaluated against packets in
/// userspace — no live device or elevated privileges required.
///
/// The expression is compiled against a throwaway "dead" handle
/// (`pcap_open_dead`) for a given link type, after which the compiled program is
/// self-contained. Matching uses `pcap_offline_filter`, which runs the BPF
/// bytecode over a packet without touching the kernel. This is the building
/// block for filtering already-captured packets (from a file, memory, or a
/// live stream) after the fact.
///
/// For filtering *at the source* (in the kernel, before packets reach your
/// process), use ``LiveCapture/setFilter(_:)`` or ``PcapFileReader/setFilter(_:)``
/// instead, which is more efficient for live capture.
///
/// The compiled program is immutable after initialization and
/// `pcap_offline_filter` only reads it, so evaluating one program from multiple
/// threads concurrently is safe.
public final class BPFProgram: @unchecked Sendable {
    private var program = bpf_program()

    /// The link type the filter was compiled for.
    public let linkType: LinkType

    /// The original filter expression.
    public let expression: String

    /// Compiles `expression` for `linkType`.
    /// - Throws: ``PcapError`` of kind ``PcapError/Kind/filterCompileFailed``.
    public init(
        _ expression: String,
        linkType: LinkType = .ethernet,
        snapshotLength: Int32 = 262_144,
        optimize: Bool = true
    ) throws {
        self.linkType = linkType
        self.expression = expression

        guard let dead = pcap_open_dead(linkType.rawValue, snapshotLength) else {
            throw PcapError(
                kind: .unsupportedOperation,
                message: "pcap_open_dead failed for link type \(linkType.rawValue)")
        }
        defer { pcap_close(dead) }

        let status = PcapCompileLock.withLock {
            expression.withCString { cString in
                pcap_compile(dead, &program, cString, optimize ? 1 : 0, 0xFFFF_FFFF)
            }
        }
        guard status == 0 else {
            let text = pcap_geterr(dead).map { String(cString: $0) } ?? "filter compile error"
            throw PcapError(
                kind: .filterCompileFailed,
                message: "failed to compile filter \"\(expression)\": \(text)", code: status)
        }
    }

    deinit {
        pcap_freecode(&program)
    }

    /// Returns whether `packet` matches the filter.
    ///
    /// Returns `false` if `packet.linkType != self.linkType` (a BPF program
    /// compiled for one link-layer framing cannot safely be applied to another).
    public func matches(_ packet: CapturedPacket) -> Bool {
        guard packet.linkType == linkType else { return false }
        return matches(packet.data, originalLength: packet.info.originalLength)
    }

    /// The compiled instructions, valid as long as this object is.
    var instructions: bpf_program { program }

    /// Returns whether `data` (a packet of `originalLength` bytes on the wire)
    /// matches the filter.
    public func matches(_ data: Data, originalLength: Int? = nil) -> Bool {
        // Borrow a local (shallow) copy so evaluation never needs exclusive
        // access to `self.program`; the compiled instructions are shared and are
        // only freed once, in deinit.
        bpfMatches(program, data, originalLength: originalLength)
    }
}

/// Runs a compiled program over one packet with `pcap_offline_filter`.
func bpfMatches(_ compiled: bpf_program, _ data: Data, originalLength: Int?) -> Bool {
    data.withUnsafeBytes { bpfMatches(compiled, $0, originalLength: originalLength) }
}

/// Runs a compiled program over one packet with `pcap_offline_filter`.
func bpfMatches(_ compiled: bpf_program, _ data: UnsafeRawBufferPointer, originalLength: Int?) -> Bool {
    var header = pcap_pkthdr()
    let caplen = data.count
    let wirelen = max(caplen, originalLength ?? caplen)
    header.caplen = UInt32(truncatingIfNeeded: caplen)
    header.len = UInt32(truncatingIfNeeded: wirelen)

    var emptySentinel: UInt8 = 0

    return withUnsafePointer(to: compiled) { (programPtr: UnsafePointer<bpf_program>) -> Bool in
        withUnsafePointer(to: header) { (headerPtr: UnsafePointer<pcap_pkthdr>) -> Bool in
            guard let base = data.baseAddress, !data.isEmpty else {
                return withUnsafePointer(to: &emptySentinel) { sentinel in
                    pcap_offline_filter(programPtr, headerPtr, sentinel) != 0
                }
            }
            return pcap_offline_filter(programPtr, headerPtr, base.assumingMemoryBound(to: UInt8.self)) != 0
        }
    }
}

/// Evaluates a single tcpdump BPF filter expression across packets with
/// different link types (such as multi-interface `.pcapng` files mixing
/// Ethernet, Linux SLL, and Raw IP).
///
/// Validates syntax eagerly on `initialLinkType` at initialization, then lazily
/// compiles and caches one ``BPFProgram`` per distinct ``LinkType`` observed.
/// Thread-safe and `Sendable`.
public final class MultiLinkBPFProgram: @unchecked Sendable {
    public let expression: String
    private let snapshotLength: Int32
    private let optimize: Bool
    private let lock = NSLock()
    private var cache: [LinkType: BPFProgram]

    /// Compiles `expression` against `initialLinkType` (default `.ethernet`) to
    /// validate syntax immediately.
    /// - Throws: ``PcapError`` if `expression` is invalid for `initialLinkType`.
    public init(
        _ expression: String,
        initialLinkType: LinkType = .ethernet,
        snapshotLength: Int32 = 262_144,
        optimize: Bool = true
    ) throws {
        self.expression = expression
        self.snapshotLength = snapshotLength
        self.optimize = optimize
        let initial = try BPFProgram(
            expression, linkType: initialLinkType, snapshotLength: snapshotLength,
            optimize: optimize)
        self.cache = [initialLinkType: initial]
    }

    /// Returns whether `packet` matches the filter, compiling and caching a
    /// ``BPFProgram`` for `packet.linkType` on first encounter.
    /// - Throws: ``PcapError`` if the expression cannot be compiled for `packet.linkType`.
    public func matches(_ packet: CapturedPacket) throws -> Bool {
        let program = try program(for: packet.linkType)
        return program.matches(packet)
    }

    /// Returns the cached ``BPFProgram`` for `linkType`, compiling one if needed.
    public func program(for linkType: LinkType) throws -> BPFProgram {
        lock.lock()
        if let cached = cache[linkType] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let compiled = try BPFProgram(
            expression, linkType: linkType, snapshotLength: snapshotLength, optimize: optimize)
        lock.lock()
        defer { lock.unlock() }
        if let existing = cache[linkType] {
            return existing
        }
        cache[linkType] = compiled
        return compiled
    }
}
