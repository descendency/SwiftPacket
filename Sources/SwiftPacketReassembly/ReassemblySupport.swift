import Foundation
import SwiftPacketCore

// MARK: - Input ownership

/// Whether the bytes inside a ``DecodedStack`` handed to a reassembly engine
/// may be kept after the call returns.
///
/// Engines retain some input bytes between calls: out-of-order TCP segments,
/// IP fragments and their header template. A `DecodedStack` filled by
/// `StackDecoder.decode(_:into:)` from a `BorrowedPacketView` holds `Data`
/// slices that alias a receive buffer valid only inside the borrow callback,
/// so anything retained from it must be copied first; a stack filled from a
/// `CapturedPacket` or from `Data` owns its bytes, and slices of it can be
/// kept as they are.
///
/// Only *retained* bytes are affected. Bytes an engine hands straight back
/// (in-order TCP deliveries on the fast path) are slices of the input in both
/// cases, so on the borrowed path they too are valid only inside the callback.
/// Stream engines (HTTP, TLS, SSH) always copy what they buffer.
public enum PacketBufferOwnership: Sendable, Hashable {
    /// The stack's bytes are owned `Data` (decoded from a `CapturedPacket`,
    /// a `Packet`'s data, or bare `Data`); retained bytes are kept as slices.
    case owned
    /// The stack's bytes alias a borrowed buffer (decoded from a
    /// `BorrowedPacketView`); every retained byte is copied into owned
    /// storage. The default for `DecodedStack` input, because it is always
    /// safe.
    case borrowed
}

// MARK: - Input

/// What the engines need of a packet that carries TCP. Holds the few fields
/// they read, not the whole layer, which costs several times as much to copy.
struct TCPInput {
    let stream: TCPStreamKey
    /// `stream`, as the tables' key.
    let address: StreamAddress
    let sequenceNumber: UInt32
    let payload: Data
    let syn: Bool
    let ack: Bool
    let fin: Bool
    let rst: Bool
    /// How many bytes at the end of the payload the capture cut off. Looked up
    /// only for a FIN, whose place in the stream it moves: after any other
    /// segment the next one shows what is missing.
    let uncaptured: Int

    /// `nil` when `packet` has no TCP layer.
    init?(_ packet: Packet) {
        // In a tunnel the ports belong to the addresses of the inner packet.
        guard let tcp = packet.layer(TCP.self), let flow = packet.pairedFlow, let transport = flow.transport,
            let address = StreamAddress(network: flow.network, transport: transport)
        else { return nil }
        self.init(tcp, flow.network, transport, address, uncaptured: tcp.fin ? Self.uncaptured(in: packet) : 0)
    }

    /// `nil` when `stack` has no TCP layer.
    @inline(__always)
    init?(_ stack: DecodedStack) {
        guard stack.tcp != nil else { return nil }
        let ports = (source: stack.tcp!.sourcePort, destination: stack.tcp!.destinationPort)
        let transport = Flow(source: Endpoint(port: ports.source), destination: Endpoint(port: ports.destination))
        if stack.ipv4 != nil {
            let addresses = (source: stack.ipv4!.sourceAddress, destination: stack.ipv4!.destinationAddress)
            self.init(
                stack.tcp!,
                Flow(source: Endpoint(addresses.source), destination: Endpoint(addresses.destination)), transport,
                StreamAddress(stack.ipv4!, sourcePort: ports.source, destinationPort: ports.destination),
                uncaptured: stack.tcp!.fin ? stack.ipv4!.uncapturedBytes : 0)
        } else if stack.ipv6 != nil {
            let addresses = (source: stack.ipv6!.sourceAddress, destination: stack.ipv6!.destinationAddress)
            self.init(
                stack.tcp!,
                Flow(source: Endpoint(addresses.source), destination: Endpoint(addresses.destination)), transport,
                StreamAddress(stack.ipv6!, sourcePort: ports.source, destinationPort: ports.destination),
                uncaptured: stack.tcp!.fin ? stack.ipv6!.uncapturedBytes : 0)
        } else {
            return nil
        }
    }

    @inline(__always)
    private init(
        _ tcp: borrowing TCP, _ network: Flow, _ transport: Flow, _ address: StreamAddress, uncaptured: Int
    ) {
        self.stream = TCPStreamKey(network: network, transport: transport)
        self.address = address
        self.sequenceNumber = tcp.sequenceNumber
        self.payload = tcp.payload
        self.syn = tcp.syn
        self.ack = tcp.ack
        self.fin = tcp.fin
        self.rst = tcp.rst
        self.uncaptured = uncaptured
    }

    /// The same for the IP header right before the TCP layer.
    private static func uncaptured(in packet: Packet) -> Int {
        var missing = 0
        for layer in packet.layers {
            if let ip = cast(layer, to: IPv4.self) { missing = ip.uncapturedBytes }
            if let ip = cast(layer, to: IPv6.self) { missing = ip.uncapturedBytes }
            if layer is TCP { break }
        }
        return missing
    }
}

/// The addresses and ports of one direction of a conversation as plain words:
/// what tables that are searched for every packet use as their key. Comparing,
/// hashing and copying one takes a few instructions, where a pair of ``Flow``s
/// goes through four enums.
struct StreamAddress: Hashable, Sendable {
    /// An IPv4 address is the low half of `low`.
    private let sourceHigh: UInt64
    private let sourceLow: UInt64
    private let destinationHigh: UInt64
    private let destinationLow: UInt64
    /// Source port first.
    private let ports: UInt32
    private let isIPv6: Bool

    private init(
        _ source: (high: UInt64, low: UInt64), _ destination: (high: UInt64, low: UInt64), ports: UInt32, isIPv6: Bool
    ) {
        sourceHigh = source.high
        sourceLow = source.low
        destinationHigh = destination.high
        destinationLow = destination.low
        self.ports = ports
        self.isIPv6 = isIPv6
    }

    init(_ ip: borrowing IPv4, sourcePort: UInt16, destinationPort: UInt16) {
        self.init(
            (0, UInt64(ip.sourceAddress.rawValue)), (0, UInt64(ip.destinationAddress.rawValue)),
            ports: UInt32(sourcePort) << 16 | UInt32(destinationPort), isIPv6: false)
    }

    init(_ ip: borrowing IPv6, sourcePort: UInt16, destinationPort: UInt16) {
        self.init(
            (ip.sourceAddress.high, ip.sourceAddress.low), (ip.destinationAddress.high, ip.destinationAddress.low),
            ports: UInt32(sourcePort) << 16 | UInt32(destinationPort), isIPv6: true)
    }

    /// `nil` unless the flows are between IP addresses of one version, and
    /// between ports.
    init?(network: Flow, transport: Flow) {
        guard let source = network.source.ipWords, let destination = network.destination.ipWords,
            source.isIPv6 == destination.isIPv6,
            let sourcePort = transport.source.port, let destinationPort = transport.destination.port
        else { return nil }
        self.init(
            (source.high, source.low), (destination.high, destination.low),
            ports: UInt32(sourcePort) << 16 | UInt32(destinationPort), isIPv6: source.isIPv6)
    }

    /// The other direction.
    var reversed: StreamAddress {
        StreamAddress(
            (destinationHigh, destinationLow), (sourceHigh, sourceLow), ports: ports << 16 | ports >> 16,
            isIPv6: isIPv6)
    }

    /// The same value for both directions.
    var connection: StreamAddress {
        let isOrdered =
            (sourceHigh, sourceLow, ports >> 16) <= (destinationHigh, destinationLow, ports & 0xFFFF)
        return isOrdered ? self : reversed
    }

    static func == (a: StreamAddress, b: StreamAddress) -> Bool {
        let source = (a.sourceHigh ^ b.sourceHigh) | (a.sourceLow ^ b.sourceLow)
        let destination = (a.destinationHigh ^ b.destinationHigh) | (a.destinationLow ^ b.destinationLow)
        return source | destination | UInt64(a.ports ^ b.ports) == 0 && a.isIPv6 == b.isIPv6
    }

    func hash(into hasher: inout Hasher) {
        if isIPv6 {
            hasher.combine(sourceHigh)
            hasher.combine(sourceLow)
            hasher.combine(destinationHigh)
            hasher.combine(destinationLow)
        } else {
            hasher.combine(sourceLow << 32 | destinationLow)
        }
        hasher.combine(ports)
    }
}

extension TCPStreamKey {
    /// This key as plain words; `nil` for one that no packet can have.
    var address: StreamAddress? { StreamAddress(network: network, transport: transport) }
}

extension IPv4 {
    /// How many bytes of the payload the header announces but the capture lacks.
    var uncapturedBytes: Int { max(0, Int(totalLength) - layerContents.count - payload.count) }
}

extension IPv6 {
    /// How many bytes of the payload the header announces but the capture lacks.
    var uncapturedBytes: Int { max(0, Int(payloadLength) - payload.count) }
}

// MARK: - Time

/// The time source shared by every reassembly engine.
///
/// Engines keep time as `Int64` nanoseconds since the Unix epoch (the scale of
/// `CaptureInfo.timestampNanoseconds`). For each call the time is, in order of
/// preference:
///
/// 1. the caller's explicit `now` / `nowNanoseconds`;
/// 2. the packet's capture timestamp (`Packet.captureInfo` /
///    `DecodedStack.captureInfo`);
/// 3. the latest time the engine has already seen (a packet with no metadata,
///    or `flush` / `close` without a time);
/// 4. the wall clock, only while the engine has never seen an explicit or
///    packet time.
///
/// The engine's clock is the maximum time seen so far, and idleness is measured
/// against it. A packet stamped earlier than the clock (non-monotonic or
/// merged captures) is treated as arriving at the current clock time, so it
/// can neither underflow an idle computation nor age everything else out.
///
/// The one exception keeps a single bogus far-future timestamp from freezing
/// the clock: after ``rewindThreshold`` times in a row that are all more than
/// the timeout behind it, the clock moves back to the latest of them.
///
/// Wall-clock readings taken before the first real
/// timestamp are provisional: the first explicit or packet time replaces
/// them (and every entry the engine holds is re-stamped to it), so a replay
/// that starts with a few unstamped packets is not pinned to today's date.
struct ReassemblyClock: Sendable {
    /// The engine's current time; meaningful once anything has been seen.
    private(set) var now: Int64 = .min
    /// Whether `now` comes from explicit or packet times (not the wall clock).
    private(set) var hasTimestamp = false
    /// Consecutive times seen more than the timeout behind `now`, and the
    /// latest of them.
    private var timesBehind = 0
    private var latestBehind: Int64 = .min
    private let timeout: Int64

    /// How many such times in a row move the clock back.
    static let rewindThreshold = 16

    /// - Parameter timeout: the owning engine's idle timeout, in nanoseconds.
    init(timeout: Int64) {
        self.timeout = timeout
    }

    /// What a call to ``advance(explicit:packet:)`` did to the clock, and so
    /// how the engine must adjust the last-activity times it holds.
    enum Adjustment {
        case none
        /// Switched from provisional wall-clock time to the first real
        /// timestamp: every entry becomes "last active now".
        case rebased
        /// Moved back after a run of times far behind it: no entry may be
        /// later than the new time. (Taking the minimum keeps entries in
        /// last-activity order.)
        case rewound

        func apply(to lastActivity: inout Int64, now: Int64) {
            switch self {
            case .none: break
            case .rebased: lastActivity = now
            case .rewound: lastActivity = min(lastActivity, now)
            }
        }
    }

    /// Resolves the time for one call and advances the clock. When the
    /// adjustment is not `.none`, the engine must apply it to what it holds.
    @inline(__always)
    mutating func advance(explicit: Int64?, packet: Int64?) -> (now: Int64, adjustment: Adjustment) {
        if let time = explicit ?? packet {
            if !hasTimestamp {
                let rebased = now != .min
                hasTimestamp = true
                now = time
                return (now, rebased ? .rebased : .none)
            }
            if time >= now {
                now = time
                timesBehind = 0
                return (now, .none)
            }
            let rewound = noteEarlier(time)  // may move `now`
            return (now, rewound ? .rewound : .none)
        }
        if !hasTimestamp {
            let wall = CaptureInfo.nanoseconds(from: Date())
            if wall > now { now = wall }
        }
        return (now, .none)
    }

    /// Counts a time earlier than the clock; moves the clock back and returns
    /// `true` once enough in a row are far behind it.
    private mutating func noteEarlier(_ time: Int64) -> Bool {
        guard Self.isIdle(last: time, now: now, timeout: timeout) else {
            timesBehind = 0
            return false
        }
        latestBehind = timesBehind == 0 ? time : max(latestBehind, time)
        timesBehind += 1
        guard timesBehind >= Self.rewindThreshold else { return false }
        now = latestBehind
        timesBehind = 0
        return true
    }

    /// `timeout` in nanoseconds, saturating (and treating NaN as "never").
    static func nanoseconds(_ timeout: TimeInterval) -> Int64 {
        if timeout.isNaN { return .max }
        let scaled = timeout * 1e9
        if scaled >= 9.2e18 { return .max }
        if scaled <= -9.2e18 { return .min }
        return Int64(scaled.rounded())
    }

    /// Whether an entry last active at `last` has been idle longer than
    /// `timeout` at `now` (`last < now - timeout`, without overflow).
    @inline(__always)
    static func isIdle(last: Int64, now: Int64, timeout: Int64) -> Bool {
        let (elapsed, overflow) = now.subtractingReportingOverflow(last)
        if overflow { return now > last }
        return elapsed > timeout
    }

    static func nanoseconds(_ date: Date?) -> Int64? {
        date.map { CaptureInfo.nanoseconds(from: $0) }
    }
}

// MARK: - LRU table

/// A hash table that also keeps its entries in least-recently-inserted order
/// (an intrusive doubly linked list over a slab of nodes), so the oldest
/// entry can be found and removed in O(1).
///
/// Engines use it as "ordered by last activity": every use of an entry is a
/// ``touch(_:)``, which moves it to the newest end, and because an engine's
/// clock never goes backwards the list order is also the order of the entries'
/// last-activity times. Cap eviction is then O(1) and an idle sweep stops at
/// the first entry that is still active.
///
/// An entry keeps its slot until it is removed, so one hash lookup
/// (``slot(for:)``) is enough to read, change in place and touch it.
struct LRUTable<Key: Hashable, Value> {
    fileprivate struct Node {
        var key: Key?
        var value: Value?
        var older: Int
        var newer: Int
    }

    private var slots: [Key: Int] = [:]
    private var nodes: [Node] = []
    private var freeSlots: [Int] = []
    private var oldestSlot = -1
    private var newestSlot = -1

    init() {}

    var count: Int { slots.count }
    var isEmpty: Bool { slots.isEmpty }

    /// Where the entry for `key` is, valid until that entry is removed.
    @inline(__always)
    func slot(for key: Key) -> Int? { slots[key] }

    /// The value in an occupied slot. Changes happen in place.
    subscript(slot: Int) -> Value {
        @inline(__always) _read { yield nodes[slot].value! }
        @inline(__always) _modify { yield &nodes[slot].value! }
    }

    /// The key in an occupied slot.
    func key(at slot: Int) -> Key { nodes[slot].key! }

    /// Makes the entry in `slot` the newest.
    mutating func touch(_ slot: Int) {
        if slot == newestSlot { return }
        unlink(slot)
        link(slot)
    }

    /// Inserts an entry for a key that has none, as the newest.
    @discardableResult
    mutating func insert(_ key: Key, _ value: Value) -> Int {
        let node = Node(key: key, value: value, older: -1, newer: -1)
        let slot: Int
        if let free = freeSlots.popLast() {
            slot = free
            nodes[slot] = node
        } else {
            slot = nodes.count
            nodes.append(node)
        }
        link(slot)
        slots[key] = slot
        return slot
    }

    /// Removes the entry in `slot` and returns its value.
    @discardableResult
    mutating func remove(at slot: Int) -> Value {
        slots.removeValue(forKey: nodes[slot].key!)
        return release(slot)!
    }

    /// Removes the entry for `key`, if there is one.
    mutating func remove(_ key: Key) {
        guard !slots.isEmpty, let slot = slots.removeValue(forKey: key) else { return }
        _ = release(slot)
    }

    /// Inserts `value` as the newest entry, replacing (and moving) any
    /// existing entry for `key`.
    mutating func append(_ key: Key, _ value: Value) {
        if let existing = slots.removeValue(forKey: key) { _ = release(existing) }
        insert(key, value)
    }

    /// Where the oldest entry is.
    var oldest: Int? { oldestSlot >= 0 ? oldestSlot : nil }

    /// Removes the oldest entry, if there is one.
    mutating func removeOldest() {
        if oldestSlot >= 0 { remove(at: oldestSlot) }
    }

    /// Every occupied slot, oldest first.
    func slotsOldestFirst() -> [Int] {
        var found: [Int] = []
        found.reserveCapacity(slots.count)
        var slot = oldestSlot
        while slot >= 0 {
            found.append(slot)
            slot = nodes[slot].newer
        }
        return found
    }

    /// Mutates every value in place, without changing the order.
    mutating func updateAll(_ body: (inout Value) -> Void) {
        var slot = oldestSlot
        while slot >= 0 {
            body(&nodes[slot].value!)
            slot = nodes[slot].newer
        }
    }

    mutating func removeAll() {
        slots.removeAll()
        nodes.removeAll()
        freeSlots.removeAll()
        oldestSlot = -1
        newestSlot = -1
    }

    private mutating func release(_ slot: Int) -> Value? {
        unlink(slot)
        let value = nodes[slot].value
        nodes[slot] = Node(key: nil, value: nil, older: -1, newer: -1)
        freeSlots.append(slot)
        return value
    }

    /// Takes `slot` out of the list.
    private mutating func unlink(_ slot: Int) {
        let older = nodes[slot].older
        let newer = nodes[slot].newer
        if older >= 0 { nodes[older].newer = newer } else { oldestSlot = newer }
        if newer >= 0 { nodes[newer].older = older } else { newestSlot = older }
    }

    /// Puts `slot` at the newest end of the list.
    private mutating func link(_ slot: Int) {
        nodes[slot].older = newestSlot
        nodes[slot].newer = -1
        if newestSlot >= 0 { nodes[newestSlot].newer = slot } else { oldestSlot = slot }
        newestSlot = slot
    }
}

extension LRUTable: Sendable where Key: Sendable, Value: Sendable {}
extension LRUTable.Node: Sendable where Key: Sendable, Value: Sendable {}

// MARK: - State beside a table

/// What an engine built on ``TCPReassembler/Engine`` knows about each stream,
/// kept at the slot the TCP engine keeps the stream in
/// (`TCPSegmentDelivery.slot`), so finding it takes no hashing.
///
/// The TCP engine reports every slot it gives up, as a delivery with `isEnd`
/// or as an eviction, before the slot can hold another stream.
struct SlotTable<State> {
    /// By slot, to be changed in place.
    var states: [State?] = []
    /// How many slots hold state.
    private(set) var count = 0

    /// Whether `slot` holds state.
    @inline(__always)
    func contains(_ slot: Int) -> Bool { slot < states.count && states[slot] != nil }

    /// Puts `state` in `slot`, in place of what is there.
    mutating func insert(_ state: State, at slot: Int) {
        while slot >= states.count { states.append(nil) }
        if states[slot] == nil { count += 1 }
        states[slot] = state
    }

    /// Empties `slot`.
    @discardableResult
    mutating func remove(at slot: Int) -> State? {
        guard contains(slot) else { return nil }
        count -= 1
        defer { states[slot] = nil }
        return states[slot]
    }

    mutating func removeAll() {
        states.removeAll()
        count = 0
    }
}

extension SlotTable: Sendable where State: Sendable {}
