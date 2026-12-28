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

    /// The value for `key`, without changing its position.
    func peek(_ key: Key) -> Value? {
        guard let slot = slots[key] else { return nil }
        return nodes[slot].value
    }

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

    /// Removes `key` and returns its value (uniquely referenced, so it can be
    /// mutated in place and appended back).
    mutating func take(_ key: Key) -> Value? {
        guard let slot = slots.removeValue(forKey: key) else { return nil }
        return release(slot)
    }

    /// Inserts `value` as the newest entry, replacing (and moving) any
    /// existing entry for `key`.
    mutating func append(_ key: Key, _ value: Value) {
        if let existing = slots.removeValue(forKey: key) { _ = release(existing) }
        insert(key, value)
    }

    /// Where the oldest entry is.
    var oldest: Int? { oldestSlot >= 0 ? oldestSlot : nil }

    /// Removes and returns the oldest entry.
    @discardableResult
    mutating func removeOldest() -> (key: Key, value: Value)? {
        guard oldestSlot >= 0, let key = nodes[oldestSlot].key else { return nil }
        let slot = slots.removeValue(forKey: key)!
        return (key, release(slot)!)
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
