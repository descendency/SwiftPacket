import SwiftPacketCore

/// Bidirectional counts for one retained flow.
public struct FlowTotals: Equatable, Sendable {
    public var packets = 0
    public var bytes = 0
    public init() {}
}

package struct FlowLedger: Sendable {
    private var table = LRUTable<ConnectionKey, FlowTotals>()
    private let capacity: Int
    package private(set) var evictions = 0

    package init(capacity: Int) { self.capacity = capacity }

    package mutating func reserveCapacity(_ count: Int) {
        table.reserveCapacity(min(count, capacity))
    }

    package mutating func record(_ key: ConnectionKey, bytes: Int) {
        let slot: Int
        if let existing = table.slot(for: key) {
            slot = existing
            table.touch(slot)
        } else {
            if table.count == capacity {
                table.removeOldest()
                evictions += 1
            }
            slot = table.insert(key, FlowTotals())
        }
        table[slot].packets += 1
        table[slot].bytes += bytes
    }

    // Merge directly into the final report without building a hash table per worker.
    package var snapshot: [(ConnectionKey, FlowTotals)] {
        table.entriesOldestFirst()
    }
}
