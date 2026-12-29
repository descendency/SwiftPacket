import Foundation
import Dispatch

/// Opt-in batch trace for one pipeline at a time. May span sequential runs
/// with the same worker count. Finish the archive before taking a snapshot.
public final class QueueProfiler: @unchecked Sendable {
    public struct Window: Codable, Sendable {
        public var ns: UInt64 = 0
        // Worker-ns summed across lanes. Empty is split by producer state.
        public var busy: UInt64 = 0, ready: UInt64 = 0, backlog: UInt64 = 0
        public var emptyAdmission: UInt64 = 0, emptyCap: UInt64 = 0, emptyDrain: UInt64 = 0
        public var emptyOther: UInt64 = 0, emptyReceipt: UInt64 = 0
        public var admission: UInt64 = 0, cap: UInt64 = 0, drain: UInt64 = 0, receipt: UInt64 = 0
        public var archiveActive: UInt64 = 0, archiveQueued: UInt64 = 0, archiveEmpty: UInt64 = 0
        public var archivePeak = 0, workerQueuePeak = 0, packets = 0
    }
    public struct Snapshot: Codable, Sendable {
        public let windows: [Window]
        public let workerBusy: [UInt64]
        public let workerReady: [UInt64]
        public let workerQueued: [UInt64]
    }
    public enum Failure: Error { case overflow, inconsistentTrace }
    enum Event {
        case submit(Int), start(Int), end(Int), archiveSubmit, archiveStart, archiveEnd
        case admission, cap, drain, idle, receipt, received, delivered(Int)
    }
    private struct Stamp {
        let time: UInt64
        let event: Event
    }
    private let lock = NSLock()
    private var events: [Stamp] = []
    private let limit: Int
    private var overflow = false

    public init(maxEvents: Int = 6_000_000) {
        limit = max(0, maxEvents)
        events.reserveCapacity(min(limit, 100_000))
    }

    func record(_ event: Event, at time: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        lock.withLock {
            if events.count < limit { events.append(Stamp(time: time, event: event)) }
            else { overflow = true }
        }
    }

    /// Integrate transitions on a monotonic clock after timing has stopped.
    public func snapshot(start: UInt64, elapsed: UInt64, workers: Int,
                         interval: UInt64 = 10_000_000) throws -> Snapshot {
        guard workers > 0, interval > 0, elapsed > 0, elapsed <= UInt64.max - start,
              elapsed / interval < 1_000_000 else { throw Failure.inconsistentTrace }
        let sorted = try lock.withLock {
            if overflow { throw Failure.overflow }
            return events.sorted { $0.time < $1.time }
        }
        var windows = Array(repeating: Window(), count: Int((elapsed - 1) / interval) + 1)
        var queue = Array(repeating: 0, count: workers)
        var active = Array(repeating: false, count: workers)
        var busy = Array(repeating: UInt64(0), count: workers), ready = busy, queued = busy
        var phase = Event.idle, receipt = false, archive = 0, writing = 0
        var previous = start
        func advance(_ now: UInt64) {
            while previous < now {
                let i = Int((previous - start) / interval)
                let dt = min(now - previous, interval - (previous - start) % interval)
                previous += dt
                var w = windows[i]
                w.ns += dt
                var empty: UInt64 = 0
                for j in queue.indices {
                    let waiting = dt * UInt64(queue[j])
                    queued[j] += waiting
                    w.backlog += waiting
                    w.workerQueuePeak = max(w.workerQueuePeak, queue[j])
                    if active[j] { busy[j] += dt; w.busy += dt }
                    else if queue[j] > 0 { ready[j] += dt; w.ready += dt }
                    else { empty += dt }
                }
                switch phase {
                case .admission: w.emptyAdmission += empty; w.admission += dt
                case .cap: w.emptyCap += empty; w.cap += dt
                case .drain: w.emptyDrain += empty; w.drain += dt
                default: w.emptyOther += empty
                }
                if receipt { w.emptyReceipt += empty; w.receipt += dt }
                if writing > 0 { w.archiveActive += dt }
                if archive + writing == 0 { w.archiveEmpty += dt }
                w.archiveQueued += UInt64(archive) * dt
                w.archivePeak = max(w.archivePeak, archive)
                windows[i] = w
            }
        }
        for stamp in sorted {
            guard stamp.time >= start, stamp.time <= start + elapsed else { throw Failure.inconsistentTrace }
            advance(stamp.time)
            switch stamp.event {
            case .submit(let i):
                guard queue.indices.contains(i) else { throw Failure.inconsistentTrace }
                queue[i] += 1
            case .start(let i):
                guard queue.indices.contains(i), queue[i] > 0, !active[i] else { throw Failure.inconsistentTrace }
                queue[i] -= 1
                active[i] = true
            case .end(let i):
                guard queue.indices.contains(i), active[i] else { throw Failure.inconsistentTrace }
                active[i] = false
            case .archiveSubmit: archive += 1
            case .archiveStart: archive -= 1; writing += 1
            case .archiveEnd: writing -= 1
            case .receipt: receipt = true
            case .received: receipt = false
            case .delivered(let n): windows[min(windows.count - 1, Int((previous - start) / interval))].packets += n
            default: phase = stamp.event
            }
            guard archive >= 0, writing >= 0 else { throw Failure.inconsistentTrace }
        }
        guard archive + writing == 0, !active.contains(true), queue.allSatisfy({ $0 == 0 }),
              !receipt else { throw Failure.inconsistentTrace }
        advance(start + elapsed)
        return Snapshot(windows: windows, workerBusy: busy, workerReady: ready, workerQueued: queued)
    }
}
