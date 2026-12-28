import Foundation

/// A ``CaptureEngine`` that streams packets lazily from a ``CaptureFileCursor``,
/// keeping memory usage O(1) even for multi-gigabyte memory-mapped files.
///
/// All state is guarded by `lock`. Borrowed reads hold the lock while `body`
/// runs (the views point into the mapping, which `close()` releases), so the
/// lock is recursive: a body that calls back into the same reader (to close
/// it, or to read further) does not deadlock, and never observes the cursor
/// mid-update because `body` is only called between packets.
final class StreamingCaptureEngine: CaptureEngine, @unchecked Sendable {
    let linkType: LinkType
    private let lock = NSRecursiveLock()
    /// `nil` once closed: dropping it releases the buffer (the file mapping).
    private var cursor: CaptureFileCursor?
    /// Set by cancellation; the source then reports end of source, like the
    /// libpcap and AF_PACKET engines.
    private var stopped = false
    /// Read ahead by an iterator that was dropped; delivered before the
    /// cursor's next packet.
    private var returned = ReturnedPackets()

    init(cursor: CaptureFileCursor) {
        self.linkType = cursor.linkType
        self.cursor = cursor
    }

    /// The whole capture buffer, or `nil` after ``close()``.
    var data: Data? {
        lock.lock()
        defer { lock.unlock() }
        return cursor?.data
    }

    /// Releases the buffer; every later read reports end of source.
    func close() {
        lock.lock()
        cursor = nil
        returned.removeAll()
        lock.unlock()
    }

    func unread(_ packets: [CapturedPacket]) {
        lock.lock()
        defer { lock.unlock() }
        if !stopped, cursor != nil { returned.putBack(packets) }
    }

    func next() async throws -> CapturedPacket? {
        if Task.isCancelled {
            stop()
            return nil
        }
        return nextSynchronously()
    }

    /// Every remaining packet in a file is "already available", so a batch is
    /// simply the next `maxCount` packets, parsed under one lock.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
        if Task.isCancelled {
            stop()
            return nil
        }
        return nextBatchSynchronously(maxCount: max(1, maxCount))
    }

    // No hop needed: the file is read right here, on the caller's thread
    // (with Swift 6.2+, also on the caller's executor).
    #if compiler(>=6.2)
        nonisolated(nonsending)
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try lendUnlessCancelled(maxCount: maxCount, state: &state, body)
        }
    #else
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try lendUnlessCancelled(maxCount: maxCount, state: &state, body)
        }
    #endif

    private func lendUnlessCancelled<State>(
        maxCount: Int, state: inout State,
        _ body: (borrowing BorrowedPacketView, inout State) throws -> Void
    ) throws -> Int {
        if Task.isCancelled {
            stop()
            return 0
        }
        return try forEachBorrowedPacketSynchronously(maxCount: maxCount) { try body($0, &state) }
    }

    /// Lends up to `maxCount` packets as views into the buffer. The views'
    /// memory stays valid for each call of `body`: `bytes` keeps the buffer
    /// alive even if `body` closes the reader.
    func forEachBorrowedPacketSynchronously(
        maxCount: Int, _ body: (borrowing BorrowedPacketView) throws -> Void
    ) rethrows -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped, let bytes = cursor?.data else { return 0 }
        let limit = max(1, maxCount)
        let base = bytes.startIndex
        return try bytes.withUnsafeBytes { raw in
            let buffer = raw.bindMemory(to: UInt8.self)
            var count = 0
            while count < limit, let packet = returned.takeFirst() {
                count += 1
                try packet.withBorrowedView(body)
            }
            while count < limit, let record = cursor?.nextRecord() {
                count += 1
                let view = BorrowedPacketView(
                    buffer: UnsafeBufferPointer(
                        rebasing: buffer[record.offset..<(record.offset + record.length)]),
                    backing: bytes[(base + record.offset)..<(base + record.offset + record.length)],
                    info: record.info, linkType: record.linkType)
                try body(view)
            }
            return count
        }
    }

    private func stop() {
        lock.lock()
        stopped = true
        returned.removeAll()
        lock.unlock()
    }

    private func nextSynchronously() -> CapturedPacket? {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped else { return nil }
        return returned.takeFirst() ?? cursor?.next()
    }

    private func nextBatchSynchronously(maxCount: Int) -> [CapturedPacket]? {
        lock.lock()
        defer { lock.unlock() }
        guard !stopped, cursor != nil else { return nil }
        if !returned.isEmpty { return returned.take(maxCount) }
        var batch: [CapturedPacket] = []
        batch.reserveCapacity(min(maxCount, 256))
        while batch.count < maxCount, let packet = cursor!.next() {
            batch.append(packet)
        }
        return batch.isEmpty ? nil : batch
    }
}
