import Cpcap
import Dispatch  // explicit for Linux, where Foundation does not re-export it
import Foundation
import SwiftPacketCore
#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// Owns a libpcap handle (`pcap_t*`) and turns its blocking read API into an
/// `async` pull-based sequence (single-packet, batched `pcap_dispatch`, and
/// scoped zero-copy borrowed reads).
///
/// ## Concurrency design
///
/// `pcap_t*` is a stateful, non-`Sendable`, non-thread-safe C handle, so this
/// type is `@unchecked Sendable` and upholds the invariant manually:
///
/// - The handle is only ever *read* on a single private serial `DispatchQueue`.
///   Reads never stall a cooperative-pool thread.
/// - For live captures, `pcap_get_selectable_fd` is paired with a self-pipe
///   (`pipe` + `poll`) so cancellation or `close()` wakes an idle interface in
///   microseconds instead of waiting out libpcap's read timeout, in addition to
///   calling `pcap_breakloop`. The handle is put in non-blocking mode, so reads
///   drain libpcap's buffer directly and `poll` runs only once it is empty.
/// - Other calls on the handle run on the same queue. They wake a read that is
///   waiting for traffic, which lines up again behind them (``CaptureQueue``).
/// - Closing happens once, either after the read loop ends or in `deinit`.
///   Because each queued read block retains `self`, `deinit` cannot run while a
///   read is in flight, so closing never races a read.
final class PcapEngine: CaptureEngine, @unchecked Sendable {
    private let handle: OpaquePointer
    private let isLive: Bool
    private let queue: CaptureQueue
    private let lock = NSLock()
    private var closed = false
    private var stopRequested = false

    private var _linkType: LinkType

    /// Whether the handle delivers nanosecond timestamps (`tv_usec` then
    /// holds nanoseconds). Fixed once the handle is activated or opened.
    let nanosecondTimestamps: Bool

    /// Selectable file descriptor for live capture handles (`-1` when unsupported
    /// or for savefiles).
    private let selectableFD: Int32
    /// Wakes `poll()` immediately on cancellation/close. Only live handles
    /// with a selectable descriptor have one.
    private let wakePipe: WakePipe?
    /// Whether the live handle is in non-blocking mode. Then reads are tried
    /// first and `poll()` runs only when the buffer is empty, rather than a
    /// `poll()` syscall before every packet. Set once in `init`.
    private let nonBlocking: Bool

    /// The link-layer type reported by the handle.
    var linkType: LinkType {
        lock.lock()
        defer { lock.unlock() }
        return _linkType
    }

    init(handle: OpaquePointer, isLive: Bool = true) {
        self.handle = handle
        self.isLive = isLive
        self._linkType = LinkType(rawValue: pcap_datalink(handle))
        self.nanosecondTimestamps =
            pcap_get_tstamp_precision(handle) == PCAP_TSTAMP_PRECISION_NANO
        self.queue = CaptureQueue(label: "com.swiftpacket.capture")

        var nonBlocking = false
        var wakePipe: WakePipe?
        if isLive {
            let sfd = pcap_get_selectable_fd(handle)
            self.selectableFD = sfd
            if sfd >= 0 { wakePipe = WakePipe() }
            if wakePipe != nil {
                // Only with a pollable fd and a wake pipe: otherwise an
                // empty non-blocking read would have nothing to wait on.
                // On failure, stay in blocking mode (reads wait out the
                // capture timeout, as before).
                var errbuf = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
                nonBlocking = pcap_setnonblock(handle, 1, &errbuf) == 0
            }
        } else {
            self.selectableFD = -1
        }
        self.nonBlocking = nonBlocking
        self.wakePipe = wakePipe
        queue.dispatchQueue.setSpecific(key: queueKey, value: ObjectIdentifier(self))
    }

    // Read state confined to `queue`, like the handle itself.

    /// Read ahead by an iterator that was dropped; delivered before anything
    /// libpcap has not handed over yet.
    private var returned = ReturnedPackets()
    /// A read error that arrived after packets in the same batch. The packets
    /// are returned first; the next read throws this.
    private var pendingError: PcapError?

    /// Marks `queue` so ``close()`` can tell it is running on it (from inside
    /// a borrowed-read body).
    private let queueKey = DispatchSpecificKey<ObjectIdentifier>()

    deinit {
        lock.lock()
        let alreadyClosed = closed
        closed = true
        lock.unlock()
        if !alreadyClosed {
            pcap_close(handle)
        }
        wakePipe?.close()
    }

    /// Explicitly interrupts any in-flight capture read and closes the handle.
    /// Idempotent; safe to call from any thread, including from a borrowed
    /// read's body (which runs on `queue`): then reading stops at once and the
    /// handle, which owns the buffer the body's view points into, is closed
    /// right after the current batch.
    func close() {
        requestStop()
        if DispatchQueue.getSpecific(key: queueKey) == ObjectIdentifier(self) {
            queue.dispatchQueue.async { [self] in closeOnQueue() }
            return
        }
        let closing = DispatchWorkItem { [self] in closeOnQueue() }
        queue.dispatchQueue.async(execute: closing)
        if isLive {
            closing.wait()
        } else {
            // A read of a pipe cannot be interrupted while it waits for the
            // writer. Leave the handle to be closed once that read returns.
            _ = closing.wait(timeout: .now() + .milliseconds(500))
        }
    }

    func unread(_ packets: [CapturedPacket]) {
        // Asynchronous (this runs in an iterator's `deinit`), and still ahead
        // of any later read, because the queue is serial.
        queue.dispatchQueue.async { [self] in
            if !shouldStop { returned.putBack(packets) }
        }
    }

    /// Runs on `queue`.
    private func closeOnQueue() {
        returned.removeAll()
        lock.lock()
        let alreadyClosed = closed
        closed = true
        lock.unlock()
        if !alreadyClosed {
            pcap_close(handle)
        }
        wakePipe?.close()
    }

    /// Wraps this engine in a single-pass async sequence.
    func makeSequence() -> PacketSequence {
        PacketSequence(engine: self)
    }

    /// Compiles `expression` and installs it on the handle so that subsequent
    /// reads only yield matching packets. Runs on the private queue, serialized
    /// with reads.
    func setFilter(_ expression: String, optimize: Bool = true) throws {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            var program = bpf_program()
            let compiled = PcapCompileLock.withLock {
                expression.withCString { cString in
                    pcap_compile(handle, &program, cString, optimize ? 1 : 0, 0xFFFF_FFFF)
                }
            }
            guard compiled == 0 else {
                // Always a compile error, whatever status libpcap returned.
                let text = pcap_geterr(handle).map { String(cString: $0) } ?? "filter compile error"
                throw PcapError(
                    kind: .filterCompileFailed,
                    message: "failed to compile filter \"\(expression)\": \(text)", code: compiled)
            }
            defer { pcap_freecode(&program) }

            let applied = pcap_setfilter(handle, &program)
            guard applied == 0 else {
                throw PcapError.libpcap(
                    handle, status: applied, fallback: .filterInstallFailed,
                    prefix: "failed to install filter: ", otherwise: "setfilter error")
            }
            // Packets handed back by a dropped iterator were read before this
            // filter; hold them to it like everything after.
            returned.keep { bpfMatches(program, $0.data, originalLength: $0.info.originalLength) }
        }
    }

    /// Restricts captured packets to incoming, outgoing, or both directions.
    func setDirection(_ direction: CaptureDirection) throws {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            let cDirection: pcap_direction_t
            switch direction {
            case .inOut: cDirection = PCAP_D_INOUT
            case .incoming: cDirection = PCAP_D_IN
            case .outgoing: cDirection = PCAP_D_OUT
            }
            let status = pcap_setdirection(handle, cDirection)
            guard status == 0 else {
                throw PcapError.libpcap(
                    handle, status: status, fallback: .unsupportedOperation,
                    otherwise: "pcap_setdirection error")
            }
        }
    }

    /// Lists the link-layer header types supported by this capture handle.
    func availableDatalinks() throws -> [LinkType] {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            var list: UnsafeMutablePointer<Int32>?
            let count = pcap_list_datalinks(handle, &list)
            guard count >= 0 else {
                throw PcapError.libpcap(
                    handle, status: count, fallback: .other, otherwise: "pcap_list_datalinks error")
            }
            guard let list else { return [] }
            defer { pcap_free_datalinks(list) }
            var result: [LinkType] = []
            result.reserveCapacity(Int(count))
            for index in 0..<Int(count) {
                result.append(LinkType(rawValue: list[index]))
            }
            return result
        }
    }

    /// Switches the handle's link-layer header type (for example, to
    /// `.ieee80211Radio` on a monitor-mode wireless interface).
    func setDatalink(_ newLinkType: LinkType) throws {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            let status = pcap_set_datalink(handle, newLinkType.rawValue)
            guard status == 0 else {
                throw PcapError.libpcap(
                    handle, status: status, fallback: .unsupportedOperation,
                    otherwise: "pcap_set_datalink error")
            }
            lock.lock()
            _linkType = newLinkType
            lock.unlock()
        }
    }

    /// Reads the handle's cumulative capture counters via `pcap_stats`.
    /// Only valid on live captures — libpcap returns an error for savefiles.
    func statistics() throws -> CaptureStatistics {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            var stat = pcap_stat()
            let status = pcap_stats(handle, &stat)
            guard status == 0 else {
                // libpcap never has statistics for a savefile.
                throw PcapError.libpcap(
                    handle, status: status, fallback: isLive ? .other : .unsupportedOperation,
                    otherwise: "pcap_stats error")
            }
            return CaptureStatistics(
                received: UInt64(stat.ps_recv),
                dropped: UInt64(stat.ps_drop),
                interfaceDropped: UInt64(stat.ps_ifdrop)
            )
        }
    }

    /// Injects a raw frame via `pcap_inject`. Serialized with reads.
    /// - Returns: the number of bytes written.
    func inject(_ data: Data) throws -> Int {
        try queue.sync(waking: wakeRead) {
            guard !isClosed else { throw PcapError.handleClosed }
            var emptySentinel: UInt8 = 0
            let written: Int32
            if data.isEmpty {
                written = withUnsafePointer(to: &emptySentinel) { ptr in
                    pcap_inject(handle, ptr, 0)
                }
            } else {
                written = data.withUnsafeBytes { raw in
                    pcap_inject(handle, raw.baseAddress!, raw.count)
                }
            }
            guard written >= 0 else {
                // A savefile cannot inject at all; on a live handle it is I/O.
                throw PcapError.libpcap(
                    handle, status: written, fallback: isLive ? .io : .unsupportedOperation,
                    otherwise: "pcap_inject error")
            }
            return Int(written)
        }
    }

    /// Reads the next packet, suspending until one is available, the source is
    /// exhausted (returns `nil`), or the task is cancelled (returns `nil`).
    func next() async throws -> CapturedPacket? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.read(continuation) { [self] in try readOne() }
            }
        } onCancel: {
            requestStop()
        }
    }

    /// Reads up to `maxCount` packets in a single queue hop using `pcap_dispatch`,
    /// amortizing continuation and scheduling overhead across bursts (SP-25).
    /// Returns `nil` on EOF or cancellation; otherwise returns a non-empty batch.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
        let limit = max(1, maxCount)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.read(continuation) { [self] in try readBatch(maxCount: limit) }
            }
        } onCancel: {
            requestStop()
        }
    }

    /// Reads the next packet and lends a zero-copy ``BorrowedPacketView``
    /// pointing directly at libpcap's receive buffer for the duration of `body`
    /// (SP-29). Returns `nil` on EOF or cancellation.
    func withNextBorrowedPacket<R: Sendable>(
        _ body: @Sendable @escaping (borrowing BorrowedPacketView) throws -> R
    ) async throws -> R? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                queue.read(continuation) { [self] in try readOneBorrowed(body) }
            }
        } onCancel: {
            requestStop()
        }
    }

    /// Lends up to `maxCount` packets as views over libpcap's buffer, on the
    /// private queue, with `state` moved there and back (see
    /// ``BorrowedBatch/run(on:state:onCancel:_:)``). `0` on end of source,
    /// close, or cancellation.
    #if compiler(>=6.2)
        nonisolated(nonsending)
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try await BorrowedBatch.run(
                on: queue.dispatchQueue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
        }
    #else
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try await BorrowedBatch.run(
                on: queue.dispatchQueue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
        }
    #endif

    /// Ends the wait of a read, which then lets other work go first.
    private func wakeRead() { wakePipe?.wake() }

    private var stopHandler: @Sendable () -> Void {
        { [self] in requestStop() }
    }

    /// The queue-side work of one borrowed batch.
    private func borrowedWork<State: Sendable>(
        _ maxCount: Int,
        _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
    ) -> @Sendable (inout State) throws -> Int {
        let limit = max(1, maxCount)
        return { [self] state in try readBorrowedBatch(maxCount: limit, state: &state, body) }
    }

    /// Runs on `queue`. Waits for one packet, then lends whatever else libpcap
    /// can hand over without waiting: a savefile always can; a non-blocking
    /// live handle reports an empty buffer; a blocking live handle would wait
    /// out its timeout, so it lends one packet per call.
    private func readBorrowedBatch<State>(
        maxCount: Int, state: inout State,
        _ body: (borrowing BorrowedPacketView, inout State) throws -> Void
    ) throws -> Int {
        guard try readOneBorrowed({ try body($0, &state) }) != nil else { return 0 }
        guard !isLive || nonBlocking else { return 1 }
        var count = 1
        while count < maxCount {
            guard try readOneBorrowed(waiting: false, { try body($0, &state) }) != nil else { break }
            count += 1
        }
        return count
    }

    /// Throws the error left over from the previous batch, if any.
    private func throwPendingError() throws {
        guard let error = pendingError else { return }
        pendingError = nil
        throw error
    }

    /// The error for a failed read (`pcap_next_ex` / `pcap_dispatch`).
    private func readError(_ status: Int32) -> PcapError {
        PcapError.libpcap(handle, status: status, fallback: .io, otherwise: "capture error")
    }

    /// Whether a stop or close has been requested — one lock acquisition.
    private var shouldStop: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopRequested || closed
    }

    /// Called only when a non-blocking read found nothing buffered: waits on
    /// `selectableFD` and `wakePipe` so new traffic resumes reading promptly
    /// and cancellation wakes an idle interface in microseconds (SP-26).
    /// Returns `false` if stop/close was requested.
    private func waitForTraffic() -> Bool {
        if shouldStop { return false }
        guard let wakePipe else { return true }

        // Stack storage: no per-wait array allocation.
        var fds = (
            pollfd(fd: selectableFD, events: Int16(POLLIN), revents: 0),
            pollfd(fd: wakePipe.readDescriptor, events: Int16(POLLIN), revents: 0)
        )
        // Bounded 50ms timeout so BSD BPF read timeouts still flush buffered
        // packets even when BIOCIMMEDIATE is off, while wakePipe wakes in µs.
        _ = withUnsafeMutablePointer(to: &fds) { pair in
            pair.withMemoryRebound(to: pollfd.self, capacity: 2) { poll($0, 2, 50) }
        }
        if fds.1.revents != 0 { wakePipe.drain() }
        return !shouldStop
    }

    /// Handles a read that produced no packet (`pcap_next_ex`/`pcap_dispatch`
    /// returning 0): a non-blocking handle waits for traffic; a blocking one
    /// already waited out its timeout inside libpcap. Returns `false` to stop.
    private func idle() throws -> Bool {
        guard nonBlocking ? waitForTraffic() : !shouldStop else { return false }
        try queue.giveWay()
        return true
    }

    // The read loops below run only on `queue`, the same queue `setDatalink`
    // writes `_linkType` on, so they read it without taking the lock.

    /// Runs on `queue`. Loops past live-capture timeouts until it produces a
    /// packet, reaches the end of the source, or is asked to stop.
    private func readOne() throws -> CapturedPacket? {
        while true {
            if shouldStop { return nil }
            if let packet = returned.takeFirst() { return packet }
            try throwPendingError()

            var headerPtr: UnsafeMutablePointer<pcap_pkthdr>?
            var dataPtr: UnsafePointer<UInt8>?
            let status = pcap_next_ex(handle, &headerPtr, &dataPtr)

            switch status {
            case 1:  // a packet was read
                guard let headerPtr, let dataPtr else { continue }
                let header = headerPtr.pointee
                // Copy out of libpcap's reused buffer immediately.
                let bytes = Data(bytes: dataPtr, count: Int(header.caplen))
                return CapturedPacket(
                    data: bytes,
                    info: CaptureInfo(header, nanosecondPrecision: nanosecondTimestamps, isSavefile: !isLive),
                    linkType: _linkType
                )
            case 0:  // nothing buffered (non-blocking) or live timeout: wait
                if try !idle() { return nil }
            case -2:  // PCAP_ERROR_BREAK: end of a savefile, or pcap_breakloop
                return nil
            default:  // -1 PCAP_ERROR and anything else
                throw readError(status)
            }
        }
    }

    /// With `waiting` false, returns `nil` instead of waiting when libpcap has
    /// nothing buffered (callers use it only where `pcap_next_ex` does not
    /// block: savefiles and non-blocking live handles).
    private func readOneBorrowed<R>(
        waiting: Bool = true,
        _ body: (borrowing BorrowedPacketView) throws -> R
    ) throws -> R? {
        while true {
            if shouldStop { return nil }
            if let packet = returned.takeFirst() { return try packet.withBorrowedView(body) }
            try throwPendingError()

            var headerPtr: UnsafeMutablePointer<pcap_pkthdr>?
            var dataPtr: UnsafePointer<UInt8>?
            let status = pcap_next_ex(handle, &headerPtr, &dataPtr)

            switch status {
            case 1:
                guard let headerPtr, let dataPtr else { continue }
                let header = headerPtr.pointee
                let buf = UnsafeBufferPointer(start: dataPtr, count: Int(header.caplen))
                let view = BorrowedPacketView(
                    buffer: buf,
                    info: CaptureInfo(header, nanosecondPrecision: nanosecondTimestamps, isSavefile: !isLive),
                    linkType: _linkType
                )
                return try body(view)
            case 0:
                if try !waiting || !idle() { return nil }
            case -2:
                return nil
            default:
                throw readError(status)
            }
        }
    }

    private func readBatch(maxCount: Int) throws -> [CapturedPacket]? {
        let collector = PcapBatchCollector(
            capacity: min(maxCount, 256), linkType: _linkType,
            nanosecondTimestamps: nanosecondTimestamps, isSavefile: !isLive)
        let cnt = Int32(min(maxCount, Int(Int32.max)))

        while true {
            if shouldStop {
                return collector.packets.isEmpty ? nil : collector.packets
            }
            if !returned.isEmpty { return returned.take(maxCount) }
            try throwPendingError()

            let status: Int32 = withExtendedLifetime(collector) {
                let raw = Unmanaged.passUnretained(collector).toOpaque()
                let userPtr = raw.assumingMemoryBound(to: UInt8.self)
                return pcap_dispatch(handle, cnt, pcapBatchCallback, userPtr)
            }

            if status > 0 {
                return collector.packets
            }
            if status == 0 {
                if !isLive {
                    // Savefile EOF.
                    return collector.packets.isEmpty ? nil : collector.packets
                }
                if !collector.packets.isEmpty {
                    return collector.packets
                }
                // Nothing buffered yet: wait until packets arrive or we're stopped.
                if try !idle() { return nil }
                continue
            }
            if status == -2 {  // PCAP_ERROR_BREAK
                return collector.packets.isEmpty ? nil : collector.packets
            }
            // `pcap_dispatch` reports only the error, even when it delivered
            // packets first (a savefile cut off mid-packet). Return those
            // packets now and throw from the next read.
            if !collector.packets.isEmpty {
                pendingError = readError(status)
                return collector.packets
            }
            throw readError(status)
        }
    }

    private var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closed
    }

    /// Signals the read loop to stop, wakes `poll()`, and interrupts any
    /// in-flight libpcap call.
    private func requestStop() {
        lock.lock()
        stopRequested = true
        if !closed {
            pcap_breakloop(handle)
        }
        lock.unlock()
        wakePipe?.wake()
    }
}

private final class PcapBatchCollector {
    var packets: [CapturedPacket] = []
    let linkType: LinkType
    let nanosecondTimestamps: Bool
    let isSavefile: Bool

    init(capacity: Int, linkType: LinkType, nanosecondTimestamps: Bool, isSavefile: Bool) {
        self.isSavefile = isSavefile
        self.linkType = linkType
        self.nanosecondTimestamps = nanosecondTimestamps
        self.packets.reserveCapacity(capacity)
    }
}

/// C-compatible `pcap_handler` callback used by `PcapEngine.readBatch`.
private func pcapBatchCallback(
    user: UnsafeMutablePointer<UInt8>?,
    headerPtr: UnsafePointer<pcap_pkthdr>?,
    dataPtr: UnsafePointer<UInt8>?
) {
    guard let user, let headerPtr, let dataPtr else { return }
    let collector = Unmanaged<PcapBatchCollector>.fromOpaque(UnsafeRawPointer(user))
        .takeUnretainedValue()
    let header = headerPtr.pointee
    let bytes = Data(bytes: dataPtr, count: Int(header.caplen))
    collector.packets.append(
        CapturedPacket(
            data: bytes,
            info: CaptureInfo(header, nanosecondPrecision: collector.nanosecondTimestamps, isSavefile: collector.isSavefile),
            linkType: collector.linkType
        ))
}

/// Native dispatch is reserved for nonthrowing batch consumers. The normal
/// throwing API must stop immediately on error and keeps its single-read loop.
package protocol NativeBatchSource: PacketSource {
    func dispatchBatch<S: Sendable>(
        limit: Int, state: inout S,
        _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout S) -> Void
    ) async throws -> Int
}

private final class NativeContext {
    let accept: (pcap_pkthdr, UnsafePointer<UInt8>) -> Void
    var count = 0
    init(_ accept: @escaping (pcap_pkthdr, UnsafePointer<UInt8>) -> Void) { self.accept = accept }
}

private func nativeCallback(
    user: UnsafeMutablePointer<UInt8>?, header: UnsafePointer<pcap_pkthdr>?, data: UnsafePointer<UInt8>?
) {
    guard let user, let header, let data else { return }
    let context = Unmanaged<NativeContext>.fromOpaque(user).takeUnretainedValue()
    context.accept(header.pointee, data)
    context.count += 1
}

extension PcapEngine {
    func dispatchBatch<S: Sendable>(
        limit: Int, state: inout S,
        _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout S) -> Void
    ) async throws -> Int {
        try await BorrowedBatch.run(on: queue.dispatchQueue, state: &state, onCancel: stopHandler) { [self] state in
            while !shouldStop {
                if !returned.isEmpty {
                    return try readBorrowedBatch(maxCount: limit, state: &state, body)
                }
                try throwPendingError()
                // pcap_dispatch invokes the callback synchronously on the
                // handle's private queue. Neither pointer escapes this scope.
                let (status, count) = withUnsafeMutablePointer(to: &state) { ptr in
                    let context = NativeContext { [self] header, data in
                        let info = CaptureInfo(header, nanosecondPrecision: nanosecondTimestamps, isSavefile: !isLive)
                        let view = BorrowedPacketView(buffer: .init(start: data, count: Int(header.caplen)),
                                                      info: info, linkType: _linkType)
                        body(view, &ptr.pointee)
                    }
                    let status = withExtendedLifetime(context) {
                        let user = Unmanaged.passUnretained(context).toOpaque().assumingMemoryBound(to: UInt8.self)
                        return pcap_dispatch(handle, Int32(clamping: max(1, limit)), nativeCallback, user)
                    }
                    return (status, context.count)
                }
                if status < 0 && status != -2 {
                    let error = readError(status)
                    if count == 0 { throw error }
                    pendingError = error
                }
                if count > 0 || !isLive || status == -2 { return count }
                if try !idle() { break }
            }
            return 0
        }
    }
}
