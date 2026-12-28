import Dispatch  // explicit for Linux, where Foundation does not re-export it
import Foundation

/// A source of captured packets: a live interface, a capture file, or any
/// other origin.
///
/// Every source offers the same three ways to read, and generic code written
/// against `any PacketSource` can use all of them:
///
/// - ``packets()``: an async sequence of owned ``CapturedPacket`` values.
/// - ``packetBatches(maxCount:)``: the same packets, as arrays of whatever is
///   already available (one hop per batch instead of per packet).
/// - ``forEachBorrowedPacket(maxCount:state:_:)``: zero-copy
///   ``BorrowedPacketView``s over the source's own buffer, a batch per call,
///   with caller-owned mutable state threaded through.
///
/// Optional capabilities are refinements: ``ClosablePacketSource``,
/// ``FilterablePacketSource``, and (in SwiftPacketCapture)
/// `StatisticsReportingPacketSource`. Every built-in source is closable.
///
/// ## Lifecycle
///
/// The rules are the same for every built-in source (`LiveCapture`,
/// `PcapFileReader`, `AFPacketCapture`, ``CaptureFileReader``):
///
/// - **Single pass, one cursor.** All three read paths draw from one shared
///   position. Calling ``packets()`` twice, or mixing it with batches and
///   borrowed reads, does not restart the source: each packet is delivered
///   exactly once, to whichever reader asks first. A sequence reads ahead in
///   batches; packets it read but never delivered go back to the source when
///   its iterator is released, so leaving a loop early and reading again (in
///   any way) carries on with the very next packet. (While two iterators are
///   alive at once, each holds its own read-ahead.)
/// - **End of source** is `nil` from a sequence iterator and `0` from
///   ``forEachBorrowedPacket(maxCount:state:_:)``. Once a source has ended it
///   stays ended.
/// - **Cancellation ends the source.** A read in a cancelled task returns end
///   of source (it does not throw `CancellationError`), discards anything a
///   sequence had read ahead, and stops the source, so later reads also
///   report end of source. An idle libpcap capture is woken at once; an
///   idle `AF_PACKET` capture within its poll interval.
/// - **After `close()`** every read reports end of source immediately and
///   operations that need the handle (filters, statistics, injection) throw.
///   An iterator already in use first delivers what it had read ahead, at most
///   63 packets.
/// - **Read errors** throw once every packet read before the error has been
///   delivered. A savefile cut off mid-packet yields all its complete packets
///   and then throws.
public protocol PacketSource: Sendable {
    /// The link-layer type shared by every packet from this source.
    var linkType: LinkType { get }

    /// A single-pass async sequence of captured packets.
    ///
    /// Iteration ends when the source is exhausted (end of file), closed, or
    /// the surrounding task is cancelled. Read errors terminate iteration by
    /// throwing.
    func packets() -> PacketSequence

    /// A single-pass async sequence of non-empty batches of up to `maxCount`
    /// packets: each batch waits for one packet, then takes whatever else the
    /// source already holds without waiting (for a file, simply the next
    /// packets). Same end, cancellation and close semantics as ``packets()``.
    ///
    /// Every built-in source uses the default implementation.
    func packetBatches(maxCount: Int) -> PacketBatchSequence

    /// Lends up to `maxCount` packets, one at a time, to `body` as zero-copy
    /// ``BorrowedPacketView``s over the source's own buffer (libpcap's
    /// buffer, the `TPACKET_V3` ring, or the memory-mapped file), and returns
    /// how many it lent.
    ///
    /// The call waits for the first packet, then lends only packets that are
    /// already available, so it never waits for more than it was asked for.
    /// It returns `0` at end of source, after ``ClosablePacketSource/close()``,
    /// or when the task is cancelled, and otherwise a count in `1...maxCount`.
    ///
    /// ## Caller-local state
    ///
    /// `body` may run on another thread (queue-backed sources run it on their
    /// private read queue, where the buffer lives), so it is `@Sendable` and
    /// cannot capture mutable locals. Instead, pass the mutable state the
    /// loop needs, such as a `DecodedStack` or a reassembly engine, as
    /// `state`. It is moved to the reading thread, handed to `body` for each
    /// packet as `inout`, and moved back into your variable before the call
    /// returns, also when it throws (then it reflects every packet `body`
    /// processed). It is never copied, so copy-on-write storage inside it is
    /// not duplicated, and nothing else can touch it meanwhile, which is why
    /// this is data-race free without locks:
    ///
    /// ```swift
    /// let decoder = StackDecoder()
    /// var stack = DecodedStack()
    /// while try await source.forEachBorrowedPacket(maxCount: 64, state: &stack, { view, stack in
    ///     decoder.decode(view, into: &stack)
    ///     // use stack here; its Data slices alias the borrowed buffer
    /// }) > 0 {}
    /// ```
    ///
    /// Because `state` is `inout` across a suspension, it must be a local
    /// variable (an actor's stored property cannot be passed). Several
    /// values travel together as a tuple or struct.
    ///
    /// ## Lifetime
    ///
    /// Each view, and every `Data` slice decoded from it, is valid only until
    /// `body` returns for that packet; see ``BorrowedPacketView``. Copy what
    /// must outlive it (``BorrowedPacketView/toCapturedPacket()``, or a
    /// reassembly engine's `.borrowed` ownership, which copies what it keeps).
    ///
    /// ## Errors
    ///
    /// An error thrown by `body` ends the call and is rethrown; the packet it
    /// was given counts as consumed. A read error after some packets were lent
    /// is thrown too (the source's position is past those packets).
    ///
    /// ## Re-entrancy
    ///
    /// `body` may call `close()` on the source it is reading: the call then
    /// lends no further packets, and the current view stays valid until
    /// `body` returns (`LiveCapture` and `PcapFileReader` close the handle
    /// right after the batch; ``CaptureFileReader`` keeps the mapping alive
    /// until then). Other operations on the same libpcap or `AF_PACKET`
    /// source (filters, statistics, reads, and `close()` on `AFPacketCapture`)
    /// must not be called from `body`: it runs on that source's serial read
    /// queue, and they would wait for it.
    ///
    /// ``CaptureFileReader`` also offers a synchronous
    /// ``CaptureFileReader/forEachBorrowedPacket(maxCount:_:)`` whose body is
    /// neither escaping nor `@Sendable`; it is the fastest way to read a file.
    ///
    /// With Swift 6.2 or later the call runs on the caller's executor
    /// (`nonisolated(nonsending)`), so a file source lends packets with no
    /// executor hop at all and a queue-backed source hops only to its queue
    /// and back.
    #if compiler(>=6.2)
        nonisolated(nonsending)
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int
    #else
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int
    #endif
}

extension PacketSource {
    /// Batches of up to 64 packets; see ``packetBatches(maxCount:)``.
    public func packetBatches() -> PacketBatchSequence {
        packetBatches(maxCount: 64)
    }

    /// The default: batches read from the same engine as ``packets()``.
    public func packetBatches(maxCount: Int) -> PacketBatchSequence {
        PacketBatchSequence(engine: packets().engine, maxCount: maxCount)
    }

    #if compiler(>=6.2)
        /// The default: zero-copy borrowed reads from the same engine as
        /// ``packets()``.
        nonisolated(nonsending)
        public func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try await packets().engine.forEachBorrowedPacket(maxCount: maxCount, state: &state, body)
        }
    #else
        /// The default: zero-copy borrowed reads from the same engine as
        /// ``packets()``.
        public func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            try await packets().engine.forEachBorrowedPacket(maxCount: maxCount, state: &state, body)
        }
    #endif
}

/// A ``PacketSource`` whose resources can be released before it is
/// deinitialized. Every built-in source adopts it.
///
/// `close()` is idempotent and safe to call from any thread, including while
/// another task is reading: that read ends (live sources are woken), and every
/// later read reports end of source. Operations that need the underlying
/// handle then throw (`PcapError` with kind `.handleClosed` in
/// SwiftPacketCapture). For ``CaptureFileReader`` it releases the file mapping.
public protocol ClosablePacketSource: PacketSource {
    /// Stops reading and releases the source's handle, socket, or mapping.
    func close()
}

/// A ``PacketSource`` that can install a kernel- or library-level packet
/// filter written in tcpdump/libpcap syntax (for example `"tcp port 443"`).
///
/// Adopted by the libpcap and `AF_PACKET` sources in SwiftPacketCapture
/// (`LiveCapture`, `PcapFileReader`, `AFPacketCapture`). Compiling a filter
/// expression needs libpcap, so ``CaptureFileReader`` does not adopt it; use
/// `BPFProgram` or `MultiLinkBPFProgram` from SwiftPacketCapture to filter
/// its packets in user space.
public protocol FilterablePacketSource: PacketSource {
    /// Compiles `expression` and installs it, so only matching packets are
    /// delivered from now on. Set it before reading.
    /// - Throws: An error describing why the expression could not be compiled
    ///   or installed (`PcapError` with kind `.filterCompileFailed` or
    ///   `.filterInstallFailed` for the built-in sources), or that the source
    ///   is closed.
    func setFilter(_ expression: String) throws
}

/// The engine seam between ``PacketSequence`` and a concrete capture
/// mechanism. `CaptureFileReader` implements it here in `SwiftPacketCore`;
/// `PcapEngine` (libpcap) and, on Linux, `AFPacketEngine` implement it in
/// `SwiftPacketCapture`, which is why it is `package` rather than internal.
package protocol CaptureEngine: Sendable {
    /// The link-layer type shared by every packet this engine produces.
    var linkType: LinkType { get }

    /// Reads the next packet, suspending until one is available; `nil` on
    /// end-of-source or cancellation.
    func next() async throws -> CapturedPacket?

    /// Waits for the next packet like ``next()``, then also returns any
    /// further packets (up to `maxCount` in total) that the source already
    /// holds and can hand over **without waiting**. Never empty; `nil` on
    /// end-of-source or cancellation.
    func nextBatch(maxCount: Int) async throws -> [CapturedPacket]?

    /// Takes back packets an iterator read ahead but never delivered, in
    /// order. They come before anything not yet read, on every read path;
    /// a stopped or closed engine drops them. Must not block: it is called
    /// from the iterator's `deinit`.
    func unread(_ packets: [CapturedPacket])

    /// The engine side of ``PacketSource/forEachBorrowedPacket(maxCount:state:_:)``,
    /// with the same contract (and the same isolation).
    #if compiler(>=6.2)
        nonisolated(nonsending)
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int
    #else
        func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int
    #endif
}

extension CaptureEngine {
    /// Default: no read-ahead, one packet per call.
    package func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
        guard let packet = try await next() else { return nil }
        return [packet]
    }

    #if compiler(>=6.2)
        /// Default: lends views over owned copies read with ``nextBatch(maxCount:)``.
        /// Correct but not zero-copy; the built-in engines override it.
        nonisolated(nonsending)
        package func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            guard let batch = try await nextBatch(maxCount: max(1, maxCount)) else { return 0 }
            return try Self.lend(batch, state: &state, body)
        }
    #else
        /// Default: lends views over owned copies read with ``nextBatch(maxCount:)``.
        /// Correct but not zero-copy; the built-in engines override it.
        package func forEachBorrowedPacket<State: Sendable>(
            maxCount: Int,
            state: inout State,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) async throws -> Int {
            guard let batch = try await nextBatch(maxCount: max(1, maxCount)) else { return 0 }
            return try Self.lend(batch, state: &state, body)
        }
    #endif

    private static func lend<State>(
        _ batch: [CapturedPacket], state: inout State,
        _ body: (borrowing BorrowedPacketView, inout State) throws -> Void
    ) throws -> Int {
        for packet in batch {
            try packet.withBorrowedView { try body($0, &state) }
        }
        return batch.count
    }
}

/// Moves a `Sendable` value between threads without copying it: the owner
/// puts it in, exactly one other party takes it out, and so on. Used to hand
/// a caller's `inout` state to a capture queue and back.
///
/// Soundness: every access to `value` happens under `lock`, and `Value` is
/// `Sendable`, so this is the standard lock-protected box (a `Mutex` stand-in
/// for macOS 13 and Linux) and is `Sendable` for the same reason `Mutex` is.
/// Taking the value out leaves `nil` behind, so the taker holds the only
/// reference and copy-on-write storage inside it stays uniquely referenced.
package final class TransferBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value?

    package init(_ value: consuming Value) {
        self.value = value
    }

    /// Removes and returns the value. Traps if it was already taken, which
    /// would be a sequencing bug in the caller.
    package func take() -> Value {
        lock.lock()
        defer { lock.unlock() }
        guard let taken = value else { preconditionFailure("TransferBox value already taken") }
        value = nil
        return taken
    }

    package func put(_ newValue: consuming Value) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
}

/// Shared plumbing for queue-backed engines' borrowed batches.
package enum BorrowedBatch {
    /// Moves `state` onto `queue`, runs `work` there with it, and moves it
    /// back into `state` before returning or throwing.
    ///
    /// `work` returns the number of packets lent. `onCancel` runs if the task
    /// is cancelled while waiting (it should stop the engine, which makes
    /// `work` return 0 promptly). The continuation is resumed exactly once,
    /// after `work` has finished and the state has been put back, so the
    /// caller's `inout` access is exclusive for the whole time `work` uses
    /// the state.
    #if compiler(>=6.2)
        /// Runs on the caller's executor up to the queue hop, and resumes there.
        nonisolated(nonsending)
        package static func run<State: Sendable>(
            on queue: DispatchQueue,
            state: inout State,
            onCancel: @escaping @Sendable () -> Void,
            _ work: @escaping @Sendable (inout State) throws -> Int
        ) async throws -> Int {
            // Consume the caller's value so the queue holds the only reference.
            let box = TransferBox(consume state)
            let result = await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    enqueue(on: queue, box: box, work, continuation)
                }
            } onCancel: {
                onCancel()
            }
            state = box.take()
            return try result.get()
        }
    #else
        package static func run<State: Sendable>(
            on queue: DispatchQueue,
            state: inout State,
            onCancel: @escaping @Sendable () -> Void,
            _ work: @escaping @Sendable (inout State) throws -> Int
        ) async throws -> Int {
            // Consume the caller's value so the queue holds the only reference.
            let box = TransferBox(consume state)
            let result = await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    enqueue(on: queue, box: box, work, continuation)
                }
            } onCancel: {
                onCancel()
            }
            state = box.take()
            return try result.get()
        }
    #endif

    private static func enqueue<State: Sendable>(
        on queue: DispatchQueue, box: TransferBox<State>,
        _ work: @escaping @Sendable (inout State) throws -> Int,
        _ continuation: CheckedContinuation<Result<Int, any Error>, Never>
    ) {
        queue.async {
            var local = box.take()
            let outcome = Result { try work(&local) }
            box.put(local)
            if case .failure(let error) = outcome, error is CaptureQueue.TurnGivenUp {
                // Nothing was lent yet; wait again behind the other work.
                enqueue(on: queue, box: box, work, continuation)
                return
            }
            continuation.resume(returning: outcome)
        }
    }
}

extension CapturedPacket {
    /// Lends a ``BorrowedPacketView`` over this packet's own bytes.
    package func withBorrowedView<R>(_ body: (borrowing BorrowedPacketView) throws -> R) rethrows -> R {
        try data.withUnsafeBytes { raw in
            try body(
                BorrowedPacketView(
                    buffer: raw.bindMemory(to: UInt8.self), info: info, linkType: linkType))
        }
    }
}

/// Packets handed back by ``CaptureEngine/unread(_:)``, waiting to be read
/// again. Each engine keeps one, guarded like the rest of its read state.
package struct ReturnedPackets: Sendable {
    private var packets: [CapturedPacket] = []
    private var head = 0

    package init() {}

    package var isEmpty: Bool { head == packets.count }

    /// Puts `returned` in front of anything already waiting.
    package mutating func putBack(_ returned: [CapturedPacket]) {
        packets = isEmpty ? returned : returned + packets[head...]
        head = 0
    }

    package mutating func takeFirst() -> CapturedPacket? {
        guard head < packets.count else { return nil }
        let packet = packets[head]
        head += 1
        if head == packets.count { removeAll() }
        return packet
    }

    /// Up to `maxCount` packets, oldest first.
    package mutating func take(_ maxCount: Int) -> [CapturedPacket] {
        let end = head + min(packets.count - head, max(1, maxCount))
        let taken = Array(packets[head..<end])
        head = end
        if head == packets.count { removeAll() }
        return taken
    }

    package mutating func keep(where isIncluded: (CapturedPacket) -> Bool) {
        packets = packets[head...].filter(isIncluded)
        head = 0
    }

    package mutating func removeAll() {
        packets = []
        head = 0
    }
}

/// A single-pass, back-pressured async sequence of ``CapturedPacket`` values.
///
/// The iterator waits for packets only on demand. When it does wait, it also
/// collects up to a small fixed number of packets that are *already*
/// available (sitting in libpcap's or the kernel's buffer, or next in a
/// file), so one executor hop and queue round-trip serves many packets
/// instead of one. It never waits for more packets than were asked for.
public struct PacketSequence: AsyncSequence, Sendable {
    public typealias Element = CapturedPacket

    /// The engine this sequence reads from; the source's other read paths
    /// share it.
    package let engine: any CaptureEngine

    package init(engine: any CaptureEngine) {
        self.engine = engine
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(engine: engine)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        /// Upper bound on packets copied out ahead of the consumer.
        static let readAhead = 64

        /// The packets read ahead and not yet delivered. A class so that its
        /// `deinit` can hand them back to the engine when the iterator is
        /// dropped before the end (a `break` out of a loop).
        private final class ReadAhead {
            let engine: any CaptureEngine
            var packets: [CapturedPacket] = []
            var index = 0

            init(engine: any CaptureEngine) {
                self.engine = engine
            }

            deinit {
                if index < packets.count { engine.unread(Array(packets[index...])) }
            }
        }

        private let ahead: ReadAhead

        init(engine: any CaptureEngine) {
            self.ahead = ReadAhead(engine: engine)
        }

        #if compiler(>=6.2)
            /// Runs on the caller's executor (SE-0461), so a buffered packet
            /// costs no executor hop. Below macOS 15, `for try await` calls this
            /// rather than `next(isolation:)`; a plain nonisolated `next()`
            /// would switch to the global executor and back for every packet.
            nonisolated(nonsending)
            public mutating func next() async throws -> CapturedPacket? {
                if let packet = takeBuffered() { return packet }
                return accept(try await ahead.engine.nextBatch(maxCount: Self.readAhead))
            }
        #else
            public mutating func next() async throws -> CapturedPacket? {
                if let packet = takeBuffered() { return packet }
                return accept(try await ahead.engine.nextBatch(maxCount: Self.readAhead))
            }
        #endif

        /// Called by `for try await` with the caller's isolation (SE-0421).
        /// Packets already buffered are returned without leaving the caller's
        /// executor; only an empty buffer pays for a hop.
        @available(macOS 15.0, *)
        public mutating func next(
            isolation actor: isolated (any Actor)?
        ) async throws -> CapturedPacket? {
            if let packet = takeBuffered() { return packet }
            return accept(try await ahead.engine.nextBatch(maxCount: Self.readAhead))
        }

        /// The next read-ahead packet, if any. On cancellation the read-ahead
        /// is discarded so the engine decides, exactly as without buffering
        /// (live engines stop and end the sequence).
        private mutating func takeBuffered() -> CapturedPacket? {
            guard ahead.index < ahead.packets.count else { return nil }
            if Task.isCancelled {
                ahead.packets = []
                ahead.index = 0
                return nil
            }
            defer { ahead.index += 1 }
            return ahead.packets[ahead.index]
        }

        /// Installs a freshly read batch and returns its first packet. The
        /// await happens on the (Sendable) engine before this runs, so no
        /// `inout self` crosses an isolation boundary.
        private mutating func accept(_ batch: [CapturedPacket]?) -> CapturedPacket? {
            guard let batch, let first = batch.first else {
                ahead.packets = []
                ahead.index = 0
                return nil
            }
            ahead.packets = batch
            ahead.index = 1
            return first
        }
    }
}

/// A single-pass, back-pressured async sequence yielding non-empty batches of
/// ``CapturedPacket`` values, to amortize scheduling and continuation overhead
/// across several packets. Each batch waits for one packet, then adds the
/// packets the source already holds, up to the batch size (libpcap's
/// `pcap_dispatch`, the `AF_PACKET` ring, or the next packets of a file).
///
/// Obtain one from ``PacketSource/packetBatches(maxCount:)``. Ends (`nil`) at
/// end of source, after close, or on cancellation, like ``PacketSequence``.
public struct PacketBatchSequence: AsyncSequence, Sendable {
    public typealias Element = [CapturedPacket]

    private let engine: any CaptureEngine
    private let maxCount: Int

    package init(engine: any CaptureEngine, maxCount: Int) {
        self.engine = engine
        self.maxCount = Swift.max(1, maxCount)
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(engine: engine, maxCount: maxCount)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        private let engine: any CaptureEngine
        private let maxCount: Int

        init(engine: any CaptureEngine, maxCount: Int) {
            self.engine = engine
            self.maxCount = maxCount
        }

        #if compiler(>=6.2)
            /// Runs on the caller's executor (SE-0461): a consumer on an actor
            /// does not hop to the global executor and back around each batch.
            nonisolated(nonsending)
            public mutating func next() async throws -> [CapturedPacket]? {
                try await engine.nextBatch(maxCount: maxCount)
            }
        #else
            public mutating func next() async throws -> [CapturedPacket]? {
                try await engine.nextBatch(maxCount: maxCount)
            }
        #endif

        /// Called by `for try await` with the caller's isolation (SE-0421).
        @available(macOS 15.0, *)
        public mutating func next(
            isolation actor: isolated (any Actor)?
        ) async throws -> [CapturedPacket]? {
            try await engine.nextBatch(maxCount: maxCount)
        }
    }
}
