#if os(Linux)

    import CLinuxPacket
    import Cpcap
    import Dispatch
    import Foundation
    import Glibc
    import SwiftPacketCore

    /// Load-balancing algorithm for Linux `PACKET_FANOUT` socket groups.
    ///
    /// Raw values match `<linux/if_packet.h>` `PACKET_FANOUT_*` constants.
    public enum AFPacketFanoutMode: UInt16, Sendable, Hashable {
        /// Flow-affine hash across 5-tuple (`PACKET_FANOUT_HASH`).
        case hash = 0
        /// Round-robin per packet (`PACKET_FANOUT_LB`).
        case loadBalance = 1
        /// Route by receiving CPU ID (`PACKET_FANOUT_CPU`).
        case cpu = 2
        /// Spill over to next socket when full (`PACKET_FANOUT_ROLLOVER`).
        case rollover = 3
        /// Random distribution (`PACKET_FANOUT_RND`).
        case random = 4
        /// Route by NIC receive queue (`PACKET_FANOUT_QM`).
        case queueMapping = 5
        /// Classic BPF-selected socket (`PACKET_FANOUT_CBPF`).
        case cBPF = 6
        /// eBPF-selected socket (`PACKET_FANOUT_EBPF`).
        case eBPF = 7
    }

    /// Captures packets on Linux through a native `AF_PACKET` socket instead
    /// of libpcap.
    ///
    /// Packets are delivered through a memory-mapped `TPACKET_V3` RX ring —
    /// the kernel writes frames straight into shared memory and the reader
    /// walks them without a syscall per packet. If the ring cannot be set up
    /// the engine falls back to a plain `recvmsg` socket.
    ///
    /// The headline capability over ``LiveCapture`` is `PACKET_FANOUT`: open
    /// several `AFPacketCapture` instances on the same interface with the same
    /// ``fanoutGroup`` and the kernel load-balances flows across them (one per
    /// core), something libpcap's portable API cannot express. Filters still
    /// use tcpdump syntax — expressions are compiled by libpcap and attached
    /// natively via `SO_ATTACH_FILTER`, so semantics match ``LiveCapture``
    /// byte for byte.
    ///
    /// Requires root or `CAP_NET_RAW` (plus `CAP_NET_ADMIN` for promiscuous
    /// mode), like any packet capture on Linux. See `Docs/AFPacket.md` for the
    /// design.
    public final class AFPacketCapture: ClosablePacketSource, FilterablePacketSource,
        StatisticsReportingPacketSource, Sendable
    {
        private let engine: AFPacketEngine

        public var linkType: LinkType { engine.linkType }

        /// Opens a capture on the named interface.
        ///
        /// - Parameters:
        ///   - interface: The interface name, e.g. `"eth0"`.
        ///   - config: Snapshot length and promiscuous mode are honored;
        ///     `timeoutMilliseconds` bounds the internal poll interval.
        ///   - fanoutGroup: When set, joins the kernel fanout group with
        ///     `fanoutMode` load balancing. All members of a group must set the
        ///     same id and mode.
        ///   - fanoutMode: The `PACKET_FANOUT_*` distribution algorithm
        ///     (defaults to `.hash`). Ignored when `fanoutGroup` is `nil`.
        /// - Throws: ``PcapError``: ``PcapError/Kind/invalidConfiguration`` for
        ///   an out-of-range `config` (including ``CaptureConfig/afPacket``),
        ///   otherwise the kind of the failing `errno`
        ///   (``PcapError/Kind/permissionDenied``,
        ///   ``PcapError/Kind/noSuchDevice``, …).
        public init(
            interface: String,
            config: CaptureConfig = .default,
            fanoutGroup: UInt16? = nil,
            fanoutMode: AFPacketFanoutMode = .hash
        ) throws {
            self.engine = try AFPacketEngine(
                interface: interface,
                config: config,
                fanoutGroup: fanoutGroup,
                fanoutMode: fanoutMode)
        }

        public func packets() -> PacketSequence {
            PacketSequence(engine: engine)
        }

        /// Reads the next packet and lends a zero-copy ``BorrowedPacketView``
        /// pointing directly at the `TPACKET_V3` ring slot (or receive buffer)
        /// for the duration of `body` (SP-29).
        @available(
            *, deprecated,
            message: "use forEachBorrowedPacket(maxCount:state:_:), which lends a batch per call and threads caller state"
        )
        public func withNextBorrowedPacket<R: Sendable>(
            _ body: @Sendable @escaping (borrowing BorrowedPacketView) throws -> R
        ) async throws -> R? {
            try await engine.withNextBorrowedPacket(body)
        }

        /// Installs a kernel filter (tcpdump syntax, e.g. `"tcp port 443"`).
        ///
        /// Linux takes the 802.1Q tag out of a packet before a socket's filter
        /// sees it. Expressions with `vlan` are therefore evaluated in this
        /// process, once the tag is back, and every packet is copied into the
        /// ring for that. As with libpcap, any other expression sees tagged
        /// packets as if they had no tag.
        /// - Throws: ``PcapError`` if the expression fails to compile or attach.
        public func setFilter(_ expression: String) throws {
            try engine.setFilter(expression)
        }

        /// Injects a raw frame onto the interface.
        /// - Returns: the number of bytes sent.
        /// - Throws: ``PcapError`` on failure.
        @discardableResult
        public func send(_ data: Data) throws -> Int {
            try engine.send(data)
        }

        /// Reads (and resets) the socket's packet/drop counters. Because
        /// `PACKET_STATISTICS` is read-and-reset, each call reports the deltas
        /// since the previous one.
        public func statistics() throws -> CaptureStatistics {
            try engine.statistics()
        }

        /// Whether packets are being delivered through the `TPACKET_V3` ring
        /// (as opposed to the plain-socket fallback).
        public var usesRing: Bool { engine.usesRing }

        /// Stops capture and releases the ring and socket immediately. Idempotent.
        public func close() {
            engine.close()
        }
    }

    /// The `AF_PACKET` counterpart of `PcapEngine`, with the same concurrency
    /// invariant: the socket is read only on one private serial queue. A pipe
    /// wakes a read that waits for packets, to end it or to let other calls on
    /// the socket go first (``CaptureQueue``).
    final class AFPacketEngine: CaptureEngine, @unchecked Sendable {
        private let descriptor: Int32
        private let ring: OpaquePointer?
        private let queue = CaptureQueue(label: "com.swiftpacket.afpacket")
        /// Marks the queue so ``close()`` can tell it is running on it (from
        /// inside a borrowed-read body).
        private let queueKey = DispatchSpecificKey<ObjectIdentifier>()
        private let wakePipe = WakePipe()
        private let lock = NSLock()
        private var closed = false
        private var stopRequested = false
        private let pollMilliseconds: Int32
        private let snapshotLength: Int32
        private let ringBlockCount: UInt64
        /// A loopback interface shows each packet twice: as sent and as
        /// received. Like libpcap, deliver the second only.
        private let skipsOutgoing: Bool

        // Read state confined to `queue`, like the socket.

        /// Read ahead by an iterator that was dropped; delivered before
        /// anything newer.
        private var returned = ReturnedPackets()
        /// Where packets are received when there is no ring.
        private let socketBuffer: UnsafeMutableBufferPointer<UInt8>
        /// Where a packet's VLAN tag is put back.
        private var taggedBytes: [UInt8] = []
        private var filter: UserSpaceFilter?
        /// A read error that arrived after packets in the same batch. The next
        /// read throws it.
        private var pendingError: (any Error)?

        /// A filter to apply here, because the kernel cannot, or because it
        /// received the packets before it had the filter.
        private struct UserSpaceFilter {
            let program: BPFProgram
            /// Whether the expression looks at the VLAN tag, which the kernel
            /// has taken out by the time it filters.
            let readsTag: Bool
            /// The ring block from which on the kernel has filtered.
            let endBlock: UInt64?
        }

        let linkType: LinkType

        var usesRing: Bool { ring != nil }

        init(
            interface: String,
            config: CaptureConfig,
            fanoutGroup: UInt16?,
            fanoutMode: AFPacketFanoutMode
        ) throws {
            try config.validate()
            try config.afPacket.validate()
            var (fd, hardwareType) = try Self.openSocket(
                interface, promiscuous: config.promiscuous, snapshotLength: config.snapshotLength)

            // IMPORTANT: Set up TPACKET_V3 RX ring BEFORE joining PACKET_FANOUT.
            // Linux's `packet_set_ring()` returns -EBUSY if `po->fanout` is
            // already attached, which would silently disable the ring.
            var ringError: Int32 = 0
            let frameSize = Self.ringFrameSize(for: config)
            let createdRing = swiftpacket_ring_setup(
                fd,
                UInt32(config.afPacket.blockSize),
                UInt32(config.afPacket.blockCount),
                frameSize,
                config.timeoutMilliseconds,
                &ringError)
            if createdRing == nil {
                // Ring setup may have failed halfway: once the kernel has the
                // ring, it delivers packets only there, so the plain reads
                // below would never see one. Start over with a clean socket.
                swiftpacket_afpacket_close(fd)
                (fd, hardwareType) = try Self.openSocket(
                interface, promiscuous: config.promiscuous, snapshotLength: config.snapshotLength)
            }

            if let fanoutGroup {
                let status = swiftpacket_afpacket_set_fanout(fd, fanoutGroup, fanoutMode.rawValue)
                guard status == 0 else {
                    if let createdRing { swiftpacket_ring_close(createdRing) }
                    swiftpacket_afpacket_close(fd)
                    throw PcapError(
                        kind: PcapError.Kind(errno: -status),
                        message: "PACKET_FANOUT failed: \(Self.errorText(-status))",
                        code: status
                    )
                }
            }

            self.descriptor = fd
            self.snapshotLength = config.snapshotLength
            self.ringBlockCount = UInt64(config.afPacket.blockCount)
            self.pollMilliseconds = max(10, config.timeoutMilliseconds)
            self.linkType = Self.linkType(forHardwareType: hardwareType)
            self.skipsOutgoing = hardwareType == 772  // ARPHRD_LOOPBACK
            self.ring = createdRing
            self.socketBuffer = .allocate(capacity: createdRing == nil ? Int(config.snapshotLength) : 0)
            queue.dispatchQueue.setSpecific(key: queueKey, value: ObjectIdentifier(self))
        }

        /// Opens a socket bound to `interface`, and reads its hardware type.
        private static func openSocket(
            _ interface: String, promiscuous: Bool, snapshotLength: Int32
        ) throws -> (descriptor: Int32, hardwareType: Int32) {
            var hardwareType: Int32 = -1
            let fd = interface.withCString {
                swiftpacket_afpacket_open($0, promiscuous ? 1 : 0, &hardwareType)
            }
            guard fd >= 0 else {
                throw PcapError(
                    kind: PcapError.Kind(errno: -fd),
                    message:
                        "AF_PACKET open on \(interface) failed: \(errorText(-fd)) "
                        + "(needs root or CAP_NET_RAW)",
                    code: fd
                )
            }
            // Without a filter the kernel copies whole packets. If this fails,
            // they are only cut later, when they are read.
            _ = swiftpacket_afpacket_attach_snapshot(fd, UInt32(snapshotLength))
            return (fd, hardwareType)
        }

        /// Maps Linux `ARPHRD_*` hardware types (`SIOCGIFHWADDR`) to ``LinkType``.
        private static func linkType(forHardwareType hardwareType: Int32) -> LinkType {
            switch hardwareType {
            case 65534: return .raw          // ARPHRD_NONE (TUN devices)
            case 519, 768, 769, 776: return .raw  // ARPHRD_RAWIP, _TUNNEL, _TUNNEL6, _SIT
            case 801: return .ieee80211      // ARPHRD_IEEE80211
            case 803: return .ieee80211Radio // ARPHRD_IEEE80211_RADIOTAP
            default: return .ethernet        // ARPHRD_ETHER (1), ARPHRD_LOOPBACK (772), veth, bridges
            }
        }

        func unread(_ packets: [CapturedPacket]) {
            // Asynchronous (this runs in an iterator's `deinit`), and still
            // ahead of any later read, because the queue is serial.
            queue.dispatchQueue.async { [self] in
                if !isStopRequested { returned.putBack(packets) }
            }
        }

        /// Idempotent. From a borrowed read's body, which runs on the queue,
        /// the socket is closed right after the current batch.
        func close() {
            requestStop()
            if DispatchQueue.getSpecific(key: queueKey) == ObjectIdentifier(self) {
                queue.dispatchQueue.async { [self] in closeOnQueue() }
            } else {
                queue.dispatchQueue.sync { closeOnQueue() }
            }
        }

        /// Runs on `queue`.
        private func closeOnQueue() {
            returned.removeAll()
            releaseSocket()
        }

        private func releaseSocket() {
            lock.lock()
            let alreadyClosed = closed
            closed = true
            lock.unlock()
            guard !alreadyClosed else { return }
            if let ring { swiftpacket_ring_close(ring) }
            swiftpacket_afpacket_close(descriptor)
            wakePipe?.close()
        }

        /// A frame slot big enough for a full snapshot plus the TPACKET_V3
        /// header, and a divisor of the block size (a kernel requirement).
        private static func ringFrameSize(for config: CaptureConfig) -> UInt32 {
            let blockSize = UInt32(config.afPacket.blockSize)
            // Round the snapshot (plus generous header/alignment room) up to a
            // power of two, capped at the block size.
            var frame: UInt32 = 2048
            let needed = UInt32(config.snapshotLength) + 256
            while frame < needed && frame < blockSize { frame <<= 1 }
            return min(frame, blockSize)
        }

        deinit {
            releaseSocket()
            socketBuffer.deallocate()
        }

        /// Throws ``PcapError/Kind/handleClosed`` after ``close()``.
        private func ensureOpen() throws {
            lock.lock()
            let isClosed = closed
            lock.unlock()
            if isClosed { throw PcapError.handleClosed }
        }

        /// Injects a raw frame. Serialized with reads on the private queue.
        func send(_ data: Data) throws -> Int {
            try queue.sync(waking: wakeRead) {
                try ensureOpen()
                let sent = data.withUnsafeBytes { raw -> Int in
                    Int(
                        swiftpacket_afpacket_send(
                            descriptor, raw.bindMemory(to: UInt8.self).baseAddress, raw.count))
                }
                guard sent >= 0 else {
                    throw PcapError(
                        kind: PcapError.Kind(errno: Int32(-sent)),
                        message: "AF_PACKET send failed: \(Self.errorText(Int32(-sent)))",
                        code: Int32(sent))
                }
                return sent
            }
        }

        func statistics() throws -> CaptureStatistics {
            try queue.sync(waking: wakeRead) {
                try ensureOpen()
                var raw = swiftpacket_stats(packets: 0, drops: 0)
                let status = swiftpacket_afpacket_stats(descriptor, &raw)
                guard status == 0 else {
                    throw PcapError(
                        kind: PcapError.Kind(errno: -status),
                        message: "PACKET_STATISTICS failed: \(Self.errorText(-status))",
                        code: status)
                }
                return CaptureStatistics(
                    received: raw.packets, dropped: raw.drops, interfaceDropped: 0)
            }
        }

        /// Compiles `expression` with libpcap (for this interface's link type,
        /// which needs no capture privileges) and attaches the resulting
        /// classic-BPF program natively.
        func setFilter(_ expression: String, optimize: Bool = true) throws {
            try queue.sync(waking: wakeRead) {
                try ensureOpen()
                let program = try BPFProgram(
                    expression, linkType: linkType, snapshotLength: snapshotLength, optimize: optimize)
                let readsTag = linkType == .ethernet && Self.mentionsVLAN(expression)

                let status =
                    readsTag
                    ? swiftpacket_afpacket_attach_snapshot(descriptor, UInt32(snapshotLength))
                    : swiftpacket_afpacket_attach_filter(
                        descriptor, program.instructions.bf_insns, UInt16(program.instructions.bf_len))
                guard status == 0 else {
                    throw PcapError(
                        kind: .filterInstallFailed,
                        message: "SO_ATTACH_FILTER failed: \(Self.errorText(-status))",
                        code: status
                    )
                }

                // What the kernel received before this is not filtered, or by
                // the previous filter. In a ring that is at most every block
                // there is, from the one being read. For a plain socket there
                // is no telling.
                var endBlock: UInt64?
                if let ring, !readsTag {
                    endBlock = swiftpacket_ring_blocks_released(ring) + ringBlockCount
                }
                filter = UserSpaceFilter(program: program, readsTag: readsTag, endBlock: endBlock)

                // Nor are the packets handed back by a dropped iterator.
                returned.keep { packet in
                    program.matches(packet.data, originalLength: packet.info.originalLength)
                        || !readsTag && Self.withoutTag(packet).map(program.matches) == true
                }
            }
        }

        /// Whether a filter expression uses the `vlan` keyword.
        private static func mentionsVLAN(_ expression: String) -> Bool {
            expression.split { !($0.isLetter || $0.isNumber || "_-.".contains($0)) }.contains("vlan")
        }

        /// The packet as the kernel's filter sees it, if it has a VLAN tag.
        private static func withoutTag(_ packet: CapturedPacket) -> CapturedPacket? {
            let bytes = [UInt8](packet.data)
            guard packet.linkType == .ethernet, bytes.count >= 16,
                [0x8100, 0x88A8].contains(UInt16(bytes[12]) << 8 | UInt16(bytes[13]))
            else { return nil }
            return CapturedPacket(
                data: Data(bytes[..<12] + bytes[16...]),
                info: CaptureInfo(
                    timestampNanoseconds: packet.info.timestampNanoseconds,
                    captureLength: bytes.count - 4,
                    originalLength: packet.info.originalLength - 4),
                linkType: packet.linkType)
        }

        func next() async throws -> CapturedPacket? {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    queue.read(continuation) { [self] in try readOne() }
                }
            } onCancel: {
                requestStop()
            }
        }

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

        // `forEachBorrowedPacket` is in an extension at the bottom of this file.

        /// Ends the wait of a read, which then lets other work go first.
        private func wakeRead() { wakePipe?.wake() }

        private var stopHandler: @Sendable () -> Void {
            { [self] in requestStop() }
        }

        /// The queue-side work of one borrowed batch: wait for one packet,
        /// then take what the ring/socket already holds (zero-timeout polls).
        private func borrowedWork<State: Sendable>(
            _ maxCount: Int,
            _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
        ) -> @Sendable (inout State) throws -> Int {
            let limit = max(1, maxCount)
            return { [self] state in
                guard try readOneBorrowed({ try body($0, &state) }) != nil else { return 0 }
                var count = 1
                while count < limit {
                    guard try readOneBorrowed(waiting: false, { try body($0, &state) }) != nil else { break }
                    count += 1
                }
                return count
            }
        }

        /// The view is valid until the next read, which happens after `body`
        /// returns.
        private func readOneBorrowed<R>(
            waiting: Bool = true, _ body: (borrowing BorrowedPacketView) throws -> R
        ) throws -> R? {
            if isStopRequested { return nil }
            if let packet = returned.takeFirst() { return try packet.withBorrowedView(body) }
            return try receive(waiting: waiting) { bytes, info in
                try body(
                    BorrowedPacketView(
                        buffer: bytes.bindMemory(to: UInt8.self), info: info, linkType: linkType))
            }
        }

        /// Runs on `queue`.
        private func readOne(waiting: Bool = true) throws -> CapturedPacket? {
            if isStopRequested { return nil }
            if let packet = returned.takeFirst() { return packet }
            return try receive(waiting: waiting) { bytes, info in
                // Copy out before the next read reclaims the block.
                CapturedPacket(data: Data(bytes), info: info, linkType: linkType)
            }
        }

        /// Runs on `queue`. Waits for one packet like ``readOne()``, then takes
        /// whatever else is already in the ring/socket (zero-timeout polls)
        /// up to `maxCount`, so one queue hop serves a burst.
        private func readBatch(maxCount: Int) throws -> [CapturedPacket]? {
            if isStopRequested { return nil }
            if !returned.isEmpty { return returned.take(maxCount) }
            guard let first = try readOne() else { return nil }
            var batch = [first]
            batch.reserveCapacity(min(maxCount, 256))
            // A socket reports an error only once. Return the packets already
            // copied out, and throw it from the next read.
            do {
                while batch.count < maxCount, let more = try readOne(waiting: false) { batch.append(more) }
            } catch {
                pendingError = error
            }
            return batch
        }

        /// Receives the next packet that passes the filter, and lends it to
        /// `body`. `nil` once stopping is requested. With `waiting` false, `nil`
        /// also when no packet is available right now; otherwise waits, and
        /// lets other work on the queue go first meanwhile.
        private func receive<R>(
            waiting: Bool, _ body: (UnsafeRawBufferPointer, CaptureInfo) throws -> R
        ) throws -> R? {
            if let error = pendingError {
                pendingError = nil
                throw error
            }
            while true {
                if isStopRequested { return nil }
                if waiting { try queue.giveWay() }

                var frame = swiftpacket_frame()
                let timeout = waiting ? pollMilliseconds : 0
                let wakeDescriptor = wakePipe?.readDescriptor ?? -1
                let status =
                    ring != nil
                    ? swiftpacket_ring_next(
                        ring, descriptor, wakeDescriptor, timeout, skipsOutgoing ? 1 : 0, &frame)
                    : swiftpacket_afpacket_recv(
                        descriptor, wakeDescriptor, socketBuffer.baseAddress, socketBuffer.count, timeout,
                        skipsOutgoing ? 1 : 0, &frame)
                if status == 0 {  // a timeout or a wake
                    if !waiting { return nil }
                    wakePipe?.drain()
                    continue
                }
                guard status > 0, let data = frame.data else {
                    throw PcapError(
                        kind: .io,
                        message: "AF_PACKET read failed: \(Self.errorText(-status))",
                        code: status)
                }

                let untagged = UnsafeRawBufferPointer(
                    start: data, count: min(Int(frame.capture_length), Int(snapshotLength)))
                guard frame.has_vlan != 0, linkType == .ethernet, untagged.count >= 12 else {
                    if !passesFilter(untagged, tagged: untagged, frame) { continue }
                    return try body(untagged, info(untagged.count, frame, wireLength: frame.original_length))
                }

                // The kernel took an 802.1Q tag out. Put it back after the two
                // MAC addresses so that decoding sees the frame on the wire.
                taggedBytes.removeAll(keepingCapacity: true)
                taggedBytes.append(contentsOf: untagged[..<12])
                for field in [frame.vlan_tpid, frame.vlan_tci] {
                    taggedBytes.append(UInt8(field >> 8))
                    taggedBytes.append(UInt8(field & 0xFF))
                }
                taggedBytes.append(contentsOf: untagged[12...])
                if taggedBytes.count > Int(snapshotLength) {
                    taggedBytes.removeLast(taggedBytes.count - Int(snapshotLength))
                }
                // Out of the property while `body` runs.
                let tagged = taggedBytes
                taggedBytes = []
                defer { taggedBytes = tagged }
                let result: R? = try tagged.withUnsafeBytes { tagged in
                    if !passesFilter(untagged, tagged: tagged, frame) { return nil }
                    return try body(tagged, info(tagged.count, frame, wireLength: frame.original_length + 4))
                }
                if let result { return result }
            }
        }

        private func info(_ captureLength: Int, _ frame: swiftpacket_frame, wireLength: UInt32) -> CaptureInfo {
            CaptureInfo(
                timestampNanoseconds: frame.seconds &* 1_000_000_000 &+ frame.nanoseconds,
                captureLength: captureLength,
                originalLength: Int(wireLength))
        }

        private func passesFilter(
            _ untagged: UnsafeRawBufferPointer, tagged: UnsafeRawBufferPointer, _ frame: swiftpacket_frame
        ) -> Bool {
            guard let filter else { return true }
            if let ring, let endBlock = filter.endBlock, swiftpacket_ring_blocks_released(ring) >= endBlock {
                self.filter = nil
                return true
            }
            let bytes = filter.readsTag ? tagged : untagged
            let wireLength = Int(frame.original_length) + (filter.readsTag && frame.has_vlan != 0 ? 4 : 0)
            return bpfMatches(filter.program.instructions, bytes, originalLength: wireLength)
        }

        private var isStopRequested: Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopRequested
        }

        private func requestStop() {
            lock.lock()
            stopRequested = true
            lock.unlock()
            wakePipe?.wake()
        }

        private static func errorText(_ errorNumber: Int32) -> String {
            String(cString: strerror(errorNumber))
        }
    }

#endif  // os(Linux)

// `AFPacketEngine.forEachBorrowedPacket` lends up to `maxCount` packets as
// views over the ring slot (or the receive buffer), on the private queue, with
// `state` moved there and back. It waits for the first packet only.
//
// It lives out here because the `#if compiler` check has to be the outermost
// condition: inside an inactive `#if os(Linux)` block, compilers older than
// 6.2 still parse `nonisolated(nonsending)` and reject it.
#if compiler(>=6.2)
    #if os(Linux)
        extension AFPacketEngine {
            nonisolated(nonsending)
            func forEachBorrowedPacket<State: Sendable>(
                maxCount: Int,
                state: inout State,
                _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
            ) async throws -> Int {
                try await BorrowedBatch.run(
                    on: queue.dispatchQueue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
            }
        }
    #endif
#else
    #if os(Linux)
        extension AFPacketEngine {
            func forEachBorrowedPacket<State: Sendable>(
                maxCount: Int,
                state: inout State,
                _ body: @escaping @Sendable (borrowing BorrowedPacketView, inout State) throws -> Void
            ) async throws -> Int {
                try await BorrowedBatch.run(
                    on: queue.dispatchQueue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
            }
        }
    #endif
#endif
