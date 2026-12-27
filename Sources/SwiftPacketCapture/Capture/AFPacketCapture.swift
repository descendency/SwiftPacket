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
    /// invariant: the socket is read only on one private serial queue, one
    /// packet per `next()`. Cancellation is a flag checked between poll
    /// timeouts (`AF_PACKET` sockets do not support `shutdown(2)`, so unlike
    /// libpcap there is no cross-thread interrupt; the poll interval bounds
    /// cancellation latency instead).
    final class AFPacketEngine: CaptureEngine, @unchecked Sendable {
        private let descriptor: Int32
        private let ring: OpaquePointer?
        private let queue = DispatchQueue(label: "com.swiftpacket.afpacket")
        private let lock = NSLock()
        private var closed = false
        private var stopRequested = false
        /// Read ahead by an iterator that was dropped; delivered before
        /// anything newer. Confined to `queue`.
        private var returned = ReturnedPackets()
        private var buffer: [UInt8]
        private let pollMilliseconds: Int32
        private let snapshotLength: Int32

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
            var (fd, hardwareType) = try Self.openSocket(interface, promiscuous: config.promiscuous)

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
                (fd, hardwareType) = try Self.openSocket(interface, promiscuous: config.promiscuous)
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
            self.pollMilliseconds = max(10, config.timeoutMilliseconds)
            self.linkType = Self.linkType(forHardwareType: hardwareType)
            self.ring = createdRing
            self.buffer =
                createdRing == nil
                ? [UInt8](repeating: 0, count: Int(config.snapshotLength))
                : []
        }

        /// Opens a socket bound to `interface`, and reads its hardware type.
        private static func openSocket(
            _ interface: String, promiscuous: Bool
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
            return (fd, hardwareType)
        }

        /// Maps Linux `ARPHRD_*` hardware types (`SIOCGIFHWADDR`) to ``LinkType``.
        private static func linkType(forHardwareType hardwareType: Int32) -> LinkType {
            switch hardwareType {
            case 65534: return .raw          // ARPHRD_NONE (TUN devices)
            case 801: return .ieee80211      // ARPHRD_IEEE80211
            case 803: return .ieee80211Radio // ARPHRD_IEEE80211_RADIOTAP
            default: return .ethernet        // ARPHRD_ETHER (1), ARPHRD_LOOPBACK (772), veth, bridges
            }
        }

        func unread(_ packets: [CapturedPacket]) {
            // Asynchronous (this runs in an iterator's `deinit`), and still
            // ahead of any later read, because the queue is serial.
            queue.async { [self] in
                if !isStopRequested { returned.putBack(packets) }
            }
        }

        func close() {
            requestStop()
            queue.sync {
                returned.removeAll()
                lock.lock()
                let alreadyClosed = closed
                closed = true
                lock.unlock()
                if !alreadyClosed {
                    if let ring { swiftpacket_ring_close(ring) }
                    swiftpacket_afpacket_close(descriptor)
                }
            }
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
            lock.lock()
            let alreadyClosed = closed
            closed = true
            lock.unlock()
            if !alreadyClosed {
                if let ring { swiftpacket_ring_close(ring) }
                swiftpacket_afpacket_close(descriptor)
            }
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
            try queue.sync {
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
            try queue.sync {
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

        /// Compiles `expression` with libpcap (on a dead handle of this
        /// interface's link type, so no capture privileges are needed for
        /// compilation) and attaches the resulting classic-BPF program
        /// natively.
        func setFilter(_ expression: String, optimize: Bool = true) throws {
            try queue.sync {
                try ensureOpen()
                guard let dead = pcap_open_dead(linkType.rawValue, snapshotLength)
                else {
                    throw PcapError(kind: .other, message: "pcap_open_dead failed")
                }
                defer { pcap_close(dead) }

                var program = bpf_program()
                let compiled = PcapCompileLock.withLock {
                    expression.withCString {
                        pcap_compile(dead, &program, $0, optimize ? 1 : 0, 0xFFFF_FFFF)
                    }
                }
                guard compiled == 0 else {
                    let text = pcap_geterr(dead).map { String(cString: $0) } ?? "compile error"
                    throw PcapError(
                        kind: .filterCompileFailed,
                        message: "failed to compile filter \"\(expression)\": \(text)",
                        code: compiled
                    )
                }
                defer { pcap_freecode(&program) }

                let status = swiftpacket_afpacket_attach_filter(
                    descriptor, program.bf_insns, UInt16(program.bf_len))
                guard status == 0 else {
                    throw PcapError(
                        kind: .filterInstallFailed,
                        message: "SO_ATTACH_FILTER failed: \(Self.errorText(-status))",
                        code: status
                    )
                }
                // Packets handed back by a dropped iterator were read before
                // this filter; hold them to it like everything after.
                returned.keep { bpfMatches(program, $0.data, originalLength: $0.info.originalLength) }
            }
        }

        func next() async throws -> CapturedPacket? {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    queue.async { [self] in
                        do {
                            continuation.resume(returning: try readOne())
                        } catch {
                            continuation.resume(throwing: error)
                        }
                    }
                }
            } onCancel: {
                requestStop()
            }
        }

        func nextBatch(maxCount: Int) async throws -> [CapturedPacket]? {
            let limit = max(1, maxCount)
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    queue.async { [self] in
                        do {
                            continuation.resume(returning: try readBatch(maxCount: limit))
                        } catch {
                            continuation.resume(throwing: error)
                        }
                    }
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
                    queue.async { [self] in
                        do {
                            continuation.resume(returning: try readOneBorrowed(body))
                        } catch {
                            continuation.resume(throwing: error)
                        }
                    }
                }
            } onCancel: {
                requestStop()
            }
        }

        // `forEachBorrowedPacket` is in an extension at the bottom of this file.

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
                    guard
                        try readOneBorrowed(
                            timeout: 0, waitForPacket: false, { try body($0, &state) }) != nil
                    else { break }
                    count += 1
                }
                return count
            }
        }

        /// With `waitForPacket` false, makes a single attempt and returns `nil`
        /// if nothing is available within `timeout` milliseconds. The view is
        /// valid until the next ring read, which happens after `body` returns.
        private func readOneBorrowed<R>(
            timeout: Int32? = nil, waitForPacket: Bool = true,
            _ body: (borrowing BorrowedPacketView) throws -> R
        ) throws -> R? {
            if isStopRequested { return nil }
            if let packet = returned.takeFirst() { return try packet.withBorrowedView(body) }
            if let ring {
                while true {
                    if isStopRequested { return nil }
                    var data: UnsafePointer<UInt8>?
                    var captureLength: UInt32 = 0
                    var wireLength: UInt32 = 0
                    var timestamp = swiftpacket_timestamp(seconds: 0, nanoseconds: 0)
                    var vlanTPID: UInt16 = 0x8100
                    var vlanTCI: UInt16 = 0
                    var hasVLAN: Int32 = 0
                    let status = swiftpacket_ring_next(
                        ring, descriptor, &data, &captureLength, &wireLength,
                        &timestamp, &vlanTPID, &vlanTCI, &hasVLAN, timeout ?? pollMilliseconds)
                    if status == 0 {
                        if waitForPacket { continue } else { return nil }
                    }
                    guard status > 0, let data else {
                        throw PcapError(
                            kind: .io,
                            message: "AF_PACKET ring read failed: \(Self.errorText(-status))",
                            code: status)
                    }
                    let nanoseconds =
                        timestamp.seconds &* 1_000_000_000 &+ timestamp.nanoseconds
                    let rawCount = Int(captureLength)
                    if hasVLAN != 0 && linkType == .ethernet && rawCount >= 12 {
                        var reconstructed = Data()
                        reconstructed.reserveCapacity(rawCount + 4)
                        reconstructed.append(data, count: 12)
                        reconstructed.append(contentsOf: [
                            UInt8(vlanTPID >> 8), UInt8(vlanTPID & 0xFF),
                            UInt8(vlanTCI >> 8), UInt8(vlanTCI & 0xFF),
                        ])
                        if rawCount > 12 {
                            reconstructed.append(data.advanced(by: 12), count: rawCount - 12)
                        }
                        let info = CaptureInfo(
                            timestampNanoseconds: nanoseconds,
                            captureLength: reconstructed.count,
                            originalLength: Int(wireLength) + 4)
                        return try reconstructed.withUnsafeBytes { raw in
                            let buf = raw.bindMemory(to: UInt8.self)
                            let view = BorrowedPacketView(buffer: buf, info: info, linkType: linkType)
                            return try body(view)
                        }
                    } else {
                        let info = CaptureInfo(
                            timestampNanoseconds: nanoseconds,
                            captureLength: rawCount,
                            originalLength: Int(wireLength))
                        let buf = UnsafeBufferPointer(start: data, count: rawCount)
                        let view = BorrowedPacketView(buffer: buf, info: info, linkType: linkType)
                        return try body(view)
                    }
                }
            } else {
                guard let pkt = try readFromSocket(timeout: timeout, waitForPacket: waitForPacket)
                else { return nil }
                return try pkt.data.withUnsafeBytes { raw in
                    let buf = raw.bindMemory(to: UInt8.self)
                    let view = BorrowedPacketView(buffer: buf, info: pkt.info, linkType: pkt.linkType)
                    return try body(view)
                }
            }
        }

        /// Runs on `queue`. Alternates short kernel polls with stop checks
        /// until a packet arrives, via the ring or the fallback socket.
        private func readOne() throws -> CapturedPacket? {
            if isStopRequested { return nil }
            if let packet = returned.takeFirst() { return packet }
            return ring != nil ? try readFromRing() : try readFromSocket()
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
            while batch.count < maxCount {
                // An error here ends the drain; it resurfaces on the next read
                // instead of discarding the packets already copied out.
                let more =
                    ring != nil
                    ? (try? readFromRing(timeout: 0, waitForPacket: false))
                    : (try? readFromSocket(timeout: 0, waitForPacket: false))
                guard let more else { break }
                batch.append(more)
            }
            return batch
        }

        /// With `waitForPacket` false, makes a single attempt and returns `nil`
        /// if nothing is available within `timeout` milliseconds.
        private func readFromRing(
            timeout: Int32? = nil, waitForPacket: Bool = true
        ) throws -> CapturedPacket? {
            while true {
                if isStopRequested { return nil }

                var data: UnsafePointer<UInt8>?
                var captureLength: UInt32 = 0
                var wireLength: UInt32 = 0
                var timestamp = swiftpacket_timestamp(seconds: 0, nanoseconds: 0)
                var vlanTPID: UInt16 = 0x8100
                var vlanTCI: UInt16 = 0
                var hasVLAN: Int32 = 0
                let status = swiftpacket_ring_next(
                    ring, descriptor, &data, &captureLength, &wireLength,
                    &timestamp, &vlanTPID, &vlanTCI, &hasVLAN, timeout ?? pollMilliseconds)

                if status == 0 {  // timeout: check stop, wait again
                    if waitForPacket { continue } else { return nil }
                }
                guard status > 0, let data else {
                    throw PcapError(
                        kind: .io,
                        message: "AF_PACKET ring read failed: \(Self.errorText(-status))",
                        code: status)
                }
                // Copy out of the mmap before the next ring_next call reclaims
                // the block. If the NIC stripped an 802.1Q tag in hardware,
                // re-insert the 4-byte VLAN tag after the 12-byte MAC addresses
                // so downstream Ethernet + Dot1Q decoding sees the wire frame.
                let rawCount = Int(captureLength)
                var totalWireLength = Int(wireLength)
                let bytes: Data
                if hasVLAN != 0 && linkType == .ethernet && rawCount >= 12 {
                    var reconstructed = Data()
                    reconstructed.reserveCapacity(rawCount + 4)
                    reconstructed.append(data, count: 12)
                    reconstructed.append(contentsOf: [
                        UInt8(vlanTPID >> 8), UInt8(vlanTPID & 0xFF),
                        UInt8(vlanTCI >> 8), UInt8(vlanTCI & 0xFF),
                    ])
                    if rawCount > 12 {
                        reconstructed.append(data.advanced(by: 12), count: rawCount - 12)
                    }
                    bytes = reconstructed
                    totalWireLength += 4
                } else {
                    bytes = Data(bytes: data, count: rawCount)
                }
                return makePacket(bytes, wireLength: totalWireLength, timestamp: timestamp)
            }
        }

        /// With `waitForPacket` false, makes a single attempt and returns `nil`
        /// if nothing is available within `timeout` milliseconds.
        private func readFromSocket(
            timeout: Int32? = nil, waitForPacket: Bool = true
        ) throws -> CapturedPacket? {
            while true {
                if isStopRequested { return nil }

                var timestamp = swiftpacket_timestamp(seconds: 0, nanoseconds: 0)
                let wireLength = buffer.withUnsafeMutableBufferPointer { pointer in
                    swiftpacket_afpacket_recv(
                        descriptor, pointer.baseAddress, pointer.count,
                        timeout ?? pollMilliseconds, &timestamp)
                }

                if wireLength == 0 {  // poll timeout: check stop, wait again
                    if waitForPacket { continue } else { return nil }
                }
                guard wireLength > 0 else {
                    throw PcapError(
                        kind: .io,
                        message: "AF_PACKET read failed: \(Self.errorText(Int32(-wireLength)))",
                        code: Int32(wireLength)
                    )
                }

                // MSG_TRUNC semantics: the return value is the original wire
                // length; at most `buffer.count` bytes were stored.
                let captured = min(Int(wireLength), buffer.count)
                return makePacket(
                    Data(buffer[0..<captured]), wireLength: Int(wireLength), timestamp: timestamp)
            }
        }

        private func makePacket(
            _ bytes: Data, wireLength: Int, timestamp: swiftpacket_timestamp
        ) -> CapturedPacket {
            let nanoseconds = timestamp.seconds &* 1_000_000_000 &+ timestamp.nanoseconds
            return CapturedPacket(
                data: bytes,
                info: CaptureInfo(
                    timestampNanoseconds: nanoseconds,
                    captureLength: bytes.count,
                    originalLength: wireLength
                ),
                linkType: linkType
            )
        }

        private var isStopRequested: Bool {
            lock.lock()
            defer { lock.unlock() }
            return stopRequested
        }

        private func requestStop() {
            lock.lock()
            defer { lock.unlock() }
            stopRequested = true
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
                    on: queue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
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
                    on: queue, state: &state, onCancel: stopHandler, borrowedWork(maxCount, body))
            }
        }
    #endif
#endif
