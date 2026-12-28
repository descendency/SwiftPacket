#if os(Linux)

    import Foundation
    import Testing
    import SwiftPacketCapture
    import SwiftPacketCore

    private func loopbackConfig(blockSize: Int32 = 1 << 16, snapshotLength: Int32 = 2048) -> CaptureConfig {
        var config = CaptureConfig(snapshotLength: snapshotLength, promiscuous: false, timeoutMilliseconds: 20)
        config.afPacket = .init(blockSize: blockSize, blockCount: 4)
        return config
    }

    /// Whether this process may open `AF_PACKET` sockets. Any other failure
    /// counts as yes, so that the tests run and report it.
    private func mayCapture() -> Bool {
        do {
            try AFPacketCapture(interface: "lo", config: loopbackConfig()).close()
            return true
        } catch {
            return (error as? PcapError)?.kind != .permissionDenied
        }
    }

    /// Real `AF_PACKET` sockets on the loopback interface. They need root or
    /// `CAP_NET_RAW` (containers have it by default) and are skipped without.
    @Suite("AF_PACKET on loopback", .serialized, .enabled(if: mayCapture()))
    struct AFPacketLoopbackTests {
        private static func frame(port: UInt16) throws -> Data {
            let localhost = IPv4Address(127, 0, 0, 1)
            return try serializeLayers(
                [
                    Ethernet(destination: .zero, source: .zero, etherType: .ipv4),
                    IPv4(proto: .udp, sourceAddress: localhost, destinationAddress: localhost),
                    UDP(sourcePort: port, destinationPort: port),
                    Payload(Data("SwiftPacket loopback".utf8)),
                ] as [any SerializableLayer])
        }

        /// The first frame `capture` delivers out of a stream of `frames`
        /// sent over and over, or `nil` when none arrives within 5 seconds.
        private static func firstArrival(
            on capture: AFPacketCapture, sending frames: [Data], where matches: (Data) -> Bool
        ) async throws -> Data? {
            let sender = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            let sending = Task {
                for _ in 0..<500 where !Task.isCancelled {
                    for frame in frames { _ = try? sender.send(frame) }
                    try? await Task.sleep(for: .milliseconds(10))
                }
                // Nothing came: ends the loop below.
                capture.close()
            }
            defer {
                sending.cancel()
                sender.close()
            }
            do {
                for try await packet in capture.packets() where matches(packet.data) { return packet.data }
            } catch let error as PcapError where error.kind == .handleClosed {}
            return nil
        }

        @Test("the ring delivers packets")
        func ring() async throws {
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            defer { capture.close() }
            #expect(capture.usesRing)
            let frame = try Self.frame(port: 47_001)
            #expect(try await Self.firstArrival(on: capture, sending: [frame]) { $0 == frame } == frame)
        }

        @Test("without a ring, the plain socket still delivers packets")
        func fallback() async throws {
            // The kernel refuses ring blocks that are not whole pages.
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig(blockSize: 5000))
            defer { capture.close() }
            #expect(!capture.usesRing)
            let frame = try Self.frame(port: 47_002)
            #expect(try await Self.firstArrival(on: capture, sending: [frame]) { $0 == frame } == frame)
        }

        @Test("a filter compiles for the interface and drops what does not match")
        func filter() async throws {
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            defer { capture.close() }
            try capture.setFilter("udp port 47004")
            let other = try Self.frame(port: 47_003)
            let wanted = try Self.frame(port: 47_004)
            // Both are ours, so whichever gets through first is the verdict.
            let first = try await Self.firstArrival(on: capture, sending: [other, wanted]) {
                $0 == other || $0 == wanted
            }
            #expect(first == wanted)
        }

        /// Every packet for which `matches` that arrives before the last of
        /// `frames`, which are sent once.
        private static func arrivals(
            on capture: AFPacketCapture, sending frames: [Data], where matches: @escaping @Sendable (Data) -> Bool
        ) async throws -> [CapturedPacket] {
            let sender = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            defer { sender.close() }
            // Ends the loop below if the last frame never comes.
            let timeout = Task {
                try await Task.sleep(for: .seconds(5))
                capture.close()
            }
            defer { timeout.cancel() }
            for frame in frames { try sender.send(frame) }
            var arrived: [CapturedPacket] = []
            for try await packet in capture.packets() {
                if matches(packet.data) { arrived.append(packet) }
                if packet.data.prefix(60) == frames.last?.prefix(60) { break }
            }
            return arrived
        }

        /// `frame` with an 802.1Q tag for VLAN `id`.
        private static func tagged(_ frame: Data, _ id: UInt8) -> Data {
            frame.prefix(12) + [0x81, 0x00, 0x00, id] + frame.dropFirst(12)
        }

        @Test("each packet on lo is delivered once, cut to the snapshot length", arguments: [1 << 16, 5000] as [Int32])
        func onceAndCut(blockSize: Int32) async throws {
            let capture = try AFPacketCapture(
                interface: "lo", config: loopbackConfig(blockSize: blockSize, snapshotLength: 60))
            defer { capture.close() }
            #expect(capture.usesRing == (blockSize != 5000))
            let first = try Self.frame(port: 47_005)
            let last = try Self.frame(port: 47_006)
            let arrived = try await Self.arrivals(on: capture, sending: [first, last]) { $0 == first.prefix(60) }
            #expect(arrived.count == 1)
            #expect(arrived.first?.info.originalLength == first.count)
        }

        @Test("a vlan filter sees the tag", arguments: [1 << 16, 5000] as [Int32])
        func vlanFilter(blockSize: Int32) async throws {
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig(blockSize: blockSize))
            defer { capture.close() }
            try capture.setFilter("udp port 47009 or vlan 10")
            let frame = try Self.frame(port: 47_008)
            let last = try Self.frame(port: 47_009)
            let frames = [frame, Self.tagged(frame, 11), Self.tagged(frame, 10), last]
            let arrived = try await Self.arrivals(on: capture, sending: frames) { $0 != last }
            #expect(arrived.map(\.data) == [Self.tagged(frame, 10)])
        }

        @Test("a filter also holds for packets received before it")
        func filterIsPrompt() async throws {
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            let sender = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            defer {
                capture.close()
                sender.close()
            }
            let early = try Self.frame(port: 47_010)
            try sender.send(early)
            try await Task.sleep(for: .milliseconds(100))
            try capture.setFilter("udp port 47011")
            let last = try Self.frame(port: 47_011)
            #expect(try await Self.arrivals(on: capture, sending: [last]) { $0 == early }.isEmpty)
        }

        @Test("other calls do not wait for a packet", .timeLimit(.minutes(1)))
        func callsWhileIdle() async throws {
            let capture = try AFPacketCapture(interface: "lo", config: loopbackConfig())
            try capture.setFilter("udp port 47012")
            let reading = Task { for try await _ in capture.packets() {} }
            try await Task.sleep(for: .milliseconds(50))
            _ = try capture.statistics()
            try capture.setFilter("udp port 47013")
            capture.close()
            try? await reading.value
        }
    }

#endif
