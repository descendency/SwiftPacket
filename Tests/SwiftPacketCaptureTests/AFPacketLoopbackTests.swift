#if os(Linux)

    import Foundation
    import Testing
    import SwiftPacketCapture
    import SwiftPacketCore

    private func loopbackConfig(blockSize: Int32 = 1 << 16) -> CaptureConfig {
        var config = CaptureConfig(snapshotLength: 2048, promiscuous: false, timeoutMilliseconds: 20)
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
    }

#endif
