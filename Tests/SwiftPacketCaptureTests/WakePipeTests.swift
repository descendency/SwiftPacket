import Foundation
import Testing
@testable import SwiftPacketCapture

@Suite("Wake pipe")
struct WakePipeTests {
    private static func isReadable(_ descriptor: Int32) -> Bool {
        var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        return poll(&entry, 1, 0) == 1
    }

    @Test("waking makes the read end readable, and is harmless after close")
    func wakeAndClose() throws {
        let pipe = try #require(WakePipe())
        #expect(!Self.isReadable(pipe.readDescriptor))
        pipe.wake()
        #expect(Self.isReadable(pipe.readDescriptor))
        pipe.close()
        pipe.close()
        pipe.wake()
    }

    // Getting this wrong mostly shows as the test process dying of SIGPIPE.
    @Test("a wake that races with close never writes to a reused descriptor")
    func wakeRacingClose() async throws {
        for _ in 0..<300 {
            let pipe = try #require(WakePipe())
            // Pipes opened right after the close take over its descriptors.
            let strays = await withTaskGroup(of: Int.self) { group in
                for _ in 0..<3 {
                    group.addTask {
                        for _ in 0..<20 { pipe.wake() }
                        return 0
                    }
                }
                group.addTask {
                    pipe.close()
                    let reused = (0..<4).compactMap { _ in WakePipe() }
                    await Task.yield()
                    return reused.filter { Self.isReadable($0.readDescriptor) }.count
                }
                return await group.reduce(0, +)
            }
            #expect(strays == 0)
        }
    }
}
