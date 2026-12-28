import Foundation
import Testing

@testable import SwiftPacketCore

/// Something a read can wait for, like a capture handle.
private final class FakeHandle: @unchecked Sendable {
    let queue = CaptureQueue(label: "test.capture")
    private let condition = NSCondition()
    private var value: Int?
    private var isWoken = false

    func put(_ value: Int) {
        condition.withLock {
            self.value = value
            condition.broadcast()
        }
    }

    func wake() {
        condition.withLock {
            isWoken = true
            condition.broadcast()
        }
    }

    /// Waits on the queue until there is a value.
    @Sendable func read() throws -> Int {
        while true {
            try queue.giveWay()
            condition.lock()
            defer { condition.unlock() }
            while value == nil, !isWoken { condition.wait() }
            isWoken = false
            if let value { return value }
        }
    }
}

@Suite("Capture queue", .timeLimit(.minutes(1)))
struct CaptureQueueTests {
    @Test("other work runs while a read waits, and the read goes on afterwards")
    func workDuringRead() async throws {
        let handle = FakeHandle()
        async let result = withCheckedThrowingContinuation { continuation in
            handle.queue.read(continuation, handle.read)
        }
        for number in 0..<100 {
            #expect(handle.queue.sync(waking: handle.wake) { number } == number)
        }
        #expect(throws: DecodingError.invalidLength(1)) {
            try handle.queue.sync(waking: handle.wake) { throw DecodingError.invalidLength(1) }
        }
        handle.put(7)
        #expect(try await result == 7)
    }

    @Test("a borrowed batch gives way too, and keeps its state")
    func workDuringBorrowedRead() async throws {
        let handle = FakeHandle()
        let reading = Task {
            var state = [1, 2]
            let count = try await BorrowedBatch.run(
                on: handle.queue.dispatchQueue, state: &state, onCancel: {}
            ) { state in
                state.append(try handle.read())
                return 1
            }
            return (count, state)
        }
        for _ in 0..<100 { handle.queue.sync(waking: handle.wake) {} }
        handle.put(3)
        let (count, state) = try await reading.value
        #expect(count == 1)
        #expect(state == [1, 2, 3])
    }

    @Test("a read's own error ends it")
    func readError() async {
        let handle = FakeHandle()
        await #expect(throws: DecodingError.invalidLength(2)) {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Int, any Error>) in
                handle.queue.read(continuation) { throw DecodingError.invalidLength(2) }
            }
        }
    }
}
