import Dispatch  // explicit for Linux, where Foundation does not re-export it
import Foundation

/// The serial queue on which a capture engine uses its handle.
///
/// A read occupies the queue while it waits for a packet, and on a quiet
/// interface that can take forever. Other work on the handle (sending,
/// counters, a new filter) goes through ``sync(waking:_:)``, which makes a
/// waiting read give up its turn and line up again behind that work.
package final class CaptureQueue: @unchecked Sendable {
    package let dispatchQueue: DispatchQueue
    private let lock = NSLock()
    private var waiting = 0

    /// Thrown by a read that gives up its turn. Never reaches a caller.
    package struct TurnGivenUp: Error {}

    package init(label: String) {
        dispatchQueue = DispatchQueue(label: label)
    }

    /// Runs `work` on the queue as soon as no read is running or waiting.
    /// `wake` interrupts the wait of a read; the read must then call
    /// ``giveWay()``.
    package func sync<R>(waking wake: () -> Void, _ work: () throws -> R) rethrows -> R {
        change(by: 1)
        wake()
        return try dispatchQueue.sync {
            change(by: -1)
            return try work()
        }
    }

    /// Called on the queue by a read that has no packet yet, before it waits
    /// and whenever its wait ends.
    package func giveWay() throws {
        lock.lock()
        let isWanted = waiting > 0
        lock.unlock()
        if isWanted { throw TurnGivenUp() }
    }

    /// Runs `read` on the queue, again each time it gives up its turn, and
    /// resumes `continuation` with what it returns or throws.
    package func read<T: Sendable>(
        _ continuation: CheckedContinuation<T, any Error>, _ read: @escaping @Sendable () throws -> T
    ) {
        dispatchQueue.async { [self] in
            do {
                continuation.resume(returning: try read())
            } catch is TurnGivenUp {
                self.read(continuation, read)
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    private func change(by amount: Int) {
        lock.lock()
        waiting += amount
        lock.unlock()
    }
}
