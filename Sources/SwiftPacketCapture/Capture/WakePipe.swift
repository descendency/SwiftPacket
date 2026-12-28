import Foundation
#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// A pipe whose read end can be put in a `poll()` set, so another thread can
/// wake the poll at once by writing a byte.
///
/// One lock covers writing and closing. Without it, a `wake()` that had read
/// the descriptor could lose the race to `close()`: with only the read end
/// closed, the write raises `SIGPIPE`, and after both are, it goes to whatever
/// file or socket has been given the same number since.
final class WakePipe: @unchecked Sendable {
    /// The end to poll for readability. Valid until ``close()``, so the owner
    /// must not poll it concurrently with closing.
    let readDescriptor: Int32
    private let writeDescriptor: Int32
    private let lock = NSLock()
    private var isClosed = false

    /// `nil` when the process is out of descriptors.
    init?() {
        var ends: [Int32] = [-1, -1]
        guard pipe(&ends) == 0 else { return nil }
        for end in ends { _ = fcntl(end, F_SETFL, fcntl(end, F_GETFL) | O_NONBLOCK) }
        readDescriptor = ends[0]
        writeDescriptor = ends[1]
    }

    deinit { close() }

    /// Makes the read end readable. Never blocks; does nothing after `close()`.
    func wake() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        var byte: UInt8 = 1
        _ = write(writeDescriptor, &byte, 1)
    }

    /// Makes the read end unreadable again, after a wake that did not end the
    /// reading. Only for the thread that polls.
    func drain() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        var bytes: (UInt64, UInt64) = (0, 0)
        while read(readDescriptor, &bytes, 16) == 16 {}
    }

    /// Closes both ends. Idempotent.
    func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        isClosed = true
        #if canImport(Darwin)
            _ = Darwin.close(readDescriptor)
            _ = Darwin.close(writeDescriptor)
        #elseif canImport(Glibc)
            _ = Glibc.close(readDescriptor)
            _ = Glibc.close(writeDescriptor)
        #endif
    }
}
