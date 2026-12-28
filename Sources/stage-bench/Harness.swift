import Foundation

#if canImport(Darwin)
import Darwin
#endif

/// Times small pieces of work and counts what they allocate.
struct Harness {
    struct Result: Codable {
        var group: String
        var name: String
        /// Median and fastest round, in nanoseconds per operation.
        var median: Double
        var fastest: Double
        /// Heap allocations per operation, where they can be counted.
        var allocations: Double?
    }

    /// Runs only stages whose "group / name" contains this.
    var filter: String?
    /// Rounds per stage, and the least time each one lasts.
    var rounds = 15
    var roundNanoseconds: UInt64 = 3_000_000
    private(set) var results: [Result] = []

    /// Measures `body`, which does `operations` operations each time.
    mutating func measure(_ group: String, _ name: String, operations: Int = 1, _ body: () throws -> Int) rethrows {
        if let filter, !"\(group) / \(name)".localizedCaseInsensitiveContains(filter) { return }
        var sink = 0
        // Doubling also warms up caches and lazily built tables.
        var calls = 1
        while true {
            let start = Self.now()
            for _ in 0..<calls { sink &+= try body() }
            if Self.now() - start >= roundNanoseconds || calls >= 1 << 24 { break }
            calls *= 2
        }
        var samples: [Double] = []
        for _ in 0..<rounds {
            let start = Self.now()
            for _ in 0..<calls { sink &+= try body() }
            samples.append(Double(Self.now() - start) / Double(calls * operations))
        }
        let counted = min(calls, 64)
        let allocations = try AllocationCounter.count { for _ in 0..<counted { sink &+= try body() } }
        record(group, name, samples, allocations.map { Double($0) / Double(counted * operations) }, sink)
    }

    /// ``measure(_:_:operations:_:)`` for asynchronous work, once per round.
    mutating func measureAsync(
        _ group: String, _ name: String, operations: Int, _ body: () async throws -> Int
    ) async rethrows {
        if let filter, !"\(group) / \(name)".localizedCaseInsensitiveContains(filter) { return }
        var sink = try await body()
        var samples: [Double] = []
        for _ in 0..<rounds {
            let start = Self.now()
            sink &+= try await body()
            samples.append(Double(Self.now() - start) / Double(operations))
        }
        record(group, name, samples, nil, sink)
    }

    private mutating func record(_ group: String, _ name: String, _ samples: [Double], _ allocations: Double?, _ sink: Int) {
        // Reading the sink keeps the optimizer from dropping the work.
        if sink == .min { print("unreachable") }
        if results.last?.group != group { print("\n\(group)") }
        let sorted = samples.sorted()
        let result = Result(
            group: group, name: name, median: sorted[sorted.count / 2], fastest: sorted[0], allocations: allocations)
        results.append(result)
        let label = ("  " + name).padding(toLength: 44, withPad: " ", startingAt: 0)
        let count = allocations.map { String(format: "%8.1f allocations", $0) } ?? ""
        print(label + String(format: "%11.1f ns", result.median) + count)
    }

    static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
}

/// Counts heap allocations through the malloc logger hook. Darwin only.
enum AllocationCounter {
    #if canImport(Darwin)
    private typealias Logger = @convention(c) (UInt32, UInt, UInt, UInt, UInt, UInt32) -> Void
    /// Written by the logger; the benchmark is single-threaded while it is on.
    nonisolated(unsafe) private static var allocations = 0
    nonisolated(unsafe) private static let hook = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "malloc_logger")?
        .assumingMemoryBound(to: Logger?.self)

    static func count(_ body: () throws -> Void) rethrows -> Int? {
        guard let hook else { return nil }
        allocations = 0
        hook.pointee = { type, _, _, _, _, _ in if type & 2 != 0 { AllocationCounter.allocations += 1 } }
        defer { hook.pointee = nil }
        try body()
        return allocations
    }
    #else
    static func count(_ body: () throws -> Void) rethrows -> Int? { nil }
    #endif
}
