import Foundation

/// Compares two byte buffers and produces a structured diff of matching,
/// modified, inserted, and deleted regions — Swift's counterpart to GoPacket's
/// `bytediff` utility for packet inspection and serialization debugging.
public enum ByteDiff {
    /// A contiguous diff hunk between a left (`lhs`) and right (`rhs`) buffer.
    public enum Change: Sendable, Equatable, CustomStringConvertible {
        /// Bytes match identically at `lhs` and `rhs`.
        case equal(lhs: Range<Int>, rhs: Range<Int>)
        /// Bytes at `lhs` were replaced by different bytes at `rhs`.
        case modified(lhs: Range<Int>, rhs: Range<Int>)
        /// Bytes present in `lhs` are absent from `rhs`.
        case deleted(lhs: Range<Int>)
        /// Bytes absent from `lhs` were added in `rhs`.
        case inserted(rhs: Range<Int>)

        public var description: String {
            switch self {
            case let .equal(l, r):
                return "= lhs[\(l.lowerBound)..<\(l.upperBound)] == rhs[\(r.lowerBound)..<\(r.upperBound)] (\(l.count) B)"
            case let .modified(l, r):
                return "~ lhs[\(l.lowerBound)..<\(l.upperBound)] -> rhs[\(r.lowerBound)..<\(r.upperBound)]"
            case let .deleted(l):
                return "- lhs[\(l.lowerBound)..<\(l.upperBound)] (\(l.count) B)"
            case let .inserted(r):
                return "+ rhs[\(r.lowerBound)..<\(r.upperBound)] (\(r.count) B)"
            }
        }
    }

    /// Computes a minimal (or bounded linear fallback for heavily divergent
    /// large buffers) sequence of ``Change`` hunks transforming `lhs` into `rhs`.
    public static func diff(_ lhs: Data, _ rhs: Data) -> [Change] {
        let a = [UInt8](lhs)
        let b = [UInt8](rhs)
        let n = a.count
        let m = b.count

        if n == 0 && m == 0 { return [] }

        // Fast-path common prefix and suffix stripping (O(n)).
        var prefix = 0
        let minLen = min(n, m)
        while prefix < minLen && a[prefix] == b[prefix] {
            prefix += 1
        }
        var suffix = 0
        while suffix < (minLen - prefix) && a[n - 1 - suffix] == b[m - 1 - suffix] {
            suffix += 1
        }

        var result: [Change] = []
        if prefix > 0 {
            result.append(.equal(lhs: 0..<prefix, rhs: 0..<prefix))
        }

        let midAStart = prefix
        let midAEnd = n - suffix
        let midBStart = prefix
        let midBEnd = m - suffix

        if midAStart < midAEnd || midBStart < midBEnd {
            let midA = Array(a[midAStart..<midAEnd])
            let midB = Array(b[midBStart..<midBEnd])
            let midChanges: [Change]
            if midA.isEmpty {
                midChanges = [.inserted(rhs: midBStart..<midBEnd)]
            } else if midB.isEmpty {
                midChanges = [.deleted(lhs: midAStart..<midAEnd)]
            } else if let myers = myersDiff(midA, midB, offsetA: midAStart, offsetB: midBStart) {
                midChanges = myers
            } else {
                midChanges = positionalDiff(midA, midB, offsetA: midAStart, offsetB: midBStart)
            }
            result.append(contentsOf: midChanges)
        }

        if suffix > 0 {
            result.append(.equal(lhs: (n - suffix)..<n, rhs: (m - suffix)..<m))
        }

        return coalesce(result)
    }

    /// Formats a human-readable hex diff between `lhs` and `rhs`.
    public static func format(_ lhs: Data, _ rhs: Data) -> String {
        let changes = diff(lhs, rhs)
        if changes.isEmpty { return "(both empty)" }
        let a = [UInt8](lhs)
        let b = [UInt8](rhs)
        var lines: [String] = []
        for change in changes {
            switch change {
            case let .equal(l, r):
                lines.append(
                    String(
                        format: "= 0x%04x..0x%04x == 0x%04x..0x%04x (%d B)",
                        l.lowerBound, l.upperBound, r.lowerBound, r.upperBound, l.count))
            case let .modified(l, r):
                lines.append(
                    String(
                        format: "- 0x%04x: %@", l.lowerBound, hex(a[l])))
                lines.append(
                    String(
                        format: "+ 0x%04x: %@", r.lowerBound, hex(b[r])))
            case let .deleted(l):
                lines.append(String(format: "- 0x%04x: %@", l.lowerBound, hex(a[l])))
            case let .inserted(r):
                lines.append(String(format: "+ 0x%04x: %@", r.lowerBound, hex(b[r])))
            }
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - Myers O(ND) shortest edit script (bounded)

    private enum EditOp {
        case equal
        case delete
        case insert
    }

    private static func myersDiff(
        _ a: [UInt8], _ b: [UInt8], offsetA: Int, offsetB: Int, maxD: Int = 256
    ) -> [Change]? {
        let n = a.count
        let m = b.count
        let limit = min(maxD, n + m)
        let offset = limit
        var v = [Int](repeating: 0, count: 2 * limit + 1)
        var trace: [[Int]] = []

        var foundD: Int?
        outer: for d in 0...limit {
            trace.append(v)
            var k = -d
            while k <= d {
                var x: Int
                if k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1]) {
                    x = v[offset + k + 1]  // insertion
                } else {
                    x = v[offset + k - 1] + 1  // deletion
                }
                var y = x - k
                while x < n && y < m && a[x] == b[y] {
                    x += 1
                    y += 1
                }
                v[offset + k] = x
                if x >= n && y >= m {
                    foundD = d
                    break outer
                }
                k += 2
            }
        }

        guard let finalD = foundD else { return nil }

        // Backtrack to recover operations in forward order.
        var ops: [EditOp] = []
        var x = n
        var y = m
        for d in stride(from: finalD, through: 0, by: -1) {
            let snap = trace[d]
            let k = x - y
            let prevK: Int
            if k == -d || (k != d && snap[offset + k - 1] < snap[offset + k + 1]) {
                prevK = k + 1
            } else {
                prevK = k - 1
            }
            let prevX = snap[offset + prevK]
            let prevY = prevX - prevK

            while x > prevX && y > prevY {
                ops.append(.equal)
                x -= 1
                y -= 1
            }
            if d > 0 {
                if x == prevX {
                    ops.append(.insert)
                } else {
                    ops.append(.delete)
                }
                x = prevX
                y = prevY
            }
        }
        ops.reverse()

        // Group runs into Change hunks.
        var changes: [Change] = []
        var ia = offsetA
        var ib = offsetB
        var idx = 0
        while idx < ops.count {
            let op = ops[idx]
            var run = 0
            while idx < ops.count && ops[idx] == op {
                run += 1
                idx += 1
            }
            switch op {
            case .equal:
                changes.append(.equal(lhs: ia..<(ia + run), rhs: ib..<(ib + run)))
                ia += run
                ib += run
            case .delete:
                changes.append(.deleted(lhs: ia..<(ia + run)))
                ia += run
            case .insert:
                changes.append(.inserted(rhs: ib..<(ib + run)))
                ib += run
            }
        }
        return changes
    }

    private static func positionalDiff(
        _ a: [UInt8], _ b: [UInt8], offsetA: Int, offsetB: Int
    ) -> [Change] {
        var changes: [Change] = []
        let common = min(a.count, b.count)
        var i = 0
        while i < common {
            let matching = (a[i] == b[i])
            let start = i
            while i < common && (a[i] == b[i]) == matching {
                i += 1
            }
            let lRange = (offsetA + start)..<(offsetA + i)
            let rRange = (offsetB + start)..<(offsetB + i)
            if matching {
                changes.append(.equal(lhs: lRange, rhs: rRange))
            } else {
                changes.append(.modified(lhs: lRange, rhs: rRange))
            }
        }
        if a.count > common {
            changes.append(.deleted(lhs: (offsetA + common)..<(offsetA + a.count)))
        } else if b.count > common {
            changes.append(.inserted(rhs: (offsetB + common)..<(offsetB + b.count)))
        }
        return changes
    }

    /// Merges adjacent delete+insert (or insert+delete) hunks into `.modified`,
    /// and merges adjacent hunks of the same kind.
    private static func coalesce(_ input: [Change]) -> [Change] {
        var out: [Change] = []
        for change in input {
            guard let last = out.last else {
                out.append(change)
                continue
            }
            switch (last, change) {
            case let (.deleted(l), .inserted(r)):
                out[out.count - 1] = .modified(lhs: l, rhs: r)
            case let (.inserted(r), .deleted(l)):
                out[out.count - 1] = .modified(lhs: l, rhs: r)
            case let (.modified(l1, r1), .deleted(l2)) where l1.upperBound == l2.lowerBound:
                out[out.count - 1] = .modified(lhs: l1.lowerBound..<l2.upperBound, rhs: r1)
            case let (.modified(l1, r1), .inserted(r2)) where r1.upperBound == r2.lowerBound:
                out[out.count - 1] = .modified(lhs: l1, rhs: r1.lowerBound..<r2.upperBound)
            case let (.equal(l1, r1), .equal(l2, r2))
                where l1.upperBound == l2.lowerBound && r1.upperBound == r2.lowerBound:
                out[out.count - 1] = .equal(
                    lhs: l1.lowerBound..<l2.upperBound, rhs: r1.lowerBound..<r2.upperBound)
            default:
                out.append(change)
            }
        }
        return out
    }

    private static func hex(_ bytes: ArraySlice<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}
