import Foundation
import Testing

import SwiftPacketCore

/// Proves that the standard registry's routing tables reproduce, packet for
/// packet, the routing the built-in decoders hard-coded before routing became
/// configurable.
@Suite("Routing — differential against pre-table golden")
struct RoutingDifferentialTests {
    /// Set `SWIFTPACKET_RECORD_ROUTING_GOLDEN=/path/to/file` to write the
    /// corpus's current decode lines to that file instead of comparing. The
    /// checked-in golden was recorded this way against commit 988d54c, before
    /// any routing code changed. Nine lines were updated since: 802.11
    /// fragments after the first no longer route to LLC.
    @Test("standard registry decodes the routing corpus exactly as the golden")
    func standardMatchesGolden() throws {
        let items = RoutingCorpus.items()
        let lines = items.map { RoutingCorpus.line(for: $0, registry: .standard) }

        if let path = ProcessInfo.processInfo.environment["SWIFTPACKET_RECORD_ROUTING_GOLDEN"] {
            try (lines.joined(separator: "\n") + "\n").write(toFile: path, atomically: true, encoding: .utf8)
            return
        }

        let golden = RoutingGolden.text.split(separator: "\n").map(String.init)
        try #require(golden.count == lines.count)
        var mismatches = 0
        for (index, (actual, expected)) in zip(lines, golden).enumerated() {
            let actualHash = actual.prefix(16)
            let expectedHash = expected.prefix(16)
            if actualHash != expectedHash {
                Issue.record("corpus drift at item \(index): generator output changed; re-record the golden")
                return
            }
            if actual != expected {
                mismatches += 1
                if mismatches <= 20 {
                    Issue.record("item \(index): expected \(expected), got \(actual)")
                }
            }
        }
        #expect(mismatches == 0)
    }
}
