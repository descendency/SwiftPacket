// Shared by several test targets, so it lives here rather than in one suite.

// (Formerly nested in `FuzzTests`.)
/// A small, fast, deterministic PRNG (SplitMix64) so fuzz runs are
/// reproducible: a failure can be re-run with the same seed.
package struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64
    package init(seed: UInt64) { self.state = seed }
    package mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
