import Foundation

/// Exact integer conversion from a pcapng interface's timestamp ticks
/// (`if_tsresol`, option 9) to nanoseconds.
///
/// `if_tsresol` is one byte: with the high bit clear a tick is `10^-n` s,
/// with it set `2^-n` s (`n` = low 7 bits); absent, it is `10^-6`. The
/// conversion is `ticks × multiplier / divisor / 2^shift`, with the fraction
/// reduced so the common resolutions (`10^-6`, `10^-9`, `2^-b` for `b ≤ 9`)
/// are a single multiply and exact. Resolutions that do not divide evenly
/// into nanoseconds (finer than 1 ns, or binary `2^-b` with `b > 9`) round to
/// the nearest nanosecond (halfway rounds up). The intermediate product is
/// 128 bits wide, so no tick count overflows; results past `Int64.max`
/// nanoseconds (after 2262) saturate.
struct PcapNGTimestampResolution: Sendable, Hashable {
    private let multiplier: UInt64
    private let divisor: UInt64
    private let shift: Int

    /// The raw `if_tsresol` byte.
    let code: UInt8

    /// The pcapng default when an IDB has no `if_tsresol`: microseconds.
    static let microseconds = PcapNGTimestampResolution(code: 6)

    init(code: UInt8) {
        self.code = code
        let exponent = Int(code & 0x7F)
        if code & 0x80 == 0 {
            // 10^-exponent seconds per tick.
            if exponent <= 9 {
                multiplier = Self.powerOfTen(9 - exponent)
                divisor = 1
            } else if exponent - 9 <= 19 {
                multiplier = 1
                divisor = Self.powerOfTen(exponent - 9)
            } else {
                // A tick is under 1e-29 s: any 64-bit count is < 0.2 ns.
                multiplier = 0
                divisor = 1
            }
            shift = 0
        } else {
            // 2^-exponent seconds per tick; 1e9 = 2^9 · 5^9, so cancel up to
            // nine factors of two.
            let cancelled = Swift.min(exponent, 9)
            multiplier = 1_000_000_000 >> UInt64(cancelled)
            divisor = 1
            shift = exponent - cancelled
        }
    }

    /// Seconds per tick, for ``PcapNGInterfaceDescription/timestampResolutionSeconds``.
    var secondsPerTick: Double {
        let exponent = Double(code & 0x7F)
        return code & 0x80 != 0 ? pow(2.0, -exponent) : pow(10.0, -exponent)
    }

    private static func powerOfTen(_ n: Int) -> UInt64 {
        var value: UInt64 = 1
        for _ in 0..<n { value *= 10 }
        return value
    }

    /// Converts a tick count to nanoseconds since the Unix epoch.
    @inline(__always)
    func nanoseconds(fromTicks ticks: UInt64) -> Int64 {
        var (high, low) = ticks.multipliedFullWidth(by: multiplier)
        if divisor == 1 && shift == 0 {
            // Exact (the common case: one multiply).
            return high == 0 && low <= UInt64(Int64.max) ? Int64(low) : .max
        }
        if divisor > 1 {
            // Round half up: add divisor / 2 before dividing.
            let (sum, carry) = low.addingReportingOverflow(divisor / 2)
            low = sum
            if carry { high &+= 1 }
            if high >= divisor { return .max }  // quotient needs > 64 bits
            low = divisor.dividingFullWidth((high, low)).quotient
            high = 0
        }
        if shift > 0 {
            // Round half up: add 2^(shift-1), then shift the 128-bit value.
            let half = shift - 1
            if half < 64 {
                let (sum, carry) = low.addingReportingOverflow(1 << UInt64(half))
                low = sum
                if carry { high &+= 1 }
            } else {
                high &+= 1 << UInt64(half - 64)
            }
            if shift >= 64 {
                low = high >> UInt64(shift - 64)
                high = 0
            } else {
                low = (low >> UInt64(shift)) | (high << UInt64(64 - shift))
                high >>= UInt64(shift)
            }
        }
        return high == 0 && low <= UInt64(Int64.max) ? Int64(low) : .max
    }
}
