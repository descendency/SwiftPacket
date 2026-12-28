extension UnsafeMutableRawBufferPointer {
    /// Writes `value` in decimal at `offset`, where there must be room for it
    /// (at most 20 digits), and returns the number of digits.
    @inline(__always)
    func writeDecimal(_ value: UInt64, at offset: Int) -> Int {
        if value < 10 {
            self[offset] = 0x30 + UInt8(truncatingIfNeeded: value)
            return 1
        }
        var digitCount = 1
        var power: UInt64 = 10
        while digitCount < 20, value >= power {
            digitCount += 1
            if digitCount < 20 { power *= 10 }
        }
        var rest = value
        for index in (0..<digitCount).reversed() {
            self[offset + index] = 0x30 + UInt8(truncatingIfNeeded: rest % 10)
            rest /= 10
        }
        return digitCount
    }
}
