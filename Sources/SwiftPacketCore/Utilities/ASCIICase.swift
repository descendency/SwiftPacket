extension String {
    /// Whether this and `other` are the same but for the case of the letters
    /// A–Z, as protocols compare the names of headers. Foundation's comparison
    /// also folds other scripts, so that `Tranſfer-Encoding` would count as
    /// `Transfer-Encoding`, and is many times slower.
    package func equalsIgnoringASCIICase(_ other: String) -> Bool {
        let (a, b) = (utf8, other.utf8)
        guard a.count == b.count else { return false }
        for (x, y) in zip(a, b) where x != y {
            let lower: UInt8 = x | 0x20
            guard lower == y | 0x20, lower >= 0x61, lower <= 0x7A else { return false }
        }
        return true
    }
}
