extension String {
    /// Whether this and `other` are the same but for the case of the letters
    /// A–Z, as protocols compare the names of headers. Foundation's comparison
    /// also folds other scripts, so that `Tranſfer-Encoding` would count as
    /// `Transfer-Encoding`, and is many times slower.
    package func equalsIgnoringASCIICase(_ other: String) -> Bool {
        let (a, b) = (utf8, other.utf8)
        guard a.count == b.count else { return false }
        return zip(a, b).allSatisfy { x, y in
            x == y || (x | 0x20 == y | 0x20 && (0x61...0x7A).contains(x | 0x20))
        }
    }
}
