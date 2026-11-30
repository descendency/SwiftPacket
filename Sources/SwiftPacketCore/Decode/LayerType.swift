import Foundation

/// The broad role a layer plays in a packet, used for semantic accessors like
/// ``Packet/networkLayer`` and ``Packet/transportLayer``.
public enum LayerCategory: Sendable, Hashable {
    case link
    case network
    case transport
    case application
    case metadata
    case payload
    case failure
}

/// Identifies a kind of layer (Ethernet, IPv4, TCP, …).
///
/// Identity is the ``id`` alone; ``name`` and ``category`` are metadata. Modeled
/// as a struct rather than an enum so that new protocols — including ones
/// defined outside this package — can mint their own layer types without
/// modifying a central enum.
///
/// ## Choosing an id
///
/// - Ids in ``reservedRange`` (`0..<65_536`) belong to SwiftPacket. The
///   built-in layer types are numbered densely from 0 (see
///   ``highestBuiltInID``), and future built-ins will take the next free ids
///   in this range. Negative ids are reserved too: the library uses them for
///   routing requests (``isRoutingRequest``).
/// - Third-party layer types should use ``init(identifier:name:category:)``,
///   which derives a stable id outside the reserved range from a namespaced
///   string such as `"com.example.myproto"`.
/// - ``init(id:name:category:)`` remains available for callers that manage
///   their own numbering; pick ids of at least 65 536 to stay clear of future
///   built-ins. In debug builds it asserts that `id` does not collide with an
///   existing built-in (or fall in the negative, routing-request range).
public struct LayerType: Sendable, Hashable, CustomStringConvertible {
    public let id: Int
    public let name: String
    public let category: LayerCategory

    /// Ids reserved for SwiftPacket's own layer types.
    public static let reservedRange: Range<Int> = 0..<65_536

    /// The highest id currently assigned to a built-in layer type. Built-in
    /// ids are exactly `0...highestBuiltInID`.
    public static let highestBuiltInID = 59

    /// Creates a layer type with an explicit id.
    ///
    /// Prefer ``init(identifier:name:category:)`` for layer types defined
    /// outside SwiftPacket. If you number ids yourself, use values of at least
    /// 65 536 (outside ``reservedRange``) so they cannot collide with future
    /// built-ins.
    ///
    /// - Precondition: In debug builds, `id` must not be negative or equal
    ///   to a built-in layer type's id (`0...highestBuiltInID`); two layer
    ///   types with the same id are the *same* layer type to every registry
    ///   and decoder.
    public init(id: Int, name: String, category: LayerCategory) {
        assert(
            id > LayerType.highestBuiltInID,
            "LayerType id \(id) (\(name)) collides with SwiftPacket's built-in or reserved ids; "
                + "use LayerType(identifier:name:category:) or an id >= 65536")
        self.init(unchecked: id, name: name, category: category)
    }

    /// Creates a layer type whose id is derived from a namespaced identifier.
    ///
    /// The id is a deterministic 64-bit FNV-1a hash of the identifier's UTF-8
    /// bytes, folded into `65_536...Int.max` (outside ``reservedRange``). The
    /// same identifier yields the same id in every process, on every platform
    /// and in every release, so ids can be persisted or compared across
    /// programs. (Swift's `Hasher` is randomly seeded per process and is not
    /// used.)
    ///
    /// Use a reverse-DNS identifier you control, such as
    /// `"com.example.myproto"`. Identity is still ``id``: two identifiers
    /// that happened to hash to the same id would be the same layer type. With
    /// ~2⁶³ possible ids the chance of any collision among *n* identifiers is
    /// about n² / 2⁶⁴: roughly one in 18 million for a million distinct
    /// identifiers, and one in 1.8 × 10¹³ for a thousand.
    ///
    /// ```swift
    /// extension LayerType {
    ///     static let myProto = LayerType(
    ///         identifier: "com.example.myproto", name: "MyProto", category: .application)
    /// }
    /// ```
    public init(identifier: String, name: String, category: LayerCategory) {
        self.init(unchecked: LayerType.derivedID(forIdentifier: identifier), name: name, category: category)
    }

    /// The id ``init(identifier:name:category:)`` assigns to `identifier`.
    public static func derivedID(forIdentifier identifier: String) -> Int {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in identifier.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 0x0000_0100_0000_01B3
        }
        // Fold into 65_536...Int.max: there are Int.max - 65_535 such values.
        let span = UInt64(Int.max) - UInt64(reservedRange.upperBound) + 1
        return reservedRange.upperBound + Int(hash % span)
    }

    /// A built-in layer type; `id` must be in ``reservedRange``.
    init(builtIn id: Int, name: String, category: LayerCategory) {
        assert(LayerType.reservedRange.contains(id) && id <= LayerType.highestBuiltInID)
        self.init(unchecked: id, name: name, category: category)
    }

    @inline(__always)
    init(unchecked id: Int, name: String, category: LayerCategory) {
        self.id = id
        self.name = name
        self.category = category
    }

    public static func == (lhs: LayerType, rhs: LayerType) -> Bool {
        lhs.id == rhs.id
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    public var description: String { name }
}

extension LayerType {
    /// Opaque, undecoded bytes — the terminal catch-all layer.
    public static let payload = LayerType(builtIn: 0, name: "Payload", category: .payload)

    /// Bytes that could not be decoded because a decoder threw.
    public static let decodeFailure = LayerType(builtIn: 1, name: "DecodeFailure", category: .failure)

    // Protocol layer types (Ethernet, IPv4, TCP, …) are in
    // Protocols/ProtocolTypes.swift (and LayerType.tls in Protocols/Security/TLS.swift), ids 2
    // through `highestBuiltInID`. Add new built-ins to `allBuiltIn` too.
}
