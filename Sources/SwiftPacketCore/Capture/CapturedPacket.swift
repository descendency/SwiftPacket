import Foundation

/// A raw captured packet: the on-wire bytes together with capture metadata and
/// the link-layer type needed to begin decoding in Phase 2.
///
/// The bytes are always a fresh, owned copy taken out of libpcap's reused
/// receive buffer, so a `CapturedPacket` is safe to store, send across
/// isolation domains, and outlive the capture loop.
public struct CapturedPacket: Sendable, Equatable {
    /// The captured packet bytes.
    public let data: Data

    /// Capture metadata (timestamp and lengths).
    public let info: CaptureInfo

    /// The link-layer type of ``data``.
    public let linkType: LinkType

    public init(data: Data, info: CaptureInfo, linkType: LinkType) {
        self.data = data
        self.info = info
        self.linkType = linkType
    }
}

/// A non-escaping, non-copyable zero-copy view over a capture backend's
/// receive buffer (libpcap's packet buffer, a Linux `TPACKET_V3` ring slot,
/// or the bytes of a memory-mapped capture file).
///
/// ## Lifetime contract
///
/// The underlying memory is valid **only** for the dynamic extent of the
/// callback that lends this view, for the one packet it is lent for: the
/// `body` of ``PacketSource/forEachBorrowedPacket(maxCount:state:_:)``,
/// ``CaptureFileReader/forEachBorrowedPacket(maxCount:_:)``, or the
/// deprecated `withNextBorrowedPacket(_:)`. The source reuses or releases the
/// memory once `body` returns (libpcap overwrites its buffer on the next read,
/// the ring slot goes back to the kernel, and ``CaptureFileReader/close()``
/// unmaps the file). Callers must not retain pointers or `Data` derived from
/// this view (including the slices a `DecodedStack` holds after
/// `StackDecoder.decode(_:into:)`) after the callback returns; call
/// ``copyData()`` or ``toCapturedPacket()``, or feed a reassembly engine with
/// `.borrowed` ownership (it copies what it keeps), if the bytes must
/// outlive the callback.
public struct BorrowedPacketView: ~Copyable {
    private let buffer: UnsafeBufferPointer<UInt8>
    /// The same bytes as `Data`, when the lender already holds them that way
    /// (``CaptureFileReader``): decoders then slice it instead of wrapping the
    /// pointer in a fresh no-copy `Data`, which costs an allocation.
    private let backing: Data?

    /// Capture metadata (timestamp, lengths, and optional pcapng attributes).
    public let info: CaptureInfo

    /// The link-layer type of the packet bytes.
    public let linkType: LinkType

    /// Creates a borrowed view over an unsafe byte buffer whose lifetime
    /// strictly encloses the use of this value.
    public init(buffer: UnsafeBufferPointer<UInt8>, info: CaptureInfo, linkType: LinkType) {
        self.buffer = buffer
        self.backing = nil
        self.info = info
        self.linkType = linkType
    }

    /// A view whose bytes are also available as `backing` (a `Data` covering
    /// exactly `buffer`).
    init(buffer: UnsafeBufferPointer<UInt8>, backing: Data, info: CaptureInfo, linkType: LinkType) {
        self.buffer = buffer
        self.backing = backing
        self.info = info
        self.linkType = linkType
    }

    /// Number of captured bytes available in the view.
    public var count: Int { buffer.count }

    /// Whether the view contains zero bytes.
    public var isEmpty: Bool { buffer.isEmpty }

    /// Exposes the raw packet bytes without copying.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(buffer))
    }

    /// Copies the borrowed bytes into an owned `Data`.
    public func copyData() -> Data {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return Data() }
        return Data(bytes: base, count: buffer.count)
    }

    /// Materializes an owned ``CapturedPacket`` copy that may outlive the callback.
    public func toCapturedPacket() -> CapturedPacket {
        CapturedPacket(data: copyData(), info: info, linkType: linkType)
    }

    /// Temporarily bridges the borrowed buffer into a zero-copy `Data` slice
    /// for decoders. The `Data` MUST NOT escape `body`.
    func withNoCopyData<R>(_ body: (Data) throws -> R) rethrows -> R {
        if let backing { return try body(backing) }
        guard let base = buffer.baseAddress, buffer.count > 0 else {
            return try body(Data())
        }
        let mutableBase = UnsafeMutableRawPointer(mutating: base)
        let data = Data(bytesNoCopy: mutableBase, count: buffer.count, deallocator: .none)
        return try body(data)
    }
}
