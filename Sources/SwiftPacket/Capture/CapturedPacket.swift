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
/// receive buffer (e.g. libpcap's packet buffer or a Linux `TPACKET_V3` ring
/// slot).
///
/// ## Lifetime contract
///
/// The underlying memory is valid **only** for the dynamic extent of the
/// callback that lends this view (such as ``LiveCapture/withNextBorrowedPacket(_:)``
/// or ``PcapFileReader/withNextBorrowedPacket(_:)``). Callers must not retain
/// pointers or no-copy `Data` slices derived from this view after the callback
/// returns; call ``copyData()`` or ``toCapturedPacket()`` if the bytes must
/// outlive the callback.
public struct BorrowedPacketView: ~Copyable {
    private let buffer: UnsafeBufferPointer<UInt8>

    /// Capture metadata (timestamp, lengths, and optional pcapng attributes).
    public let info: CaptureInfo

    /// The link-layer type of the packet bytes.
    public let linkType: LinkType

    /// Creates a borrowed view over an unsafe byte buffer whose lifetime
    /// strictly encloses the use of this value.
    public init(buffer: UnsafeBufferPointer<UInt8>, info: CaptureInfo, linkType: LinkType) {
        self.buffer = buffer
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
        guard let base = buffer.baseAddress, buffer.count > 0 else {
            return try body(Data())
        }
        let mutableBase = UnsafeMutableRawPointer(mutating: base)
        let data = Data(bytesNoCopy: mutableBase, count: buffer.count, deallocator: .none)
        return try body(data)
    }
}
