import Cpcap
import Foundation
import SwiftPacketCore

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// An error from a libpcap or `AF_PACKET` capture source, BPF compilation, or
/// libpcap file I/O.
///
/// ``kind`` says what went wrong in a form code can switch on; ``message``
/// keeps libpcap's (or the OS's) own text for people, and ``code`` the raw
/// libpcap status or, for `AF_PACKET`, the negated `errno`.
///
/// ```swift
/// do {
///     let capture = try LiveCapture(interface: "en0")
/// } catch let error as PcapError where error.kind == .permissionDenied {
///     print("run with capture privileges")
/// }
/// ```
///
/// Two errors are equal when their ``kind`` and ``code`` are; the message is
/// not compared.
public struct PcapError: Error, CustomStringConvertible, Sendable, Hashable {
    /// What went wrong, independent of the message text.
    ///
    /// New cases may be added in future releases as more failures are told
    /// apart: include a `default:` (or handle ``other``) when switching over
    /// this type.
    public enum Kind: Sendable, Hashable, CustomStringConvertible {
        /// No permission to open the device or socket (`PCAP_ERROR_PERM_DENIED`,
        /// `EPERM` / `EACCES`): capture needs root, `CAP_NET_RAW`, or access to
        /// `/dev/bpf*`.
        case permissionDenied
        /// No permission to enable promiscuous mode
        /// (`PCAP_ERROR_PROMISC_PERM_DENIED`).
        case promiscuousPermissionDenied
        /// The named interface does not exist (`PCAP_ERROR_NO_SUCH_DEVICE`,
        /// `ENODEV` / `ENXIO`).
        case noSuchDevice
        /// The interface exists but is down (`PCAP_ERROR_IFACE_NOT_UP`,
        /// `ENETDOWN`).
        case interfaceNotUp
        /// The device cannot do 802.11 monitor mode (`PCAP_ERROR_RFMON_NOTSUP`).
        case monitorModeUnsupported
        /// The requested timestamp type cannot be set
        /// (`PCAP_ERROR_CANTSET_TSTAMP_TYPE`).
        case timestampTypeUnsupported
        /// The requested timestamp precision is unsupported
        /// (`PCAP_ERROR_TSTAMP_PRECISION_NOTSUP`).
        case timestampPrecisionUnsupported
        /// The operation needs a handle that has not been activated yet
        /// (`PCAP_ERROR_NOT_ACTIVATED`).
        case notActivated
        /// The operation cannot be performed on an activated handle
        /// (`PCAP_ERROR_ACTIVATED`).
        case alreadyActivated
        /// A filter expression did not compile (`pcap_compile`).
        case filterCompileFailed
        /// A compiled filter could not be installed (`pcap_setfilter`,
        /// `SO_ATTACH_FILTER`).
        case filterInstallFailed
        /// The source was closed with `close()`.
        case handleClosed
        /// The source or platform does not support the operation: statistics
        /// or injection on a savefile, setting a direction or link type the
        /// interface rejects, an operation only valid in monitor mode
        /// (`PCAP_ERROR_NOT_RFMON`), capture on a device that cannot capture.
        case unsupportedOperation
        /// The capture file does not exist.
        case fileNotFound
        /// The capture file exists but cannot be read (permissions, a
        /// directory).
        case fileUnreadable
        /// The file is not a capture libpcap can read, or its header is
        /// damaged.
        case invalidFileFormat
        /// A read, write, or injection failed at the I/O level.
        case io
        /// A ``CaptureConfig`` value is out of range; nothing was passed to
        /// the system.
        case invalidConfiguration
        /// Anything not covered above (`PCAP_ERROR` without more detail, an
        /// unrecognized status or `errno`). Check ``PcapError/message``.
        case other

        /// Classifies a negative libpcap status code (`PCAP_ERROR_*`).
        /// Codes without a more specific kind, including `PCAP_ERROR` (-1),
        /// are ``other``.
        public init(pcapStatus status: Int32) {
            switch status {
            case PCAP_ERROR_NOT_ACTIVATED: self = .notActivated
            case PCAP_ERROR_ACTIVATED: self = .alreadyActivated
            case PCAP_ERROR_NO_SUCH_DEVICE: self = .noSuchDevice
            case PCAP_ERROR_RFMON_NOTSUP: self = .monitorModeUnsupported
            case PCAP_ERROR_NOT_RFMON: self = .unsupportedOperation
            case PCAP_ERROR_PERM_DENIED: self = .permissionDenied
            case PCAP_ERROR_IFACE_NOT_UP: self = .interfaceNotUp
            case PCAP_ERROR_CANTSET_TSTAMP_TYPE: self = .timestampTypeUnsupported
            case PCAP_ERROR_PROMISC_PERM_DENIED: self = .promiscuousPermissionDenied
            case PCAP_ERROR_TSTAMP_PRECISION_NOTSUP: self = .timestampPrecisionUnsupported
            // PCAP_ERROR_CAPTURE_NOTSUP (libpcap 1.10+; not in every SDK's header).
            case -13: self = .unsupportedOperation
            default: self = .other
            }
        }

        /// Classifies a POSIX `errno` value, as reported by the `AF_PACKET`
        /// backend. Values without a more specific kind are ``other``.
        public init(errno value: Int32) {
            switch value {
            case EPERM, EACCES: self = .permissionDenied
            case ENODEV, ENXIO: self = .noSuchDevice
            case ENETDOWN: self = .interfaceNotUp
            case EBADF: self = .handleClosed
            case ENOENT: self = .fileNotFound
            case ENOTSUP, EOPNOTSUPP, EAFNOSUPPORT, EPROTONOSUPPORT: self = .unsupportedOperation
            case EIO, ENOBUFS, ENOMEM, EMSGSIZE, ENETUNREACH, EHOSTUNREACH: self = .io
            default: self = .other
            }
        }

        public var description: String {
            switch self {
            case .permissionDenied: return "permissionDenied"
            case .promiscuousPermissionDenied: return "promiscuousPermissionDenied"
            case .noSuchDevice: return "noSuchDevice"
            case .interfaceNotUp: return "interfaceNotUp"
            case .monitorModeUnsupported: return "monitorModeUnsupported"
            case .timestampTypeUnsupported: return "timestampTypeUnsupported"
            case .timestampPrecisionUnsupported: return "timestampPrecisionUnsupported"
            case .notActivated: return "notActivated"
            case .alreadyActivated: return "alreadyActivated"
            case .filterCompileFailed: return "filterCompileFailed"
            case .filterInstallFailed: return "filterInstallFailed"
            case .handleClosed: return "handleClosed"
            case .unsupportedOperation: return "unsupportedOperation"
            case .fileNotFound: return "fileNotFound"
            case .fileUnreadable: return "fileUnreadable"
            case .invalidFileFormat: return "invalidFileFormat"
            case .io: return "io"
            case .invalidConfiguration: return "invalidConfiguration"
            case .other: return "other"
            }
        }
    }

    /// What went wrong.
    public let kind: Kind

    /// A human-readable message, usually libpcap's own error text.
    public let message: String

    /// The libpcap status code, or for `AF_PACKET` the negated `errno`, when
    /// one is available.
    public let code: Int32?

    /// Creates an error of the given kind.
    public init(kind: Kind, message: String, code: Int32? = nil) {
        self.kind = kind
        self.message = message
        self.code = code
    }

    /// Creates an error whose kind is inferred from `code` read as a libpcap
    /// status (``Kind/init(pcapStatus:)``), or ``Kind/other`` without one.
    public init(message: String, code: Int32? = nil) {
        self.init(kind: code.map(Kind.init(pcapStatus:)) ?? .other, message: message, code: code)
    }

    public var description: String {
        if let code {
            return "PcapError.\(kind)(\(code)): \(message)"
        }
        return "PcapError.\(kind): \(message)"
    }

    /// Equal when ``kind`` and ``code`` are equal; ``message`` is ignored.
    public static func == (lhs: PcapError, rhs: PcapError) -> Bool {
        lhs.kind == rhs.kind && lhs.code == rhs.code
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(kind)
        hasher.combine(code)
    }
}

extension PcapError {
    /// Builds an error from a libpcap status code via `pcap_statustostr`.
    static func status(_ code: Int32) -> PcapError {
        let text = pcap_statustostr(code).map { String(cString: $0) } ?? "unknown libpcap error"
        return PcapError(message: text, code: code)
    }

    /// An error for a failed libpcap call on `handle`: the kind comes from
    /// `status` when libpcap reported a specific one, else `fallback` (what
    /// the call site knows it was doing); the message is `pcap_geterr`.
    static func libpcap(
        _ handle: OpaquePointer, status: Int32, fallback: Kind, prefix: String = "",
        otherwise text: String
    ) -> PcapError {
        let detail = pcap_geterr(handle).map { String(cString: $0) } ?? text
        let specific = Kind(pcapStatus: status)
        return PcapError(
            kind: specific == .other ? fallback : specific, message: prefix + detail, code: status)
    }

    /// The error for an operation on a closed source.
    static let handleClosed = PcapError(kind: .handleClosed, message: "capture handle is closed")

    /// An error for a capture file libpcap could not open: the kind says
    /// whether the file is missing, unreadable, or not a capture.
    static func openFailure(path: String, message: String) -> PcapError {
        let kind: Kind
        let manager = FileManager.default
        var isDirectory: ObjCBool = false
        if !manager.fileExists(atPath: path, isDirectory: &isDirectory) {
            kind = .fileNotFound
        } else if isDirectory.boolValue || !manager.isReadableFile(atPath: path) {
            kind = .fileUnreadable
        } else {
            kind = .invalidFileFormat
        }
        return PcapError(kind: kind, message: message.isEmpty ? "pcap_open_offline failed" : message)
    }
}

/// Serializes all `pcap_compile` calls across the process. libpcap's filter
/// compiler uses non-reentrant global parser state on macOS and older libpcap
/// builds, so concurrent `BPFProgram` / `setFilter` calls must not overlap.
enum PcapCompileLock {
    private static let lock = NSLock()

    static func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}

/// Runs `body` with a zero-initialized libpcap error buffer and returns both the
/// closure's result and the buffer's contents as a `String`.
///
/// Many libpcap entry points report failure detail by writing into a
/// caller-provided `char errbuf[PCAP_ERRBUF_SIZE]`; this centralizes that
/// allocation so call sites stay readable.
func withPcapErrorBuffer<T>(_ body: (UnsafeMutablePointer<CChar>) -> T) -> (result: T, message: String) {
    let size = Int(PCAP_ERRBUF_SIZE)
    let buffer = UnsafeMutablePointer<CChar>.allocate(capacity: size)
    defer { buffer.deallocate() }
    buffer.initialize(repeating: 0, count: size)
    let result = body(buffer)
    return (result, String(cString: buffer))
}
