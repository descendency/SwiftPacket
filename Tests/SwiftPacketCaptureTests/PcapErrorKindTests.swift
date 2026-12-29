import Cpcap
import Foundation
import Testing

@testable import SwiftPacketCapture
import SwiftPacketCore
import SwiftPacketTestSupport

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// Every `PcapError.Kind` reachable without capture privileges, plus the
/// status-code and errno mappings (opening a real interface needs root, so
/// those kinds are tested through the mapping functions).
@Suite("PcapError kinds")
struct PcapErrorKindTests {
    static func kind(of body: () throws -> Void) -> PcapError.Kind? {
        do {
            try body()
            return nil
        } catch let error as PcapError {
            return error.kind
        } catch {
            return nil
        }
    }

    static func writeCapture() throws -> URL {
        let url = TestFiles.temporaryURL("pcap")
        let packet = BPFFilterTests.goldenPacket()
        try CaptureFileWriter.encode(packets: [packet, packet], linkType: .ethernet, format: .pcap)
            .write(to: url)
        return url
    }

    // MARK: - Status-code and errno mapping

    @Test("libpcap status codes map to kinds")
    func statusMapping() {
        let expected: [(Int32, PcapError.Kind)] = [
            (PCAP_ERROR, .other),
            (PCAP_ERROR_NOT_ACTIVATED, .notActivated),
            (PCAP_ERROR_ACTIVATED, .alreadyActivated),
            (PCAP_ERROR_NO_SUCH_DEVICE, .noSuchDevice),
            (PCAP_ERROR_RFMON_NOTSUP, .monitorModeUnsupported),
            (PCAP_ERROR_NOT_RFMON, .unsupportedOperation),
            (PCAP_ERROR_PERM_DENIED, .permissionDenied),
            (PCAP_ERROR_IFACE_NOT_UP, .interfaceNotUp),
            (PCAP_ERROR_CANTSET_TSTAMP_TYPE, .timestampTypeUnsupported),
            (PCAP_ERROR_PROMISC_PERM_DENIED, .promiscuousPermissionDenied),
            (PCAP_ERROR_TSTAMP_PRECISION_NOTSUP, .timestampPrecisionUnsupported),
            (-13, .unsupportedOperation),  // PCAP_ERROR_CAPTURE_NOTSUP
            (-999, .other),
        ]
        for (status, kind) in expected {
            #expect(PcapError.Kind(pcapStatus: status) == kind, "status \(status)")
        }
    }

    @Test("errno values (AF_PACKET) map to kinds")
    func errnoMapping() {
        let expected: [(Int32, PcapError.Kind)] = [
            (EPERM, .permissionDenied), (EACCES, .permissionDenied),
            (ENODEV, .noSuchDevice), (ENXIO, .noSuchDevice),
            (ENETDOWN, .interfaceNotUp), (EBADF, .handleClosed),
            (ENOTSUP, .unsupportedOperation), (EOPNOTSUPP, .unsupportedOperation),
            (EIO, .io), (ENOBUFS, .io), (EINVAL, .other),
        ]
        for (value, kind) in expected {
            #expect(PcapError.Kind(errno: value) == kind, "errno \(value)")
        }
    }

    @Test("the 0.3 initializer infers the kind; equality ignores the message")
    func legacyInitAndEquality() {
        let legacy = PcapError(message: "denied", code: PCAP_ERROR_PERM_DENIED)
        #expect(legacy.kind == .permissionDenied)
        #expect(legacy.message == "denied")
        #expect(PcapError(message: "no code").kind == .other)
        #expect(legacy == PcapError(kind: .permissionDenied, message: "other text", code: PCAP_ERROR_PERM_DENIED))
        #expect(legacy != PcapError(kind: .permissionDenied, message: "denied"))
        #expect(legacy.description.contains("permissionDenied"))
        #expect(legacy.description.contains("denied"))
        #expect(Set([legacy, PcapError(message: "x", code: PCAP_ERROR_PERM_DENIED)]).count == 1)
    }

    // MARK: - Reached through the API

    @Test("opening files: not found, unreadable, not a capture")
    func fileKinds() throws {
        #expect(Self.kind { _ = try PcapFileReader(path: "/nonexistent/\(UUID().uuidString).pcap") } == .fileNotFound)
        #expect(Self.kind { _ = try PcapFileReader(url: FileManager.default.temporaryDirectory) } == .fileUnreadable)

        let garbage = TestFiles.temporaryURL("pcap")
        defer { try? FileManager.default.removeItem(at: garbage) }
        try Data(repeating: 0x5A, count: 64).write(to: garbage)
        #expect(Self.kind { _ = try PcapFileReader(url: garbage) } == .invalidFileFormat)
    }

    @Test("bad filter expressions are filterCompileFailed everywhere")
    func filterCompile() throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(Self.kind { _ = try BPFProgram("this is not valid bpf ))(", linkType: .ethernet) } == .filterCompileFailed)
        #expect(Self.kind { _ = try MultiLinkBPFProgram("port nonsense", initialLinkType: .ethernet) } == .filterCompileFailed)
        let reader = try PcapFileReader(url: url)
        #expect(Self.kind { try reader.setFilter("tcp and and") } == .filterCompileFailed)
        // A good filter still installs afterwards.
        try reader.setFilter("udp")
    }

    @Test("operations on a closed source are handleClosed")
    func closedHandle() throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try PcapFileReader(url: url)
        reader.close()
        #expect(Self.kind { try reader.setFilter("udp") } == .handleClosed)
    }

    @Test("statistics and injection on a savefile are unsupportedOperation")
    func savefileUnsupported() throws {
        let url = try Self.writeCapture()
        defer { try? FileManager.default.removeItem(at: url) }
        let (opened, _) = withPcapErrorBuffer { errbuf in
            url.path.withCString { pcap_open_offline($0, errbuf) }
        }
        let engine = PcapEngine(handle: try #require(opened), isLive: false)
        #expect(Self.kind { _ = try engine.statistics() } == .unsupportedOperation)
        #expect(Self.kind { _ = try engine.inject(Data([1, 2, 3])) } == .unsupportedOperation)
        engine.close()
        #expect(Self.kind { _ = try engine.statistics() } == .handleClosed)
    }

    @Test("activation preserves libpcap status and only specializes generic BPF denials on Darwin")
    func activationStatus() throws {
        let handle = try #require(pcap_open_dead(DLT_EN10MB, 65535))
        defer { pcap_close(handle) }
        for value in [EPERM, EACCES] {
            let denied = activationError(status: PCAP_ERROR, handle: handle, activationErrno: value)
            #if canImport(Darwin)
                #expect(denied.kind == .permissionDenied)
            #else
                #expect(denied.kind == .other)
            #endif
            #expect(denied.code == PCAP_ERROR)
            #expect(!denied.message.isEmpty)
            let specific = activationError(status: PCAP_ERROR_NO_SUCH_DEVICE, handle: handle, activationErrno: value)
            #expect(specific.kind == .noSuchDevice)
            #expect(specific.code == PCAP_ERROR_NO_SUCH_DEVICE)
        }
        for value: Int32 in [0, EIO] {
            #expect(activationError(status: PCAP_ERROR, handle: handle, activationErrno: value).kind == .other)
        }
    }

    @Test("a nonexistent interface reports libpcap's kind, not a string")
    func nonexistentInterface() {
        // Without root, macOS's libpcap fails opening a BPF device before it
        // looks at the name (permissionDenied); with access to /dev/bpf* it
        // reports noSuchDevice. Either way the kind is specific.
        let kind = Self.kind { _ = try LiveCapture(interface: "spmissing999") }
        #expect(kind == .noSuchDevice || kind == .permissionDenied, "got \(String(describing: kind))")
    }

    @Test("invalid configurations throw before reaching libpcap")
    func invalidConfiguration() {
        let invalid: [CaptureConfig] = [
            CaptureConfig(snapshotLength: -1),
            CaptureConfig(snapshotLength: 0),
            CaptureConfig(timeoutMilliseconds: -5),
            CaptureConfig(bufferSize: 0),
        ]
        for config in invalid {
            #expect(Self.kind { try config.validate() } == .invalidConfiguration)
            // An interface that does not exist: had validation not run first,
            // libpcap would report a different kind.
            #expect(
                Self.kind { _ = try LiveCapture(interface: "spmissing999", config: config) }
                    == .invalidConfiguration)
        }
        #expect(Self.kind { try CaptureConfig.default.validate() } == nil)
        #expect(Self.kind { try CaptureConfig.AFPacketOptions(blockSize: 0).validate() } == .invalidConfiguration)
        #expect(Self.kind { try CaptureConfig.AFPacketOptions(blockCount: 0).validate() } == .invalidConfiguration)
        #expect(Self.kind { try CaptureConfig.AFPacketOptions().validate() } == nil)
    }

    @Test("typed timestamp sources and grouped AF_PACKET options")
    func typedConfig() {
        var config = CaptureConfig(timestampSource: .adapter, afPacket: .init(blockSize: 4096, blockCount: 8))
        #expect(config.timestampSource?.rawValue == PCAP_TSTAMP_ADAPTER)
        #expect(CaptureTimestampType.host.rawValue == PCAP_TSTAMP_HOST)
        #expect(CaptureTimestampType.hostLowPrecision.rawValue == PCAP_TSTAMP_HOST_LOWPREC)
        #expect(CaptureTimestampType.hostHighPrecision.rawValue == PCAP_TSTAMP_HOST_HIPREC)
        #expect(CaptureTimestampType.adapterUnsynced.rawValue == PCAP_TSTAMP_ADAPTER_UNSYNCED)
        // PCAP_TSTAMP_HOST_HIPREC_UNSYNCED is missing from older libpcap headers.
        #expect(CaptureTimestampType.hostHighPrecisionUnsynced.rawValue == 5)
        #expect(config.afPacket == CaptureConfig.AFPacketOptions(blockSize: 4096, blockCount: 8))
        config.timestampSource = CaptureTimestampType(rawValue: 42)
        #expect(config.timestampSource?.rawValue == 42)
        #expect(CaptureConfig.default.afPacket == CaptureConfig.AFPacketOptions(blockSize: 1 << 20, blockCount: 32))
    }

    @Test("the deprecated 0.3 spellings still work")
    @available(*, deprecated, message: "exercises deprecated API")
    func deprecatedConfigSpellings() {
        var config = CaptureConfig(snapshotLength: 100, timestampType: PCAP_TSTAMP_ADAPTER, ringBlockSize: 8192)
        #expect(config.timestampSource == .adapter)
        #expect(config.timestampType == PCAP_TSTAMP_ADAPTER)
        #expect(config.ringBlockSize == 8192)
        #expect(config.ringBlockCount == 32)
        config.ringBlockCount = 4
        config.timestampType = nil
        #expect(config.afPacket.blockCount == 4)
        #expect(config.timestampSource == nil)
        #expect(CaptureConfig(ringBlockSize: 4096).afPacket.blockSize == 4096)
        #expect(CaptureConfig(ringBlockCount: 3).afPacket.blockCount == 3)
    }
}
