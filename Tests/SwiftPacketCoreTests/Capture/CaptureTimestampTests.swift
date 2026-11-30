import Foundation
import Testing

import SwiftPacketCore
import SwiftPacketTestSupport

/// Integer-nanosecond capture timestamps: `Date` conversion rounding, and
/// exact write→read round trips through the pure-Swift pcap / pcapng code.
@Suite("Capture timestamps (integer nanoseconds)")
struct CaptureTimestampTests {
    static let frame = Data((0..<60).map { UInt8($0) })
    /// Seconds from 1970 to `Date`'s 2001 reference date, in nanoseconds.
    static let referenceOffset: Int64 = 978_307_200_000_000_000

    static func packet(_ nanoseconds: Int64) -> CapturedPacket {
        CapturedPacket(
            data: frame,
            info: CaptureInfo(
                timestampNanoseconds: nanoseconds, captureLength: frame.count,
                originalLength: frame.count),
            linkType: .ethernet)
    }

    // MARK: - Date <-> nanoseconds

    @Test("Date to nanoseconds rounds to nearest, halfway up")
    func dateToNanosecondsRounding() {
        #expect(CaptureInfo.nanoseconds(from: Date(timeIntervalSince1970: 0)) == 0)
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: 0))
                == Self.referenceOffset)
        // 0.7 ns rounds up to 1 (truncation would give 0); 0.3 ns rounds down.
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: 7e-10))
                == Self.referenceOffset + 1)
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: 3e-10))
                == Self.referenceOffset)
        // 1/1024 s = 976_562.5 ns exactly: halfway rounds up, to the later time,
        // on both sides of the reference date.
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: 1.0 / 1024))
                == Self.referenceOffset + 976_563)
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: -1.0 / 1024))
                == Self.referenceOffset - 976_562)
        // Before 1970.
        #expect(CaptureInfo.nanoseconds(from: Date(timeIntervalSince1970: -1.5)) == -1_500_000_000)
        // 0.1 + 0.2 is 0.30000000000000004: still 300 ms to the nanosecond.
        #expect(
            CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: 0.1 + 0.2))
                == Self.referenceOffset + 300_000_000)
        // Outside Int64's 1677…2262 span: saturate.
        #expect(CaptureInfo.nanoseconds(from: .distantFuture) == .max)
        #expect(CaptureInfo.nanoseconds(from: .distantPast) == .min)
        #expect(CaptureInfo.nanoseconds(from: Date(timeIntervalSinceReferenceDate: .nan)) == 0)
    }

    @Test("Nanoseconds to Date gives the nearest Date")
    func nanosecondsToDate() {
        #expect(CaptureInfo.date(fromNanoseconds: 0) == Date(timeIntervalSince1970: 0))
        #expect(
            CaptureInfo.date(fromNanoseconds: Self.referenceOffset + 500_000_000)
                == Date(timeIntervalSinceReferenceDate: 0.5))
        #expect(
            CaptureInfo.date(fromNanoseconds: -1_500_000_000) == Date(timeIntervalSince1970: -1.5))
        // A value a Double cannot hold: the result is within half a Date ulp.
        let exact: Int64 = 1_700_000_000_123_456_789
        let date = CaptureInfo.date(fromNanoseconds: exact)
        let interval = date.timeIntervalSinceReferenceDate
        let errorSeconds = abs(
            (interval - Double((exact - Self.referenceOffset) / 1_000_000_000))
                - 0.123_456_789)
        #expect(errorSeconds <= interval.ulp / 2 + 1e-12)
        // Extremes convert without trapping.
        _ = CaptureInfo.date(fromNanoseconds: .max)
        _ = CaptureInfo.date(fromNanoseconds: .min)
    }

    @Test("A Date round-trips through CaptureInfo: exactly far from 2001, to the nanosecond near it")
    func dateRoundTripContract() {
        var rng = SplitMix64(seed: 0x7157_A3F1)
        for _ in 0..<20_000 {
            // Any Date from 1678 to 2261 at least 2^23 s (~97 days) from 2001.
            let magnitude = Double.random(in: 8_388_608...8_000_000_000, using: &rng)
            let interval = Bool.random(using: &rng) ? magnitude : -magnitude
            let date = Date(timeIntervalSinceReferenceDate: interval)
            let info = CaptureInfo(timestamp: date, captureLength: 1, originalLength: 1)
            #expect(info.timestamp == date)
        }
        // Near the reference date a Date is finer than 1 ns: exact to 1 ns.
        for interval in [0.1 + 0.2, 1e-10, -12_345.678_901_234, 4_000_000.000_000_000_7] {
            let date = Date(timeIntervalSinceReferenceDate: interval)
            let info = CaptureInfo(timestamp: date, captureLength: 1, originalLength: 1)
            // Half a nanosecond from rounding, plus half the Date's own ulp.
            #expect(
                abs(info.timestamp.timeIntervalSinceReferenceDate - interval)
                    <= 0.5e-9 + interval.ulp / 2 + 1e-15)
        }
    }

    @Test("CaptureInfo equality and hashing use the nanosecond value")
    func equalityOnNanoseconds() {
        let a = CaptureInfo(timestampNanoseconds: 1_700_000_000_000_000_001, captureLength: 1, originalLength: 1)
        let b = CaptureInfo(timestampNanoseconds: 1_700_000_000_000_000_002, captureLength: 1, originalLength: 1)
        // One nanosecond apart, but the same Date (a Date resolves ~120 ns here).
        #expect(a.timestamp == b.timestamp)
        #expect(a != b)
        #expect(Set([a, b, a]).count == 2)
        #expect(a.timestampNanoseconds == 1_700_000_000_000_000_001)
        #expect(
            CaptureInfo(timestamp: a.timestamp, captureLength: 1, originalLength: 1)
                .timestampNanoseconds == CaptureInfo.nanoseconds(from: a.timestamp))
    }

    // MARK: - Classic pcap

    static let microsecondValues: [Int64] = [
        0,
        1_000,
        999_999_000,
        1_700_000_000_000_001_000,  // the old Double path read this back as …000_000
        1_700_000_000_123_456_000,
        1_700_000_000_999_999_000,
        4_294_967_295_999_999_000,  // the last instant a u32 seconds field holds (2106)
    ]
    static let nanosecondValues: [Int64] = [
        0,
        1,
        999_999_999,
        1_700_000_000_000_000_001,
        1_700_000_000_123_456_789,
        1_700_000_000_999_999_999,
        4_294_967_295_999_999_999,
    ]

    func roundTrip(_ values: [Int64], format: CaptureFileFormat, precision: TimestampPrecision)
        throws -> [Int64]
    {
        let data = CaptureFileWriter.encode(
            packets: values.map(Self.packet), linkType: .ethernet, format: format,
            timestampPrecision: precision)
        return try CaptureFile.read(data).map(\.info.timestampNanoseconds)
    }

    @Test("Classic pcap round-trips exactly at microsecond and nanosecond precision")
    func classicRoundTrip() throws {
        #expect(try roundTrip(Self.microsecondValues, format: .pcap, precision: .microsecond)
            == Self.microsecondValues)
        #expect(try roundTrip(Self.nanosecondValues, format: .pcap, precision: .nanosecond)
            == Self.nanosecondValues)
    }

    @Test("pcapng round-trips exactly with if_tsresol 6 and 9")
    func pcapngWriterRoundTrip() throws {
        #expect(try roundTrip(Self.microsecondValues, format: .pcapng, precision: .microsecond)
            == Self.microsecondValues)
        #expect(try roundTrip(Self.nanosecondValues, format: .pcapng, precision: .nanosecond)
            == Self.nanosecondValues)
    }

    @Test("Writers truncate below their precision and clamp pre-1970 times to 0")
    func writerTruncationAndClamping() throws {
        for format in [CaptureFileFormat.pcap, .pcapng] {
            #expect(try roundTrip([1_700_000_000_123_456_999], format: format, precision: .microsecond)
                == [1_700_000_000_123_456_000])
            #expect(try roundTrip([-1, -1_500_000_000], format: format, precision: .nanosecond)
                == [0, 0])
        }
    }

    /// A classic pcap file with the given magic in either byte order.
    static func classicFile(nanosecond: Bool, bigEndian: Bool, records: [(UInt32, UInt32)]) -> Data {
        func u16(_ v: UInt16) -> [UInt8] {
            bigEndian ? [UInt8(v >> 8), UInt8(v & 0xFF)] : [UInt8(v & 0xFF), UInt8(v >> 8)]
        }
        func u32(_ v: UInt32) -> [UInt8] {
            let le = [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
            return bigEndian ? le.reversed() : le
        }
        var bytes = u32(nanosecond ? 0xA1B2_3C4D : 0xA1B2_C3D4)
        bytes += u16(2) + u16(4) + u32(0) + u32(0) + u32(65535) + u32(1)
        for (seconds, fraction) in records {
            bytes += u32(seconds) + u32(fraction) + u32(4) + u32(4) + [1, 2, 3, 4]
        }
        return Data(bytes)
    }

    @Test("Classic pcap reads both magics in both byte orders exactly")
    func classicMagicsAndByteOrders() throws {
        for bigEndian in [false, true] {
            let micro = Self.classicFile(
                nanosecond: false, bigEndian: bigEndian,
                records: [(1_700_000_000, 1), (4_294_967_295, 999_999), (0, 0)])
            #expect(try CaptureFile.read(micro).map(\.info.timestampNanoseconds)
                == [1_700_000_000_000_001_000, 4_294_967_295_999_999_000, 0])
            let nano = Self.classicFile(
                nanosecond: true, bigEndian: bigEndian,
                records: [(1_700_000_000, 1), (4_294_967_295, 999_999_999), (0, 0)])
            #expect(try CaptureFile.read(nano).map(\.info.timestampNanoseconds)
                == [1_700_000_000_000_000_001, 4_294_967_295_999_999_999, 0])
            // The streaming reader agrees.
            let reader = try CaptureFileReader(data: nano)
            #expect(reader.parsedPackets.map(\.info.timestampNanoseconds)
                == [1_700_000_000_000_000_001, 4_294_967_295_999_999_999, 0])
        }
    }

    // MARK: - pcapng resolutions

    static func u16LE(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
    static func u32LE(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
    }
    static func block(_ type: UInt32, _ body: [UInt8]) -> [UInt8] {
        let total = UInt32(12 + body.count)
        var bytes: [UInt8] = u32LE(type)
        bytes += u32LE(total)
        bytes += body
        bytes += u32LE(total)
        return bytes
    }

    /// The `if_tsresol` byte for a resolution of 2^-`exponent` seconds.
    static func binaryResolution(_ exponent: UInt8) -> UInt8 { 0x80 | exponent }

    /// A little-endian pcapng with one interface at `tsresol` (or no
    /// `if_tsresol` option when `nil`), one EPB per tick count, an ISB at
    /// `ticks[0]`, and a trailing Simple Packet Block.
    static func pcapng(tsresol: UInt8?, ticks: [UInt64]) -> Data {
        // Each block body is built with one append per field. Long `a + b + c`
        // chains of arrays are too slow for Swift 6.0 to type-check.
        func join(_ parts: [[UInt8]]) -> [UInt8] { parts.flatMap { $0 } }
        func high(_ tick: UInt64) -> [UInt8] { u32LE(UInt32(tick >> 32)) }
        func low(_ tick: UInt64) -> [UInt8] { u32LE(UInt32(tick & 0xFFFF_FFFF)) }
        let allOnes: [UInt8] = u32LE(0xFFFF_FFFF)

        // Section Header Block.
        let shb: [[UInt8]] = [u32LE(0x1A2B_3C4D), u16LE(1), u16LE(0), allOnes, allOnes]
        var bytes: [UInt8] = block(0x0A0D_0D0A, join(shb))

        // Interface Description Block, with if_tsresol when requested.
        var idb: [[UInt8]] = [u16LE(1), u16LE(0), u32LE(65535)]
        if let tsresol {
            idb.append(u16LE(9))
            idb.append(u16LE(1))
            idb.append([tsresol, 0, 0, 0])
        }
        idb.append(u16LE(0))
        idb.append(u16LE(0))
        bytes += block(0x0000_0001, join(idb))

        // One Enhanced Packet Block per tick count.
        for tick in ticks {
            let payload: [UInt8] = [9, 9, 9, 9]
            let epb: [[UInt8]] = [u32LE(0), high(tick), low(tick), u32LE(4), u32LE(4), payload]
            bytes += block(0x0000_0006, join(epb))
        }

        // Interface Statistics Block at ticks[0].
        let isb: [[UInt8]] = [u32LE(0), high(ticks[0]), low(ticks[0]), u16LE(0), u16LE(0)]
        bytes += block(0x0000_0005, join(isb))

        // Simple Packet Block (no timestamp).
        let spbPayload: [UInt8] = [7, 7, 7, 7]
        let spb: [[UInt8]] = [u32LE(4), spbPayload]
        bytes += block(0x0000_0003, join(spb))
        return Data(bytes)
    }

    func readTimes(tsresol: UInt8?, ticks: [UInt64]) throws -> [Int64] {
        let packets = try CaptureFile.read(Self.pcapng(tsresol: tsresol, ticks: ticks))
        // The last packet is the Simple Packet Block, which has no timestamp.
        #expect(packets.last?.info.timestampNanoseconds == 0)
        return packets.dropLast().map(\.info.timestampNanoseconds)
    }

    @Test("pcapng decimal resolutions convert exactly, finer-than-ns rounds to nearest")
    func pcapngDecimalResolutions() throws {
        // Default (no if_tsresol) is microseconds.
        #expect(try readTimes(tsresol: nil, ticks: [1_700_000_000_000_001]) == [1_700_000_000_000_001_000])
        #expect(try readTimes(tsresol: 6, ticks: [1_700_000_000_999_999]) == [1_700_000_000_999_999_000])
        #expect(try readTimes(tsresol: 9, ticks: [1_700_000_000_999_999_999, 0, 1])
            == [1_700_000_000_999_999_999, 0, 1])
        #expect(try readTimes(tsresol: 3, ticks: [1_700_000_000_123]) == [1_700_000_000_123_000_000])
        #expect(try readTimes(tsresol: 0, ticks: [1_700_000_000]) == [1_700_000_000_000_000_000])
        // Picoseconds: 1_234_567_890_123.5 ns rounds up; .4 rounds down.
        #expect(try readTimes(tsresol: 12, ticks: [1_234_567_890_123_500, 1_234_567_890_123_499])
            == [1_234_567_890_124, 1_234_567_890_123])
        // 10^-19 s ticks: 1.7e19 ticks = 1.7 s.
        #expect(try readTimes(tsresol: 19, ticks: [17_000_000_000_000_000_000]) == [1_700_000_000])
        // Absurdly fine (10^-40 s): every 64-bit count is under a nanosecond.
        #expect(try readTimes(tsresol: 40, ticks: [.max]) == [0])
        // Coarse resolution past 2262 saturates rather than overflowing.
        #expect(try readTimes(tsresol: 0, ticks: [.max]) == [.max])
    }

    @Test("pcapng binary resolutions: exact where they divide, rounded otherwise")
    func pcapngBinaryResolutions() throws {
        // 2^-3 s = 125 ms: exact. (Typed locals: some compilers infer `Int` for
        // operator expressions written inline in `#expect`.)
        let eighths: UInt64 = 1_700_000_000 * 8 + 7
        #expect(try readTimes(tsresol: Self.binaryResolution(3), ticks: [eighths])
            == [1_700_000_000_875_000_000])
        // 2^-20 s ≈ 953.674 ns per tick.
        let base: UInt64 = 1_700_000_000 << 20
        #expect(try readTimes(tsresol: Self.binaryResolution(20), ticks: [base, base + 1, base + 3, base + 524_288])
            == [
                1_700_000_000_000_000_000,
                1_700_000_000_000_000_954,  // 953.67 rounds up
                1_700_000_000_000_002_861,  // 2861.02 rounds down
                1_700_000_000_500_000_000,
            ])
        // 2^-30 s, finer than a nanosecond (~0.93 ns per tick).
        let fine: UInt64 = 1_700_000_000 << 30
        #expect(try readTimes(tsresol: Self.binaryResolution(30), ticks: [fine, fine + 1, fine + 1_073_741_823])
            == [1_700_000_000_000_000_000, 1_700_000_000_000_000_001, 1_700_000_000_999_999_999])
        // 2^-64 s: a 64-bit count is under one second.
        let topBit: UInt64 = 1 << 63
        #expect(try readTimes(tsresol: Self.binaryResolution(64), ticks: [topBit]) == [500_000_000])
    }

    @Test("pcapng Interface Statistics timestamps are exact nanoseconds")
    func pcapngStatisticsTimestamp() throws {
        let metadata = try CaptureFile.readPcapNGFullMetadata(
            Self.pcapng(tsresol: 9, ticks: [1_700_000_000_123_456_789]))
        let stats = try #require(metadata.interfaceStatistics.first)
        #expect(stats.timestampNanoseconds == 1_700_000_000_123_456_789)
        #expect(stats.timestamp == CaptureInfo.date(fromNanoseconds: 1_700_000_000_123_456_789))
        #expect(metadata.interfaceDescriptions.first?.timestampResolutionSeconds == 1e-9)

        // Written by CaptureFileWriter at nanosecond precision.
        let url = TestFiles.temporaryURL("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(
            url: url, linkType: .ethernet, format: .pcapng, timestampPrecision: .nanosecond)
        let date = Date(timeIntervalSince1970: 1_700_000_000.25)
        try writer.writeStatistics(received: 1, dropped: 0, timestamp: date)
        writer.close()
        let written = try CaptureFile.readPcapNGFullMetadata(Data(contentsOf: url))
        #expect(written.interfaceStatistics.first?.timestampNanoseconds == 1_700_000_000_250_000_000)
    }

    @Test("Streaming CaptureFileReader matches for pcapng")
    func streamingReaderPcapNG() async throws {
        let binaryTick: UInt64 = (1_700_000_000 << 20) + 1
        let data = Self.pcapng(tsresol: Self.binaryResolution(20), ticks: [binaryTick])
        let reader = try CaptureFileReader(data: data, copiesPacketData: false)
        var times: [Int64] = []
        for try await packet in reader.packets() {
            times.append(packet.info.timestampNanoseconds)
        }
        #expect(times == [1_700_000_000_000_000_954, 0])
    }
}
