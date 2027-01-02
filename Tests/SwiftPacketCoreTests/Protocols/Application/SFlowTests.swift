import Foundation
import Testing

@testable import SwiftPacketCore

@Suite("sFlow samples")
struct SFlowTests {
    private func words(_ values: UInt32...) -> Data {
        var data = Data()
        for value in values { withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) } }
        return data
    }
    private func opaque(_ data: Data) -> Data {
        words(UInt32(data.count)) + data + Data(repeating: 0, count: (4 - data.count % 4) % 4)
    }
    private func record(_ format: UInt32, _ body: Data) -> Data { words(format) + opaque(body) }
    private func datagram(_ samples: Data...) throws -> SFlow {
        var data = words(5, 1, 0x0A00_0001, 7, 8, 9000, UInt32(samples.count))
        for sample in samples { data += sample }
        return try #require(try SFlowDecoder().decode(data).layer as? SFlow)
    }

    @Test("Compact and expanded forms say the same")
    func forms() throws {
        let packet = record(1, words(11, 120, 0) + opaque(Data([0x45, 0, 0])))
        let compact = record(1, words(3, 2 << 24 | 5, 100, 4000, 1, 5, 0x4000_0102, 1) + packet)
        let expanded = record(3, words(3, 2, 5, 100, 4000, 1, 0, 5, 1, 258, 1) + packet)
        let samples = try datagram(compact, expanded).samples()
        #expect(samples.count == 2)
        for sample in samples {
            #expect(sample.kind == .flow && sample.sequenceNumber == 3)
            #expect(sample.source == SFlowDataSource(type: 2, index: 5))
            #expect(sample.samplingRate == 100 && sample.samplePool == 4000 && sample.drops == 1)
            #expect(sample.input == .index(5) && sample.output == .discarded(reason: 258))
            guard case .header(let header)? = sample.flowRecords.first else {
                Issue.record("no header")
                continue
            }
            #expect(header.frameLength == 120 && header.bytes == Data([0x45, 0, 0]) && header.linkType == .raw)
        }
        #expect(samples.map(\.isExpanded) == [false, true])
    }

    @Test("What an agent knows about the path of a packet")
    func path() throws {
        let address = words(1, 0x0A00_0002)
        let records: [Data] = [
            record(1006, address + words(2, 16 << 12, 17 << 12 | 0x100, 1, 18 << 12)),
            record(1007, address + words(0)),
            record(1003, address + words(1, 2, 3, 2, 1, 2, 30, 31, 2, 1, 32, 0, 50)),
            record(1004, words(106) + opaque(Data("me".utf8)) + words(106) + opaque(Data())),
            record(9 << 12 | 1, Data([1, 2, 3, 4])), record(1012, words(0)),
        ]
        var body = words(1, 1, 1, 1, 0, 1, 0x8000_0007, UInt32(records.count))
        for record in records { body += record }
        let sample = record(1, body)
        let found = try #require(try datagram(sample).samples().first)
        let hop = SFlowAddress.ipv4(IPv4Address(10, 0, 0, 2))
        #expect(found.output == .multiple(7))
        let expected: [SFlowFlowRecord] = [
            .mpls(.init(nextHop: hop, incoming: [16 << 12, 17 << 12 | 0x100], outgoing: [18 << 12])),
            .nat(.init(source: hop, destination: .unknown)),
            .gateway(
                .init(
                    nextHop: hop, autonomousSystem: 1, sourceAS: 2, sourcePeerAS: 3,
                    path: [.init(isOrdered: false, numbers: [30, 31]), .init(isOrdered: true, numbers: [32])],
                    communities: [], localPreference: 50)),
            .user(.init(source: "me", destination: "")),
            .other(SFlowFormat(enterprise: 9, number: 1), Data([1, 2, 3, 4])),
            .other(SFlowFormat(enterprise: 0, number: 1012), words(0)),
        ]
        #expect(found.flowRecords == expected)
    }

    @Test("Discarded packets, and counters that are not known")
    func others() throws {
        let fields = record(3, words(60, 6, 0x0A00_0001, 0x0A00_0002, 1000, 80, 2, 0))
        let discarded = record(5, words(1, 0, 4, 12, 4, 0, 275, 1) + fields)
        let load = record(2, words(1, 2 << 24 | 1, 1) + record(1001, words(1250, .max, 1000, 0, 64, 0, 32)))
        let foreign = record(9 << 12 | 1, words(1))
        let samples = try datagram(discarded, foreign, load).samples()
        #expect(samples.map(\.kind) == [.discarded, .counters])
        #expect(samples[0].drops == 12 && samples[0].input == .index(4) && samples[0].output == .discarded(reason: 275))
        guard case .ip(let packet)? = samples[0].flowRecords.first else {
            Issue.record("no packet")
            return
        }
        #expect(packet.sourcePort == 1000 && packet.destinationPort == 80 && packet.tcpFlags == 2 && packet.length == 60)
        let processor = SFlowCounterRecord.Processor(
            load5Seconds: 1250, load1Minute: nil, load5Minutes: 1000, totalMemory: 64, freeMemory: 32)
        #expect(samples[1].counterRecords == [.processor(processor)])
    }

    @Test("Lengths that do not fit are errors")
    func damage() throws {
        let sample = record(1, words(3, 5, 100, 4000, 1, 5, 6, 1) + record(1, words(11, 120, 0, 400)))
        #expect(throws: (any Error).self) { try datagram(sample).samples() }
        #expect(throws: (any Error).self) {
            try datagram(record(1, words(3, 5, 100, 4000, 1, 5, 6, .max))).samples()
        }
        #expect(throws: (any Error).self) {
            try datagram(record(1, words(3, 5, 100, 1, 1, 5, 6, 1) + record(1006, words(0, .max)))).samples()
        }
    }
}
