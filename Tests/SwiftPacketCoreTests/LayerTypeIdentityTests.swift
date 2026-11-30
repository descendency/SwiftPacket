import Foundation
import Testing

@testable import SwiftPacketCore

@Suite("LayerType identity")
struct LayerTypeIdentityTests {

    @Test("built-in layer types have unique, dense ids inside the reserved range")
    func builtInIDs() {
        let all = LayerType.allBuiltIn
        let ids = all.map(\.id)
        #expect(Set(ids).count == ids.count, "duplicate built-in ids")
        #expect(ids == Array(0...LayerType.highestBuiltInID), "built-in ids must be exactly 0...highestBuiltInID, in order")
        #expect(ids.allSatisfy { LayerType.reservedRange.contains($0) })
        #expect(Set(all.map(\.name)).count == all.count, "duplicate built-in names")
        #expect(!all.contains { $0.isRoutingRequest })
    }

    @Test("allBuiltIn lists every LayerType(builtIn:) declared in the sources")
    func allBuiltInIsComplete() throws {
        // Mechanical completeness check: scan SwiftPacketCore's sources for
        // `LayerType(builtIn: <id>, name: "<name>"` declarations and compare.
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/SwiftPacketCore")
        let files = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil))
        let pattern = try NSRegularExpression(pattern: #"LayerType\(\s*builtIn:\s*(\d+),\s*name:\s*"([^"]+)""#)
        var declared: [Int: String] = [:]
        for case let url as URL in files where url.pathExtension == "swift" {
            let text = try String(contentsOf: url, encoding: .utf8)
            let range = NSRange(text.startIndex..., in: text)
            for match in pattern.matches(in: text, range: range) {
                let id = Int(text[Range(match.range(at: 1), in: text)!])!
                let name = String(text[Range(match.range(at: 2), in: text)!])
                #expect(declared[id] == nil, "id \(id) declared twice")
                declared[id] = name
            }
        }
        #expect(declared.count == LayerType.allBuiltIn.count)
        for type in LayerType.allBuiltIn {
            #expect(declared[type.id] == type.name, "\(type.name) (id \(type.id)) missing or mismatched")
        }
    }

    @Test("every layer type the standard registry decodes is a built-in")
    func standardRegistryTypesAreBuiltIn() {
        let builtIn = Set(LayerType.allBuiltIn)
        for type in DecoderRegistry.standard.registeredLayerTypes {
            #expect(builtIn.contains(type), "\(type) is registered but not in allBuiltIn")
            // The identity is the id, and the registry's key is the canonical value.
            #expect(LayerType.allBuiltIn[type.id].name == type.name)
        }
    }

    @Test("identifier-derived ids are stable FNV-1a values outside the reserved range")
    func identifierIDs() {
        // Expected values computed independently (Python FNV-1a 64, folded
        // into 65_536...Int.max). These must never change.
        #expect(LayerType.derivedID(forIdentifier: "com.example.myproto") == 5_651_037_366_879_618_144)
        #expect(LayerType.derivedID(forIdentifier: "com.example.modbus") == 7_840_448_879_736_819_170)
        #expect(LayerType.derivedID(forIdentifier: "a") == 3_414_815_163_700_997_260)
        #expect(LayerType.derivedID(forIdentifier: "") == 5_472_609_002_492_011_301)

        let type = LayerType(identifier: "com.example.myproto", name: "MyProto", category: .application)
        #expect(type.id == 5_651_037_366_879_618_144)
        #expect(type.name == "MyProto")
        #expect(type.category == .application)
        // Identity is the id: the same identifier is the same type whatever its name.
        #expect(type == LayerType(identifier: "com.example.myproto", name: "Other", category: .link))
        #expect(type != LayerType(identifier: "com.example.MyProto", name: "MyProto", category: .application))

        var seen: Set<Int> = []
        for index in 0..<10_000 {
            let id = LayerType.derivedID(forIdentifier: "com.example.proto\(index)")
            #expect(id >= LayerType.reservedRange.upperBound)
            #expect(id >= 0)
            seen.insert(id)
        }
        #expect(seen.count == 10_000)
    }

    @Test("routing requests use negative ids and are never real layer types")
    func routingRequests() {
        guard case let .next(type, _) = NextDecode.udpPorts(source: 0xFFFF, destination: 0xFFFF, Data([1])) else {
            Issue.record("expected next")
            return
        }
        #expect(type.isRoutingRequest)
        #expect(type.id < 0)
        guard case let .next(ether, _) = NextDecode.etherType(.ipv4, Data([1])) else {
            Issue.record("expected next")
            return
        }
        #expect(ether.isRoutingRequest)
        #expect(ether != LayerType.ipv4)
        #expect(!LayerType.ipv4.isRoutingRequest)
    }
}
