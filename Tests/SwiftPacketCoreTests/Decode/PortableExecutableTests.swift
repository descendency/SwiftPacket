import Foundation
import Testing
import SwiftPacketCore

@Suite("PortableExecutable")
struct PortableExecutableTests {
    private static func le(_ value: some FixedWidthInteger) -> Data { withUnsafeBytes(of: value.littleEndian) { Data($0) } }

    /// A program by the tables of Microsoft's "PE Format".
    static func program(
        machine: UInt16 = 0x8664, is64Bit: Bool = true, characteristics: UInt16 = 0x0022, subsystem: UInt16 = 3,
        protections: UInt16 = 0x8160, tables: [Int: UInt32] = [1: 40], sections: [String] = [".text", ".rdata"],
        offset: UInt32 = 128, tableCount: UInt32 = 16
    ) -> Data {
        var optional = Data()
        optional += le(UInt16(is64Bit ? 0x20B : 0x10B)) + Data([14, 38])
        for value: UInt32 in [0x1000, 0x800, 0, 0x1234, 0x1000] { optional += le(value) }
        optional += is64Bit ? le(UInt64(0x1_4000_0000)) : le(UInt32(0x2000)) + le(UInt32(0x40_0000))
        optional += le(UInt32(0x1000)) + le(UInt32(0x200))
        for value: UInt16 in [10, 0, 1, 2, 6, 1] { optional += le(value) }
        for value: UInt32 in [0, 0x5000, 0x400, 0xABCD] { optional += le(value) }
        optional += le(subsystem) + le(protections)
        for _ in 0..<4 { optional += is64Bit ? le(UInt64(0x10_0000)) : le(UInt32(0x10_0000)) }
        optional += le(UInt32(0)) + le(tableCount)
        for index in 0..<16 { optional += le(tables[index] == nil ? UInt32(0) : 0x2000) + le(tables[index] ?? 0) }
        var file = Data("MZ".utf8) + Data(count: 58) + le(offset)
        file += Data(count: Int(offset) - 64) + Data("PE\0\0".utf8)
        file += le(machine) + le(UInt16(sections.count)) + le(UInt32(1_700_000_000)) + Data(count: 8)
        file += le(UInt16(optional.count)) + le(characteristics) + optional
        for (index, name) in sections.enumerated() {
            file += Data(name.utf8.prefix(8)) + Data(count: max(0, 8 - name.utf8.count))
            file += le(UInt32(0x10)) + le(UInt32(0x1000 * (index + 1))) + le(UInt32(0x200)) + le(UInt32(0x400)) + Data(count: 12)
            file += le(UInt32(index == 0 ? 0x6000_0020 : 0xC000_0040))
        }
        return file
    }

    @Test("a program with 64-bit addresses")
    func program64() throws {
        let program = try #require(PortableExecutable(Self.program() + Data(count: 1000)))
        let header = try #require(program.optionalHeader)
        #expect(program.machineName == "AMD64" && program.subsystemName == "WINDOWS_CUI" && !program.isLibrary)
        #expect(program.compileTime == Date(timeIntervalSince1970: 1_700_000_000))
        #expect(header.is64Bit && header.linkerMajor == 14 && header.entryPoint == 0x1234 && header.imageBase == 0x1_4000_0000)
        #expect(header.system == .init(major: 10, minor: 0) && header.subsystemVersion == .init(major: 6, minor: 1))
        #expect(header.imageSize == 0x5000 && header.headerSize == 0x400 && header.checksum == 0xABCD)
        #expect(header.protections == [.highEntropyAddresses, .dynamicBase, .noExecute, .terminalServer])
        #expect(header.has(.imports) && !header.has(.exports) && !header.has(.commonLanguageRuntime))
        #expect(program.sections.map(\.name) == [".text", ".rdata"])
        #expect(program.sections[0].isExecutable && !program.sections[0].isWritable && program.sections[1].isWritable)
        #expect(program.sections[1].virtualAddress == 0x2000 && program.sections[1].rawOffset == 0x400)
    }

    @Test("a library with 32-bit addresses, and a driver")
    func others() throws {
        let library = try #require(
            PortableExecutable(
                Self.program(
                    machine: 0x14C, is64Bit: false, characteristics: 0x2102, subsystem: 2, protections: 0x0400,
                    tables: [0: 90, 1: 40, 4: 5000, 6: 28, 14: 72], sections: ["eightlen", "ÿ"], offset: 64)))
        #expect(library.isLibrary && library.characteristics.contains(.machine32Bit) && library.optionalHeader?.is64Bit == false)
        #expect(library.optionalHeader?.imageBase == 0x40_0000 && library.optionalHeader?.protections == .noExceptionHandlers)
        for table in [PortableExecutable.Table.exports, .imports, .certificates, .debug, .commonLanguageRuntime] {
            #expect(library.optionalHeader?.has(table) == true)
        }
        #expect(library.sections.map(\.name) == ["eightlen", "ÿ"])
        let driver = try #require(PortableExecutable(Self.program(machine: 0xAA64, subsystem: 1, protections: 0x2180)))
        #expect(driver.machineName == "ARM64" && driver.subsystemName == "NATIVE")
        #expect(driver.optionalHeader?.protections == [.codeIntegrity, .noExecute, .driver])
    }

    @Test("the needed length is known step by step")
    func length() {
        let file = Self.program(offset: 200) + Data(count: 5000)
        var (count, steps) = (1, [Int]())
        while let needed = PortableExecutable.headerLength(of: file.prefix(count)), needed != count {
            steps.append(needed)
            count = needed
        }
        #expect(steps == [64, 224, 224 + 240 + 80])
        #expect(PortableExecutable(file.prefix(count)) == PortableExecutable(file))
        #expect(PortableExecutable.headerLength(of: Data("PK\u{3}\u{4}".utf8)) == nil)
        // A program for DOS, with text where the signature would be.
        #expect(PortableExecutable.headerLength(of: Data("MZ".utf8) + Data(count: 58) + Self.le(UInt32(64)) + Data(count: 24)) == nil)
    }

    @Test("a header that is cut off or invalid gives what is there")
    func hostile() throws {
        let file = Self.program()
        #expect(PortableExecutable(file.prefix(151)) == nil)
        let start = try #require(PortableExecutable(file.prefix(152)))
        #expect(start.machineName == "AMD64" && start.sectionCount == 2 && start.optionalHeader == nil && start.sections.isEmpty)
        #expect(PortableExecutable(file.dropLast())?.optionalHeader != nil)
        #expect(PortableExecutable(file.dropLast())?.sections.isEmpty == true)
        for index in file.indices {
            for value: UInt8 in [0, 1, 0x7F, 0x80, 0xFF] {
                var changed = file
                changed[index] = value
                _ = PortableExecutable(changed)
                _ = PortableExecutable.headerLength(of: changed)
            }
        }
        // More tables than the header has room for, and more sections than Windows loads.
        #expect(PortableExecutable(Self.program(tableCount: .max))?.optionalHeader?.tableSizes.count == 16)
        let many = Self.program(sections: Array(repeating: ".a", count: 97))
        #expect(PortableExecutable(many)?.sectionCount == 97 && PortableExecutable(many)?.sections.isEmpty == true)
        #expect(PortableExecutable((Data([9]) + file).dropFirst()) == PortableExecutable(file))
    }
}
