import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The examples of the Modbus application protocol 1.1b3, section 6.
@Suite("Modbus contents")
struct ModbusContentsTests {
    private func body(_ hex: String, request: Bool) throws -> ModbusBody? {
        let unit = hexBytes(hex)
        let bytes = Data([0, 1, 0, 0, 0, UInt8(unit.count + 1), 1]) + unit
        return try #require(ModbusTCPMessage.parse(bytes)).body(isRequest: request)
    }

    @Test("Reading and writing")
    func access() throws {
        #expect(try body("01 0013 0013", request: true) == .range(start: 19, count: 19))
        #expect(try body("01 03 cd6b05", request: false) == .bits(hexBytes("cd6b05")))
        #expect(try body("03 06 022b 0000 0064", request: false) == .registers([555, 0, 100]))
        #expect(try body("05 00ac ff00", request: true) == .writeSingle(address: 172, value: 0xff00))
        #expect(try body("10 0001 0002 04 000a 0102", request: true) == .writeRegisters(start: 1, [10, 258]))
        #expect(try body("16 0004 00f2 0025", request: true) == .maskWrite(address: 4, and: 0xf2, or: 0x25))
        #expect(
            try body("17 0003 0006 000e 0003 06 00ff 00ff 00ff", request: true)
                == .readWrite(readStart: 3, readCount: 6, writeStart: 14, [255, 255, 255]))
    }

    @Test("Diagnostics, exceptions and identification")
    func others() throws {
        #expect(try body("81 02", request: false) == .exception(ModbusException(rawValue: 2)))
        #expect(try body("08 0000 a537", request: true) == .diagnostic(ModbusDiagnostic(rawValue: 0), hexBytes("a537")))
        #expect(try body("2b 0e 01 00", request: true) == .identificationRequest(level: 1, object: 0))
        let answer = try body("2b 0e 01 01 00 00 02 00 02 4d65 01 03 312e30", request: false)
        guard case .identification(let device)? = answer else {
            Issue.record("Expected an identification")
            return
        }
        #expect(device.objects == [0: "Me", 1: "1.0"])
        #expect(device.nextObject == nil)
    }

    @Test("A body that breaks its format is not typed")
    func damaged() throws {
        for hex in ["01 00", "03 06 022b", "10 0001 0002 04 000a"] {
            let result = try body(hex, request: hex.hasPrefix("01") || hex.hasPrefix("10"))
            if case .other? = result { continue }
            #expect(result == nil)
        }
    }
}
