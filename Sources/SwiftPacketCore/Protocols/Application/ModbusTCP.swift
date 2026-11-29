import Foundation

// MARK: - Modbus/TCP Stateless Framer (TCP 502)

/// A parsed Modbus/TCP ADU (MBAP header + PDU, TCP port 502).
public struct ModbusTCPMessage: Sendable, Hashable {
    public let transactionID: UInt16
    public let protocolID: UInt16
    public let unitID: UInt8
    public let functionCode: UInt8
    public let data: Data
    public let bytesConsumed: Int

    public static func parse(_ data: Data) -> ModbusTCPMessage? {
        var reader = ByteReader(data)
        guard let txID = try? reader.readUInt16(),
            let protoID = try? reader.readUInt16(), protoID == 0,
            let length = try? reader.readUInt16(),
            length >= 2, 6 + Int(length) <= data.count,
            let unitID = try? reader.readUInt8(),
            let functionCode = try? reader.readUInt8(),
            let payload = try? reader.readBytes(Int(length) - 2)
        else { return nil }
        return ModbusTCPMessage(
            transactionID: txID, protocolID: protoID, unitID: unitID,
            functionCode: functionCode, data: Data(payload), bytesConsumed: 6 + Int(length))
    }
}
