import Foundation

// MARK: - BFD (RFC 5880, UDP 3784 / 4784)

public struct BFD: Layer {
    public static let layerType = LayerType.bfd

    public let version: UInt8
    public let diagnostic: UInt8
    /// 0 AdminDown, 1 Down, 2 Init, 3 Up.
    public let state: UInt8
    public let detectMultiplier: UInt8
    public let length: UInt8
    public let myDiscriminator: UInt32
    public let yourDiscriminator: UInt32
    public let desiredMinTXInterval: UInt32
    public let requiredMinRXInterval: UInt32
    public let requiredMinEchoRXInterval: UInt32

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public var stateName: String {
        switch state {
        case 0: return "AdminDown"
        case 1: return "Down"
        case 2: return "Init"
        case 3: return "Up"
        default: return "state-\(state)"
        }
    }
}

public struct BFDDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let verDiag = try reader.readUInt8()
        let stateFlags = try reader.readUInt8()
        let detectMult = try reader.readUInt8()
        let length = try reader.readUInt8()
        guard length >= 24 else { throw DecodingError.malformed("BFD length < 24") }
        let myDisc = try reader.readUInt32()
        let yourDisc = try reader.readUInt32()
        let minTX = try reader.readUInt32()
        let minRX = try reader.readUInt32()
        let minEcho = try reader.readUInt32()

        let layer = BFD(
            version: verDiag >> 5, diagnostic: verDiag & 0x1F,
            state: stateFlags >> 6, detectMultiplier: detectMult, length: length,
            myDiscriminator: myDisc, yourDiscriminator: yourDisc,
            desiredMinTXInterval: minTX, requiredMinRXInterval: minRX,
            requiredMinEchoRXInterval: minEcho, bytes: data.prefix(min(Int(length), data.count)))
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - Serialization

extension BFD: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
