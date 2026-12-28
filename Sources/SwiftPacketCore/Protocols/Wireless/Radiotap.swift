import Foundation

// MARK: - Radiotap

/// Radiotap 802.11n MCS information (bit 19).
public struct RadiotapMCS: Sendable, Hashable {
    public let known: UInt8
    public let flags: UInt8
    public let index: UInt8
}

/// A radiotap header (the de-facto capture format for 802.11 radios): a
/// version, a length, and a presence bitmap describing which radio fields
/// follow (bits 0–19 decoded per the radiotap specification).
public struct Radiotap: Layer {
    public static let layerType = LayerType.radiotap

    public let version: UInt8
    /// The total header length; the 802.11 frame follows it.
    public let headerLength: Int
    /// The primary presence bitmap (bit N set means field N is present).
    public let present: UInt32
    /// Timing Synchronization Function timer in microseconds (bit 0).
    public let tsft: UInt64?
    /// Radiotap flags byte (bit 1); bit `0x10` indicates a trailing 4-byte FCS.
    public let flags: UInt8?
    /// Data rate in units of 500 kbps (bit 2). See ``rateMbps``.
    public let rate: UInt8?
    /// The channel frequency in MHz (bit 3).
    public let channelFrequency: UInt16?
    /// The channel flags bitmap (bit 3).
    public let channelFlags: UInt16?
    /// FHSS hop set & hop pattern (bit 4).
    public let fhss: UInt16?
    /// The antenna signal in dBm (bit 5).
    public let antennaSignal: Int8?
    /// The antenna noise in dBm (bit 6).
    public let antennaNoise: Int8?
    /// Barker code lock quality (bit 7).
    public let lockQuality: UInt16?
    /// TX attenuation (bit 8).
    public let txAttenuation: UInt16?
    /// dB TX attenuation (bit 9).
    public let dbTXAttenuation: UInt16?
    /// dBm TX power (bit 10).
    public let txPower: Int8?
    /// Antenna index (bit 11).
    public let antenna: UInt8?
    /// Signal in dB from arbitrary reference (bit 12).
    public let dbAntennaSignal: UInt8?
    /// Noise in dB from arbitrary reference (bit 13).
    public let dbAntennaNoise: UInt8?
    /// RX flags bitmap (bit 14).
    public let rxFlags: UInt16?
    /// 802.11n MCS information (bit 19).
    public let mcs: RadiotapMCS?
    /// Everything after the header, including the frame check sequence if
    /// ``hasFCS`` is `true`. The 802.11 layer does not see those four bytes.
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Data rate in Mbps, if ``rate`` was present.
    public var rateMbps: Double? { rate.map { Double($0) * 0.5 } }

    /// Whether the Radiotap flags indicate the 802.11 frame includes a 4-byte FCS.
    public var hasFCS: Bool { ((flags ?? 0) & 0x10) != 0 }

    /// Creates a minimal Radiotap header for crafting / serialization.
    public init(
        version: UInt8 = 0,
        flags: UInt8? = nil,
        rate: UInt8? = nil,
        channelFrequency: UInt16? = nil,
        channelFlags: UInt16? = nil,
        antennaSignal: Int8? = nil,
        payload: Data = Data()
    ) {
        var present: UInt32 = 0
        if flags != nil { present |= 1 << 1 }
        if rate != nil { present |= 1 << 2 }
        if channelFrequency != nil || channelFlags != nil { present |= 1 << 3 }
        if antennaSignal != nil { present |= 1 << 5 }

        var headerLength = 8
        if flags != nil { headerLength += 1 }
        if rate != nil { headerLength += 1 }
        if present & (1 << 3) != 0 { headerLength += headerLength % 2 + 4 }  // aligned to 2
        if antennaSignal != nil { headerLength += 1 }

        self.version = version
        self.headerLength = headerLength
        self.present = present
        self.tsft = nil
        self.flags = flags
        self.rate = rate
        self.channelFrequency = channelFrequency
        self.channelFlags = channelFlags
        self.fhss = nil
        self.antennaSignal = antennaSignal
        self.antennaNoise = nil
        self.lockQuality = nil
        self.txAttenuation = nil
        self.dbTXAttenuation = nil
        self.txPower = nil
        self.antenna = nil
        self.dbAntennaSignal = nil
        self.dbAntennaNoise = nil
        self.rxFlags = nil
        self.mcs = nil
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, headerLength: Int, present: UInt32,
        tsft: UInt64?, flags: UInt8?, rate: UInt8?,
        channelFrequency: UInt16?, channelFlags: UInt16?, fhss: UInt16?,
        antennaSignal: Int8?, antennaNoise: Int8?, lockQuality: UInt16?,
        txAttenuation: UInt16?, dbTXAttenuation: UInt16?, txPower: Int8?,
        antenna: UInt8?, dbAntennaSignal: UInt8?, dbAntennaNoise: UInt8?,
        rxFlags: UInt16?, mcs: RadiotapMCS?, payload: Data, header: Data
    ) {
        self.version = version
        self.headerLength = headerLength
        self.present = present
        self.tsft = tsft
        self.flags = flags
        self.rate = rate
        self.channelFrequency = channelFrequency
        self.channelFlags = channelFlags
        self.fhss = fhss
        self.antennaSignal = antennaSignal
        self.antennaNoise = antennaNoise
        self.lockQuality = lockQuality
        self.txAttenuation = txAttenuation
        self.dbTXAttenuation = dbTXAttenuation
        self.txPower = txPower
        self.antenna = antenna
        self.dbAntennaSignal = dbAntennaSignal
        self.dbAntennaNoise = dbAntennaNoise
        self.rxFlags = rxFlags
        self.mcs = mcs
        self.payload = payload
        self.header = header
    }
}

/// Decodes a radiotap header (little-endian, per spec) and hands its payload to
/// the ``Dot11`` decoder.
public struct RadiotapDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt8()
        try reader.skip(1)  // pad
        let headerLength = Int(try reader.readUInt16LE())
        guard headerLength >= 8, headerLength <= data.count else {
            throw DecodingError.malformed("radiotap length \(headerLength)")
        }
        let present = try reader.readUInt32LE()

        // Skip any extended presence bitmaps (bit 31 chains another word).
        var morePresent = present & 0x8000_0000 != 0
        while morePresent {
            guard reader.bytesRead + 4 <= headerLength else {
                throw DecodingError.malformed("radiotap extended presence past header length")
            }
            let word = try reader.readUInt32LE()
            morePresent = word & 0x8000_0000 != 0
        }

        let base = data.startIndex
        var offset = reader.bytesRead
        func align(_ n: Int) { offset = (offset + n - 1) / n * n }
        func has(_ bit: Int) -> Bool { present & (1 << bit) != 0 }
        func readU8() -> UInt8? {
            guard offset + 1 <= headerLength else { return nil }
            defer { offset += 1 }
            return data[base + offset]
        }
        func readU16LE() -> UInt16? {
            align(2)
            guard offset + 2 <= headerLength else { return nil }
            let val = UInt16(data[base + offset]) | UInt16(data[base + offset + 1]) << 8
            offset += 2
            return val
        }
        func readU64LE() -> UInt64? {
            align(8)
            guard offset + 8 <= headerLength else { return nil }
            var val: UInt64 = 0
            for i in 0..<8 { val |= UInt64(data[base + offset + i]) << (8 * i) }
            offset += 8
            return val
        }

        let tsft: UInt64? = has(0) ? readU64LE() : nil
        let flags: UInt8? = has(1) ? readU8() : nil
        let rate: UInt8? = has(2) ? readU8() : nil
        var channelFrequency: UInt16?
        var channelFlags: UInt16?
        if has(3) {
            channelFrequency = readU16LE()
            channelFlags = readU16LE()
        }
        let fhss: UInt16? = has(4) ? readU16LE() : nil
        let antennaSignal: Int8? = has(5) ? readU8().map(Int8.init(bitPattern:)) : nil
        let antennaNoise: Int8? = has(6) ? readU8().map(Int8.init(bitPattern:)) : nil
        let lockQuality: UInt16? = has(7) ? readU16LE() : nil
        let txAttenuation: UInt16? = has(8) ? readU16LE() : nil
        let dbTXAttenuation: UInt16? = has(9) ? readU16LE() : nil
        let txPower: Int8? = has(10) ? readU8().map(Int8.init(bitPattern:)) : nil
        let antenna: UInt8? = has(11) ? readU8() : nil
        let dbAntennaSignal: UInt8? = has(12) ? readU8() : nil
        let dbAntennaNoise: UInt8? = has(13) ? readU8() : nil
        let rxFlags: UInt16? = has(14) ? readU16LE() : nil
        // Bits 15–17 are vendor/obsolete (TX flags 2B, RTS retries 1B, Data retries 1B).
        if has(15) { align(2); offset += 2 }
        if has(16) { offset += 1 }
        if has(17) { offset += 1 }
        // Bit 18 is XChannel (8 bytes, 4-byte aligned).
        if has(18) { align(4); offset += 8 }
        var mcs: RadiotapMCS?
        if has(19), let known = readU8(), let mcsFlags = readU8(), let idx = readU8() {
            mcs = RadiotapMCS(known: known, flags: mcsFlags, index: idx)
        }

        let payload =
            headerLength <= data.count ? data[(base + headerLength)..<data.endIndex] : Data()
        let layer = Radiotap(
            version: version, headerLength: headerLength, present: present,
            tsft: tsft, flags: flags, rate: rate,
            channelFrequency: channelFrequency, channelFlags: channelFlags, fhss: fhss,
            antennaSignal: antennaSignal, antennaNoise: antennaNoise, lockQuality: lockQuality,
            txAttenuation: txAttenuation, dbTXAttenuation: dbTXAttenuation, txPower: txPower,
            antenna: antenna, dbAntennaSignal: dbAntennaSignal, dbAntennaNoise: dbAntennaNoise,
            rxFlags: rxFlags, mcs: mcs,
            payload: payload, header: data.prefix(headerLength))

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        let frame = layer.payloadHasFCS ? payload.dropLast(4) : payload
        let isPadded = (flags ?? 0) & 0x20 != 0
        return DecodeResult(layer: layer, next: .next(isPadded ? .dot11Padded : .dot11, frame))
    }
}

// MARK: - Serialization

extension Radiotap {
    fileprivate var payloadHasFCS: Bool { hasFCS && payload.count > 4 }
}

extension Radiotap: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            // No inner layer holds the FCS. It is not recomputed if they changed.
            if payloadHasFCS, !buffer.isEmpty, buffer.bytes != payload {
                buffer.append(payload.suffix(4))
            }
            buffer.prepend(layerContents)
            return
        }
        var fields = ByteWriter()
        if let flags { fields.writeUInt8(flags) }
        if let rate { fields.writeUInt8(rate) }
        if channelFrequency != nil || channelFlags != nil {
            if fields.data.count % 2 != 0 { fields.writeUInt8(0) }
            fields.writeUInt16LE(channelFrequency ?? 0)
            fields.writeUInt16LE(channelFlags ?? 0)
        }
        if let sig = antennaSignal { fields.writeUInt8(UInt8(bitPattern: sig)) }

        var writer = ByteWriter(capacity: 8 + fields.data.count)
        writer.writeUInt8(version)
        writer.writeUInt8(0)
        writer.writeUInt16LE(UInt16(8 + fields.data.count))
        writer.writeUInt32LE(present)
        writer.writeBytes(fields.data)
        buffer.prepend(writer.data)
    }
}
