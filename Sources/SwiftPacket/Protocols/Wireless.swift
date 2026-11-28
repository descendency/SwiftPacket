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

        self.version = version
        self.headerLength = 8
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

        return DecodeResult(
            layer: layer, next: payload.isEmpty ? .done : .next(.dot11, payload))
    }
}

// MARK: - 802.11

/// One tagged Information Element (IE) inside an 802.11 management frame body
/// (Beacon, Probe Request/Response, Association Request/Response, etc.).
public struct Dot11InformationElement: Sendable, Hashable {
    /// Element ID (0 = SSID, 1 = Supported Rates, 3 = DS Parameter Set / channel,
    /// 48 = RSN/WPA2/WPA3, 221 = Vendor Specific, …).
    public let id: UInt8
    public let value: Data

    /// For SSID (id 0), the network name as UTF-8.
    public var ssid: String? {
        guard id == 0 else { return nil }
        return String(decoding: value, as: UTF8.self)
    }

    /// For DS Parameter Set (id 3), the 1-byte Wi-Fi channel number.
    public var channel: UInt8? {
        guard id == 3, value.count == 1 else { return nil }
        return value.first
    }
}

/// An IEEE 802.11 MAC frame header.
public struct Dot11: Layer {
    public static let layerType = LayerType.dot11

    /// 0 management, 1 control, 2 data.
    public let frameType: UInt8
    public let subtype: UInt8
    public let toDS: Bool
    public let fromDS: Bool
    public let retry: Bool
    public let isProtected: Bool
    public let durationID: UInt16
    /// Receiver / destination address (address 1).
    public let address1: MACAddress?
    /// Transmitter / source address (address 2).
    public let address2: MACAddress?
    /// BSSID or further address (address 3).
    public let address3: MACAddress?
    /// Sequence control (4-bit fragment number + 12-bit sequence number).
    public let sequenceControl: UInt16?
    /// 4th address, present only on WDS frames (`toDS && fromDS`).
    public let address4: MACAddress?
    /// 2-byte QoS Control field, present on QoS Data frames (`frameType == 2 && subtype & 8 != 0`).
    public let qosControl: UInt16?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public var isData: Bool { frameType == 2 }
    public var isManagement: Bool { frameType == 0 }
    public var isControl: Bool { frameType == 1 }

    /// Fragment number from ``sequenceControl`` (low 4 bits).
    public var fragmentNumber: UInt8? { sequenceControl.map { UInt8($0 & 0x000F) } }
    /// Sequence number from ``sequenceControl`` (high 12 bits).
    public var sequenceNumber: UInt16? { sequenceControl.map { $0 >> 4 } }

    /// The BSSID according to the IEEE 802.11 `toDS`/`fromDS` flags:
    /// - `toDS = false, fromDS = false` (Management / IBSS): `address3`
    /// - `toDS = true,  fromDS = false` (STA → AP): `address1`
    /// - `toDS = false, fromDS = true`  (AP → STA): `address2`
    /// - `toDS = true,  fromDS = true`  (WDS 4-address): `nil`
    public var bssid: MACAddress? {
        switch (toDS, fromDS) {
        case (false, false): return address3
        case (true, false): return address1
        case (false, true): return address2
        case (true, true): return nil
        }
    }

    public var typeName: String {
        switch frameType {
        case 0: return "Management"
        case 1: return "Control"
        case 2: return "Data"
        default: return "type-\(frameType)"
        }
    }

    /// Conventional IEEE 802.11 subtype name (e.g. `"Beacon"`, `"ProbeRequest"`, `"QoSData"`).
    public var subtypeName: String {
        switch (frameType, subtype) {
        case (0, 0): return "AssociationRequest"
        case (0, 1): return "AssociationResponse"
        case (0, 2): return "ReassociationRequest"
        case (0, 3): return "ReassociationResponse"
        case (0, 4): return "ProbeRequest"
        case (0, 5): return "ProbeResponse"
        case (0, 8): return "Beacon"
        case (0, 9): return "ATIM"
        case (0, 10): return "Disassociation"
        case (0, 11): return "Authentication"
        case (0, 12): return "Deauthentication"
        case (0, 13): return "Action"
        case (1, 8): return "BlockAckRequest"
        case (1, 9): return "BlockAck"
        case (1, 10): return "PSPoll"
        case (1, 11): return "RTS"
        case (1, 12): return "CTS"
        case (1, 13): return "ACK"
        case (2, 0): return "Data"
        case (2, 4): return "NullData"
        case (2, 8): return "QoSData"
        case (2, 12): return "QoSNull"
        default: return "\(typeName)-\(subtype)"
        }
    }

    /// Information Elements decoded from Beacon (8), Probe Response (5), Probe
    /// Request (4), and Association Request/Response (0–3) management frames.
    public var managementElements: [Dot11InformationElement] {
        guard isManagement else { return [] }
        let fixedBodyLength: Int
        switch subtype {
        case 0: fixedBodyLength = 4   // AssocReq: capability(2) + listenInterval(2)
        case 1, 3: fixedBodyLength = 6 // AssocResp / ReassocResp: cap(2) + status(2) + AID(2)
        case 2: fixedBodyLength = 10  // ReassocReq: cap(2) + listen(2) + currentAP(6)
        case 4: fixedBodyLength = 0   // ProbeReq: IEs immediately
        case 5, 8: fixedBodyLength = 12 // ProbeResp / Beacon: timestamp(8) + interval(2) + cap(2)
        default: return []
        }
        guard payload.count > fixedBodyLength else { return [] }
        var reader = ByteReader(payload.dropFirst(fixedBodyLength))
        var elements: [Dot11InformationElement] = []
        while reader.remaining >= 2 {
            guard let id = try? reader.readUInt8(),
                let len = try? reader.readUInt8(),
                let value = try? reader.readBytes(Int(len))
            else { break }
            elements.append(Dot11InformationElement(id: id, value: Data(value)))
        }
        return elements
    }

    /// The advertised/probed Wi-Fi SSID (Information Element 0), if present.
    public var ssid: String? {
        managementElements.first(where: { $0.id == 0 })?.ssid
    }

    /// Creates an 802.11 header for crafting / serialization.
    public init(
        frameType: UInt8,
        subtype: UInt8 = 0,
        toDS: Bool = false,
        fromDS: Bool = false,
        retry: Bool = false,
        isProtected: Bool = false,
        durationID: UInt16 = 0,
        address1: MACAddress? = nil,
        address2: MACAddress? = nil,
        address3: MACAddress? = nil,
        sequenceControl: UInt16? = nil,
        address4: MACAddress? = nil,
        qosControl: UInt16? = nil,
        payload: Data = Data()
    ) {
        self.frameType = frameType
        self.subtype = subtype
        self.toDS = toDS
        self.fromDS = fromDS
        self.retry = retry
        self.isProtected = isProtected
        self.durationID = durationID
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.sequenceControl = sequenceControl
        self.address4 = address4
        self.qosControl = qosControl
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        frameType: UInt8, subtype: UInt8, toDS: Bool, fromDS: Bool, retry: Bool,
        isProtected: Bool, durationID: UInt16, address1: MACAddress?, address2: MACAddress?,
        address3: MACAddress?, sequenceControl: UInt16?, address4: MACAddress?,
        qosControl: UInt16?, payload: Data, header: Data
    ) {
        self.frameType = frameType
        self.subtype = subtype
        self.toDS = toDS
        self.fromDS = fromDS
        self.retry = retry
        self.isProtected = isProtected
        self.durationID = durationID
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.sequenceControl = sequenceControl
        self.address4 = address4
        self.qosControl = qosControl
        self.payload = payload
        self.header = header
    }
}

/// Decodes an 802.11 MAC header. Control frames carry 1–2 addresses;
/// management and data frames carry 3 addresses (+ 4th for WDS, + QoS control
/// for QoS data). Unprotected non-null data frames route to the LLC decoder.
public struct Dot11Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let frameControl = try reader.readUInt16LE()
        let durationID = try reader.readUInt16LE()

        let frameType = UInt8((frameControl >> 2) & 0x03)
        let subtype = UInt8((frameControl >> 4) & 0x0F)
        let toDS = frameControl & 0x0100 != 0
        let fromDS = frameControl & 0x0200 != 0

        let address1 = try? reader.readMACAddress()
        var address2: MACAddress?
        var address3: MACAddress?
        var sequenceControl: UInt16?
        var address4: MACAddress?
        var qosControl: UInt16?
        if frameType == 1 {
            // Control frames with TA (RTS=11, PS-Poll=10, BAR=8, BA=9, CF-End=14/15).
            if subtype == 8 || subtype == 9 || subtype == 10 || subtype == 11 || subtype == 14 || subtype == 15 {
                address2 = try? reader.readMACAddress()
            }
        } else {
            address2 = try? reader.readMACAddress()
            address3 = try? reader.readMACAddress()
            sequenceControl = try? reader.readUInt16LE()
            if toDS && fromDS {
                address4 = try? reader.readMACAddress()
            }
            if frameType == 2 && subtype & 0x08 != 0 {
                qosControl = try? reader.readUInt16LE()
            }
        }

        let headerLength = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = Dot11(
            frameType: frameType, subtype: subtype, toDS: toDS, fromDS: fromDS,
            retry: frameControl & 0x0800 != 0, isProtected: frameControl & 0x4000 != 0,
            durationID: durationID, address1: address1, address2: address2, address3: address3,
            sequenceControl: sequenceControl, address4: address4, qosControl: qosControl,
            payload: payload, header: data.prefix(headerLength))

        if payload.isEmpty {
            return DecodeResult(layer: layer, next: .done)
        }
        // Only unprotected, non-null data frames carry plaintext 802.2 LLC/SNAP.
        let isNullData = (subtype == 4 || subtype == 12)
        let next: LayerType = (layer.isData && !layer.isProtected && !isNullData) ? .llc : .payload
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}
