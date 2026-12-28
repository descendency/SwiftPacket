import Foundation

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
/// for QoS data, + HT control when flagged). Unprotected non-null data frames
/// route to the LLC decoder, except A-MSDUs and fragments after the first,
/// which do not start with an LLC header.
public struct Dot11Decoder: LayerDecoder {
    /// Whether data frames are padded between header and payload, so that the
    /// payload starts at a multiple of four bytes.
    private let isPadded: Bool

    public init() {
        self.init(isPadded: false)
    }

    init(isPadded: Bool) {
        self.isPadded = isPadded
    }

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
            // Control frames with TA (Trigger=2, Beamforming Report Poll=4, NDP
            // Announcement=5, BAR=8, BA=9, PS-Poll=10, RTS=11, CF-End=14/15).
            switch subtype {
            case 2, 4, 5, 8, 9, 10, 11, 14, 15: address2 = try? reader.readMACAddress()
            default: break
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
            // The +HTC bit: in non-QoS data frames it means strict ordering.
            if frameControl & 0x8000 != 0, frameType == 0 || qosControl != nil {
                try? reader.skip(4)  // HT Control
            }
            if isPadded, frameType == 2 {
                try? reader.skip((4 - reader.bytesRead % 4) % 4)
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
        let isAMSDU = (qosControl ?? 0) & 0x0080 != 0
        let isLaterFragment = (layer.fragmentNumber ?? 0) != 0
        let startsWithLLC = !isNullData && !isAMSDU && !isLaterFragment
        let next: LayerType = (layer.isData && !layer.isProtected && startsWithLLC) ? .llc : .payload
        return DecodeResult(layer: layer, next: .next(next, payload))
    }
}

// MARK: - Serialization

extension Dot11: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var fc: UInt16 = (UInt16(frameType & 0x03) << 2) | (UInt16(subtype & 0x0F) << 4)
        if toDS { fc |= 0x0100 }
        if fromDS { fc |= 0x0200 }
        if retry { fc |= 0x0800 }
        if isProtected { fc |= 0x4000 }
        var writer = ByteWriter(capacity: 26)
        writer.writeUInt16LE(fc)
        writer.writeUInt16LE(durationID)
        if let a1 = address1 { writer.writeMACAddress(a1) }
        if let a2 = address2 { writer.writeMACAddress(a2) }
        if let a3 = address3 { writer.writeMACAddress(a3) }
        if let seq = sequenceControl { writer.writeUInt16LE(seq) }
        if let a4 = address4 { writer.writeMACAddress(a4) }
        if let qos = qosControl { writer.writeUInt16LE(qos) }
        buffer.prepend(writer.data)
    }
}
