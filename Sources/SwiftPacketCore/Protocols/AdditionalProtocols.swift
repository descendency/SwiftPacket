import Foundation

// MARK: - WireGuard (UDP 51820)

/// A WireGuard message header (types 1–4).
public struct WireGuard: Layer {
    public static let layerType = LayerType.wireGuard

    public enum MessageType: UInt8, Sendable, Hashable {
        case handshakeInitiation = 1
        case handshakeResponse = 2
        case cookieReply = 3
        case transportData = 4
    }

    public let messageType: MessageType
    /// Sender index (types 1, 2) or receiver index (types 3, 4).
    public let index: UInt32
    /// Counter for transport data messages (type 4).
    public let counter: UInt64?

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct WireGuardDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let rawType = try reader.readUInt8()
        guard let messageType = WireGuard.MessageType(rawValue: rawType) else {
            throw DecodingError.invalidValue(field: "WireGuard type", value: UInt64(rawType))
        }
        try reader.skip(3)  // reserved zeros
        let index = try reader.readUInt32LE()
        var counter: UInt64?
        if messageType == .transportData {
            let lo = UInt64(try reader.readUInt32LE())
            let hi = UInt64(try reader.readUInt32LE())
            counter = lo | (hi << 32)
        }
        let layer = WireGuard(messageType: messageType, index: index, counter: counter, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - RADIUS (RFC 2865, UDP 1812/1813)

public struct RADIUSAttribute: Sendable, Hashable {
    public let type: UInt8
    public let value: Data
    public var text: String { String(decoding: value, as: UTF8.self) }
}

public struct RADIUS: Layer {
    public static let layerType = LayerType.radius

    /// 1 Access-Request, 2 Access-Accept, 3 Access-Reject, 4 Accounting-Request,
    /// 5 Accounting-Response, 11 Access-Challenge.
    public let code: UInt8
    public let identifier: UInt8
    public let length: UInt16
    public let authenticator: Data
    public let attributes: [RADIUSAttribute]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public var codeName: String {
        switch code {
        case 1: return "Access-Request"
        case 2: return "Access-Accept"
        case 3: return "Access-Reject"
        case 4: return "Accounting-Request"
        case 5: return "Accounting-Response"
        case 11: return "Access-Challenge"
        default: return "code-\(code)"
        }
    }

    public var userName: String? { attributes.first { $0.type == 1 }?.text }
}

public struct RADIUSDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let code = try reader.readUInt8()
        let identifier = try reader.readUInt8()
        let length = try reader.readUInt16()
        guard length >= 20 else { throw DecodingError.malformed("RADIUS length < 20") }
        let authenticator = try reader.readBytes(16)

        let end = min(Int(length), data.count)
        var attrReader = ByteReader(data[(data.startIndex + 20)..<(data.startIndex + end)])
        var attributes: [RADIUSAttribute] = []
        while attrReader.remaining >= 2 {
            let type = try attrReader.readUInt8()
            let attrLen = Int(try attrReader.readUInt8())
            guard attrLen >= 2, attrLen - 2 <= attrReader.remaining else { break }
            let value = try attrReader.readBytes(attrLen - 2)
            attributes.append(RADIUSAttribute(type: type, value: Data(value)))
        }

        let layer = RADIUS(
            code: code, identifier: identifier, length: length,
            authenticator: Data(authenticator), attributes: attributes,
            bytes: data.prefix(end))
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - SIP (RFC 3261, UDP 5060)

public struct SIP: Layer {
    public static let layerType = LayerType.sip

    public enum Kind: Sendable, Equatable {
        case request(method: String, requestURI: String, version: String)
        case response(version: String, statusCode: Int, reason: String)
    }

    public let kind: Kind
    public let headers: [HTTPHeader]
    public let body: Data

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }

    public func header(_ name: String) -> String? {
        headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    public var callID: String? { header("Call-ID") ?? header("i") }
    public var from: String? { header("From") ?? header("f") }
    public var to: String? { header("To") ?? header("t") }
}

public struct SIPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        let text = String(decoding: data, as: UTF8.self)
        let separator = "\r\n\r\n"
        let headText: String
        let bodyData: Data
        if let range = text.range(of: separator) {
            headText = String(text[..<range.lowerBound])
            bodyData = Data(text[range.upperBound...].utf8)
        } else {
            headText = text
            bodyData = Data()
        }

        let lines = headText.split(separator: "\r\n", omittingEmptySubsequences: false)
        guard let first = lines.first else { throw DecodingError.malformed("empty SIP message") }
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw DecodingError.malformed("invalid SIP start line") }

        let kind: SIP.Kind
        if parts[0].hasPrefix("SIP/") {
            guard let status = Int(parts[1]) else {
                throw DecodingError.malformed("invalid SIP status")
            }
            kind = .response(version: String(parts[0]), statusCode: status, reason: String(parts[2]))
        } else if parts[2].hasPrefix("SIP/") {
            kind = .request(
                method: String(parts[0]), requestURI: String(parts[1]), version: String(parts[2]))
        } else {
            throw DecodingError.malformed("not a SIP message")
        }

        var headers: [HTTPHeader] = []
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if !name.isEmpty { headers.append(HTTPHeader(name: name, value: value)) }
        }
        let layer = SIP(kind: kind, headers: headers, body: bodyData, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - GTPv1-U (3GPP TS 29.281, UDP 2152)

/// A GTPv1-U tunnel header (UDP port 2152), chaining G-PDU payloads (type 255)
/// directly to their inner IPv4 or IPv6 packet.
public struct GTPv1: Layer {
    public static let layerType = LayerType.gtpv1

    public let version: UInt8
    public let protocolType: Bool
    public let messageType: UInt8
    public let messageLength: UInt16
    /// Tunnel Endpoint Identifier.
    public let teid: UInt32
    public let sequenceNumber: UInt16?
    public let npduNumber: UInt8?
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    /// Creates a GTPv1-U header for serialization or testing.
    public init(
        version: UInt8 = 1,
        protocolType: Bool = true,
        messageType: UInt8 = 0xFF,
        messageLength: UInt16 = 0,
        teid: UInt32,
        sequenceNumber: UInt16? = nil,
        npduNumber: UInt8? = nil,
        payload: Data = Data()
    ) {
        self.version = version
        self.protocolType = protocolType
        self.messageType = messageType
        self.messageLength = messageLength
        self.teid = teid
        self.sequenceNumber = sequenceNumber
        self.npduNumber = npduNumber
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        version: UInt8, protocolType: Bool, messageType: UInt8, messageLength: UInt16,
        teid: UInt32, sequenceNumber: UInt16?, npduNumber: UInt8?, payload: Data, header: Data
    ) {
        self.version = version
        self.protocolType = protocolType
        self.messageType = messageType
        self.messageLength = messageLength
        self.teid = teid
        self.sequenceNumber = sequenceNumber
        self.npduNumber = npduNumber
        self.payload = payload
        self.header = header
    }
}

public struct GTPv1Decoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        let version = flags >> 5
        guard version == 1 else {
            throw DecodingError.invalidValue(field: "GTP version", value: UInt64(version))
        }
        let hasExt = (flags & 0x04) != 0
        let hasSeq = (flags & 0x02) != 0
        let hasNPDU = (flags & 0x01) != 0
        let messageType = try reader.readUInt8()
        let messageLength = try reader.readUInt16()
        let teid = try reader.readUInt32()

        var sequenceNumber: UInt16?
        var npduNumber: UInt8?
        if hasExt || hasSeq || hasNPDU {
            let seq = try reader.readUInt16()
            let npdu = try reader.readUInt8()
            var nextExt = try reader.readUInt8()
            if hasSeq { sequenceNumber = seq }
            if hasNPDU { npduNumber = npdu }
            var extCount = 0
            while nextExt != 0 && extCount < 16 {
                let extUnits = Int(try reader.readUInt8())
                guard extUnits > 0 else { break }
                try reader.skip(extUnits * 4 - 2)
                nextExt = try reader.readUInt8()
                extCount += 1
            }
        }

        let headerLen = reader.bytesRead
        let payload = reader.readRemaining()
        let layer = GTPv1(
            version: version, protocolType: (flags & 0x10) != 0,
            messageType: messageType, messageLength: messageLength,
            teid: teid, sequenceNumber: sequenceNumber, npduNumber: npduNumber,
            payload: payload, header: data.prefix(headerLen))

        if payload.isEmpty { return DecodeResult(layer: layer, next: .done) }
        if messageType == 255 {  // G-PDU: inner IPv4 or IPv6 packet
            switch (payload.first ?? 0) >> 4 {
            case 4: return DecodeResult(layer: layer, next: .next(.ipv4, payload))
            case 6: return DecodeResult(layer: layer, next: .next(.ipv6, payload))
            default: break
            }
        }
        return DecodeResult(layer: layer, next: .next(.payload, payload))
    }
}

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

// MARK: - Syslog (RFC 3164 / RFC 5424, UDP 514)

public struct Syslog: Layer {
    public static let layerType = LayerType.syslog

    public let priority: UInt8?
    public var facility: UInt8? { priority.map { $0 >> 3 } }
    public var severity: UInt8? { priority.map { $0 & 0x07 } }
    public let message: String

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SyslogDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        guard !data.isEmpty else { throw DecodingError.insufficientBytes(needed: 1, available: 0) }
        let raw = String(decoding: data, as: UTF8.self)
        var priority: UInt8?
        var message = raw
        if raw.hasPrefix("<"), let close = raw.firstIndex(of: ">") {
            let numStr = raw[raw.index(after: raw.startIndex)..<close]
            if numStr.count <= 3, numStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                let val = UInt8(numStr)
            {
                priority = val
                message = String(raw[raw.index(after: close)...])
            }
        }
        let layer = Syslog(priority: priority, message: message, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - NetFlow v5 (UDP 2055)

public struct NetFlowV5Record: Sendable, Hashable {
    public let sourceAddress: IPv4Address
    public let destinationAddress: IPv4Address
    public let nextHop: IPv4Address
    public let inputInterface: UInt16
    public let outputInterface: UInt16
    public let packetCount: UInt32
    public let octetCount: UInt32
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let tcpFlags: UInt8
    public let proto: IPProtocol
}

public struct NetFlow: Layer {
    public static let layerType = LayerType.netflow

    public let version: UInt16
    public let count: UInt16
    public let sysUptimeMilliseconds: UInt32
    public let unixSeconds: UInt32
    public let flowSequence: UInt32
    public let records: [NetFlowV5Record]

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct NetFlowDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt16()
        guard version == 5 || version == 9 || version == 10 else {
            throw DecodingError.invalidValue(field: "NetFlow version", value: UInt64(version))
        }
        let count = try reader.readUInt16()
        let sysUptime = try reader.readUInt32()
        let unixSecs = try reader.readUInt32()
        var flowSeq: UInt32 = 0
        var records: [NetFlowV5Record] = []

        if version == 5 {
            _ = try reader.readUInt32()  // unix_nsecs
            flowSeq = try reader.readUInt32()
            try reader.skip(4)  // engine_type, engine_id, sampling_interval
            for _ in 0..<min(Int(count), 64) {
                guard reader.remaining >= 48 else { break }
                let src = try reader.readIPv4Address()
                let dst = try reader.readIPv4Address()
                let nextHop = try reader.readIPv4Address()
                let inIf = try reader.readUInt16()
                let outIf = try reader.readUInt16()
                let packets = try reader.readUInt32()
                let octets = try reader.readUInt32()
                try reader.skip(8)  // first, last timestamps
                let sport = try reader.readUInt16()
                let dport = try reader.readUInt16()
                try reader.skip(1)  // pad1
                let tcpFlags = try reader.readUInt8()
                let proto = IPProtocol(rawValue: try reader.readUInt8())
                try reader.skip(9)  // tos, src_as, dst_as, src_mask, dst_mask, pad2
                records.append(
                    NetFlowV5Record(
                        sourceAddress: src, destinationAddress: dst, nextHop: nextHop,
                        inputInterface: inIf, outputInterface: outIf,
                        packetCount: packets, octetCount: octets,
                        sourcePort: sport, destinationPort: dport,
                        tcpFlags: tcpFlags, proto: proto))
            }
        } else {
            flowSeq = try reader.readUInt32()
        }

        let layer = NetFlow(
            version: version, count: count, sysUptimeMilliseconds: sysUptime,
            unixSeconds: unixSecs, flowSequence: flowSeq, records: records, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - sFlow v5 (UDP 6343)

public struct SFlow: Layer {
    public static let layerType = LayerType.sflow

    public let version: UInt32
    public let agentIPv4: IPv4Address?
    public let agentIPv6: IPv6Address?
    public let subAgentID: UInt32
    public let sequenceNumber: UInt32
    public let uptimeMilliseconds: UInt32
    public let sampleCount: UInt32

    fileprivate let bytes: Data
    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

public struct SFlowDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt32()
        guard version == 5 else {
            throw DecodingError.invalidValue(field: "sFlow version", value: UInt64(version))
        }
        let addrType = try reader.readUInt32()
        var v4: IPv4Address?
        var v6: IPv6Address?
        switch addrType {
        case 1: v4 = try reader.readIPv4Address()
        case 2: v6 = try reader.readIPv6Address()
        default: throw DecodingError.invalidValue(field: "sFlow address type", value: UInt64(addrType))
        }
        let subAgentID = try reader.readUInt32()
        let seq = try reader.readUInt32()
        let uptime = try reader.readUInt32()
        let samples = try reader.readUInt32()

        let layer = SFlow(
            version: version, agentIPv4: v4, agentIPv6: v6,
            subAgentID: subAgentID, sequenceNumber: seq,
            uptimeMilliseconds: uptime, sampleCount: samples, bytes: data)
        return DecodeResult(layer: layer, next: .done)
    }
}

// MARK: - BGP-4 Stateless Framer (RFC 4271, TCP 179)

/// A parsed BGP-4 message (RFC 4271, TCP port 179).
public struct BGPMessage: Sendable, Hashable {
    public enum MessageType: UInt8, Sendable, Hashable {
        case open = 1
        case update = 2
        case notification = 3
        case keepalive = 4
        case routeRefresh = 5
    }

    public let type: MessageType
    public let length: UInt16
    public let body: Data
    public let bytesConsumed: Int

    /// Frames one BGP message from a TCP stream buffer (16-byte `0xFF` marker,
    /// 2-byte length, 1-byte type, body). Returns `nil` if incomplete or invalid.
    public static func parse(_ data: Data) -> BGPMessage? {
        guard data.count >= 19 else { return nil }
        let b = data.startIndex
        for i in 0..<16 where data[b + i] != 0xFF { return nil }
        let length = UInt16(data[b + 16]) << 8 | UInt16(data[b + 17])
        guard length >= 19, length <= 4096, Int(length) <= data.count else { return nil }
        guard let type = MessageType(rawValue: data[b + 18]) else { return nil }
        let body = Data(data[(b + 19)..<(b + Int(length))])
        return BGPMessage(type: type, length: length, body: body, bytesConsumed: Int(length))
    }
}

// MARK: - RUDP (Reliable UDP)

/// A Reliable UDP (RUDP) header.
public struct RUDP: Layer {
    public static let layerType = LayerType.rudp

    public let syn: Bool
    public let ack: Bool
    public let eak: Bool
    public let rst: Bool
    public let nul: Bool
    public let chk: Bool
    public let tcs: Bool
    public let headerLength: Int
    public let sequenceNumber: UInt8
    public let ackNumber: UInt8
    public let checksum: UInt16
    public let payload: Data

    fileprivate let header: Data
    public var layerContents: Data { header }
    public var layerPayload: Data { payload }

    public init(
        syn: Bool = false, ack: Bool = false, eak: Bool = false, rst: Bool = false,
        nul: Bool = false, chk: Bool = false, tcs: Bool = false,
        sequenceNumber: UInt8 = 0, ackNumber: UInt8 = 0, checksum: UInt16 = 0,
        payload: Data = Data()
    ) {
        self.syn = syn; self.ack = ack; self.eak = eak; self.rst = rst
        self.nul = nul; self.chk = chk; self.tcs = tcs
        self.headerLength = 6
        self.sequenceNumber = sequenceNumber
        self.ackNumber = ackNumber
        self.checksum = checksum
        self.payload = payload
        self.header = Data()
    }

    fileprivate init(
        syn: Bool, ack: Bool, eak: Bool, rst: Bool, nul: Bool, chk: Bool, tcs: Bool,
        headerLength: Int, sequenceNumber: UInt8, ackNumber: UInt8, checksum: UInt16,
        payload: Data, header: Data
    ) {
        self.syn = syn; self.ack = ack; self.eak = eak; self.rst = rst
        self.nul = nul; self.chk = chk; self.tcs = tcs
        self.headerLength = headerLength
        self.sequenceNumber = sequenceNumber
        self.ackNumber = ackNumber
        self.checksum = checksum
        self.payload = payload
        self.header = header
    }
}

public struct RUDPDecoder: LayerDecoder {
    public init() {}

    public func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let flags = try reader.readUInt8()
        let headerLength = Int(try reader.readUInt8())
        guard headerLength >= 6, headerLength <= data.count else {
            throw DecodingError.malformed("RUDP header length \(headerLength)")
        }
        let seq = try reader.readUInt8()
        let ackNum = try reader.readUInt8()
        let checksum = try reader.readUInt16()
        if headerLength > 6 { try reader.skip(headerLength - 6) }
        let payload = reader.readRemaining()

        let layer = RUDP(
            syn: (flags & 0x80) != 0, ack: (flags & 0x40) != 0, eak: (flags & 0x20) != 0,
            rst: (flags & 0x10) != 0, nul: (flags & 0x08) != 0, chk: (flags & 0x04) != 0,
            tcs: (flags & 0x02) != 0, headerLength: headerLength,
            sequenceNumber: seq, ackNumber: ackNum, checksum: checksum,
            payload: payload, header: data.prefix(headerLength))
        return DecodeResult(layer: layer, next: payload.isEmpty ? .done : .next(.payload, payload))
    }
}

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
