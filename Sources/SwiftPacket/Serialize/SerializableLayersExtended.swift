import Foundation

// Extended `SerializableLayer` conformances closing GoPacket serialization
// parity across link, tunnel, transport, wireless, and enterprise layers.

// MARK: - Link layers

extension MPLS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: labels.count * 4)
        for (idx, entry) in labels.enumerated() {
            let bos = entry.bottomOfStack || (idx == labels.count - 1)
            let word =
                ((entry.label & 0x000F_FFFF) << 12)
                | (UInt32(entry.trafficClass & 0x07) << 9)
                | (bos ? 0x0100 : 0)
                | UInt32(entry.ttl)
            writer.writeUInt32(word)
        }
        buffer.prepend(writer.data)
    }
}

extension LLC: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(dsap)
        writer.writeUInt8(ssap)
        if (control & 0x03) == 0x03 && control <= 0xFF {
            writer.writeUInt8(UInt8(control))
        } else {
            writer.writeUInt16(control)
        }
        if dsap == 0xAA, ssap == 0xAA, let oui, let snapType {
            writer.writeUInt24(oui)
            writer.writeUInt16(snapType.rawValue)
        }
        buffer.prepend(writer.data)
    }
}

extension STP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension LLDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension EAPOL: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.fixLengths {
            buffer.prepend(layerContents)
            return
        }
        let bodyLen = options.fixLengths ? buffer.bytes.count : length
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt8(version)
        writer.writeUInt8(packetType)
        writer.writeUInt16(UInt16(truncatingIfNeeded: bodyLen))
        buffer.prepend(writer.data)
    }
}

extension LinuxSLL: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension PFLog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

// MARK: - Tunnels & PPP

extension EtherIP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 2)
        writer.writeUInt8((version & 0x0F) << 4)
        writer.writeUInt8(0)
        buffer.prepend(writer.data)
    }
}

extension ERSPAN: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 12)
        writer.writeUInt16((UInt16(version & 0x0F) << 12) | (vlan & 0x0FFF))
        writer.writeUInt16((UInt16(cos & 0x07) << 13) | (sessionID & 0x03FF))
        if version == 2 {
            writer.writeUInt32(timestamp ?? 0)
            writer.writeUInt16(0)  // SGT
            writer.writeUInt16((direction == true) ? 0x0008 : 0)
        } else {
            writer.writeUInt32(index & 0x000F_FFFF)
        }
        buffer.prepend(writer.data)
    }
}

extension Geneve: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var optWriter = ByteWriter()
        for opt in self.options {
            var val = opt.value
            let pad = (4 - val.count % 4) % 4
            if pad > 0 { val.append(Data(repeating: 0, count: pad)) }
            optWriter.writeUInt16(opt.optionClass)
            optWriter.writeUInt8(opt.type)
            optWriter.writeUInt8(UInt8((val.count / 4) & 0x1F))
            optWriter.writeBytes(val)
        }
        let optWords = UInt8((optWriter.data.count / 4) & 0x3F)
        var writer = ByteWriter(capacity: 8 + optWriter.data.count)
        writer.writeUInt8(((version & 0x03) << 6) | optWords)
        var flags: UInt8 = 0
        if isOAM { flags |= 0x80 }
        if hasCriticalOption { flags |= 0x40 }
        writer.writeUInt8(flags)
        writer.writeUInt16(protocolType.rawValue)
        writer.writeUInt24(vni)
        writer.writeUInt8(0)
        writer.writeBytes(optWriter.data)
        buffer.prepend(writer.data)
    }
}

extension L2TP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.fixLengths {
            buffer.prepend(layerContents)
            return
        }
        var flags: UInt16 = UInt16(version & 0x0F)
        if isControl { flags |= 0x8000 }
        if hasLength { flags |= 0x4000 }
        if hasSequence { flags |= 0x0800 }
        if isPriority { flags |= 0x0100 }
        let headerLen = 6 + (hasLength ? 2 : 0) + (hasSequence ? 4 : 0)
        let totalLen = options.fixLengths ? headerLen + buffer.bytes.count : Int(length ?? 0)

        var writer = ByteWriter(capacity: headerLen)
        writer.writeUInt16(flags)
        if hasLength { writer.writeUInt16(UInt16(truncatingIfNeeded: totalLen)) }
        writer.writeUInt16(tunnelID)
        writer.writeUInt16(sessionID)
        if hasSequence {
            writer.writeUInt16(ns ?? 0)
            writer.writeUInt16(nr ?? 0)
        }
        buffer.prepend(writer.data)
    }
}

extension PPPoE: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let len = options.fixLengths ? buffer.bytes.count : length
        var writer = ByteWriter(capacity: 6)
        writer.writeUInt8(((version & 0x0F) << 4) | (type & 0x0F))
        writer.writeUInt8(code)
        writer.writeUInt16(sessionID)
        writer.writeUInt16(UInt16(truncatingIfNeeded: len))
        buffer.prepend(writer.data)
    }
}

extension PPP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 2)
        writer.writeUInt16(protocolNumber)
        buffer.prepend(writer.data)
    }
}

extension GTPv1: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.fixLengths {
            buffer.prepend(layerContents)
            return
        }
        let hasSeq = sequenceNumber != nil
        let hasNPDU = npduNumber != nil
        let hasOpt = hasSeq || hasNPDU
        var flags: UInt8 = (version & 0x07) << 5
        if protocolType { flags |= 0x10 }
        if hasSeq { flags |= 0x02 }
        if hasNPDU { flags |= 0x01 }
        let msgLen = options.fixLengths ? (buffer.bytes.count + (hasOpt ? 4 : 0)) : Int(messageLength)
        var writer = ByteWriter(capacity: hasOpt ? 12 : 8)
        writer.writeUInt8(flags)
        writer.writeUInt8(messageType)
        writer.writeUInt16(UInt16(truncatingIfNeeded: msgLen))
        writer.writeUInt32(teid)
        if hasOpt {
            writer.writeUInt16(sequenceNumber ?? 0)
            writer.writeUInt8(npduNumber ?? 0)
            writer.writeUInt8(0)
        }
        buffer.prepend(writer.data)
    }
}

// MARK: - IP-carried transports & fragmentation

extension IPv6Fragment: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(0)
        let offsetAndFlags = (fragmentOffset << 3) | (moreFragments ? 0x0001 : 0)
        writer.writeUInt16(offsetAndFlags)
        writer.writeUInt32(identification)
        buffer.prepend(writer.data)
    }
}

extension IGMP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.computeChecksums {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 16)
        writer.writeUInt8(type)
        writer.writeUInt8(maxResponseTime)
        writer.writeUInt16(0)  // checksum placeholder
        if type == 0x22 {
            writer.writeUInt16(0)  // reserved
            writer.writeUInt16(UInt16(truncatingIfNeeded: groupRecords.count))
            for rec in groupRecords {
                writer.writeUInt8(rec.recordType)
                writer.writeUInt8(0)  // aux data len
                writer.writeUInt16(UInt16(truncatingIfNeeded: rec.sourceAddresses.count))
                writer.writeUInt32(rec.multicastAddress.rawValue)
                for src in rec.sourceAddresses { writer.writeUInt32(src.rawValue) }
            }
        } else {
            writer.writeUInt32((groupAddress ?? .any).rawValue)
        }
        var out = writer.data
        let cksum = options.computeChecksums ? internetChecksum(out) : checksum
        out[out.startIndex + 2] = UInt8(cksum >> 8)
        out[out.startIndex + 3] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }
}

extension ESP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt32(spi)
        writer.writeUInt32(sequenceNumber)
        if buffer.bytes.isEmpty && !encrypted.isEmpty {
            writer.writeBytes(encrypted)
        }
        buffer.prepend(writer.data)
    }
}

extension AH: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var paddedICV = icv
        let pad = (4 - paddedICV.count % 4) % 4
        if pad > 0 { paddedICV.append(Data(repeating: 0, count: pad)) }
        let payloadLenWords = UInt8(max(1, (12 + paddedICV.count) / 4 - 2))
        var writer = ByteWriter(capacity: 12 + paddedICV.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(payloadLenWords)
        writer.writeUInt16(0)
        writer.writeUInt32(spi)
        writer.writeUInt32(sequenceNumber)
        writer.writeBytes(paddedICV)
        buffer.prepend(writer.data)
    }
}

extension SCTP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.computeChecksums {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 32)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt32(verificationTag)
        writer.writeUInt32(0)  // CRC-32C placeholder
        for chunk in chunks {
            let chunkLen = 4 + chunk.value.count
            writer.writeUInt8(chunk.type)
            writer.writeUInt8(chunk.flags)
            writer.writeUInt16(UInt16(truncatingIfNeeded: chunkLen))
            writer.writeBytes(chunk.value)
            let pad = (4 - chunkLen % 4) % 4
            if pad > 0 { writer.writeBytes(Data(repeating: 0, count: pad)) }
        }
        var out = writer.data
        let crc = options.computeChecksums ? crc32c(out) : checksum.byteSwapped
        // SCTP stores CRC-32C little-endian at bytes 8..<12.
        out[out.startIndex + 8] = UInt8(crc & 0xFF)
        out[out.startIndex + 9] = UInt8((crc >> 8) & 0xFF)
        out[out.startIndex + 10] = UInt8((crc >> 16) & 0xFF)
        out[out.startIndex + 11] = UInt8((crc >> 24) & 0xFF)
        buffer.prepend(out)
    }
}

extension UDPLite: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let payload = buffer.bytes
        let coverage = checksumCoverage
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt16(UInt16(truncatingIfNeeded: coverage))
        writer.writeUInt16(0)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            var segment = header
            segment.append(payload)
            let coveredLen = (coverage == 0 || coverage >= segment.count) ? segment.count : max(8, coverage)
            let computed = transportChecksum(
                pseudo: pseudo, protocolNumber: 136,
                transportLength: segment.count, segment: segment.prefix(coveredLen))
            checksumValue = computed == 0 ? 0xFFFF : computed
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 6] = UInt8(checksumValue >> 8)
        header[header.startIndex + 7] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

extension VRRP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty && !options.computeChecksums {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 16 + addresses.count * 4)
        writer.writeUInt8(((version & 0x0F) << 4) | (type & 0x0F))
        writer.writeUInt8(virtualRouterID)
        writer.writeUInt8(priority)
        writer.writeUInt8(UInt8(min(addresses.count, 255)))
        if version >= 3 {
            writer.writeUInt16(advertisementInterval & 0x0FFF)
        } else {
            writer.writeUInt8(0)  // auth type
            writer.writeUInt8(UInt8(truncatingIfNeeded: advertisementInterval))
        }
        writer.writeUInt16(0)  // checksum placeholder
        for addr in addresses { writer.writeUInt32(addr.rawValue) }
        if version < 3 { writer.writeUInt64(0) }  // v2 8-byte auth data
        var out = writer.data
        let cksum = options.computeChecksums ? internetChecksum(out) : checksum
        out[out.startIndex + 6] = UInt8(cksum >> 8)
        out[out.startIndex + 7] = UInt8(cksum & 0xFF)
        buffer.prepend(out)
    }
}

extension RUDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var flags: UInt8 = 0
        if syn { flags |= 0x80 }
        if ack { flags |= 0x40 }
        if eak { flags |= 0x20 }
        if rst { flags |= 0x10 }
        if nul { flags |= 0x08 }
        if chk { flags |= 0x04 }
        if tcs { flags |= 0x02 }
        var writer = ByteWriter(capacity: 6)
        writer.writeUInt8(flags)
        writer.writeUInt8(6)
        writer.writeUInt8(sequenceNumber)
        writer.writeUInt8(ackNumber)
        writer.writeUInt16(0)
        var header = writer.data
        let cksum: UInt16
        if options.computeChecksums {
            var full = header
            full.append(buffer.bytes)
            cksum = internetChecksum(full)
        } else {
            cksum = checksum
        }
        header[header.startIndex + 4] = UInt8(cksum >> 8)
        header[header.startIndex + 5] = UInt8(cksum & 0xFF)
        buffer.prepend(header)
    }
}

// MARK: - Wireless & Enterprise (field-based + byte-preserving)

extension Radiotap: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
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
        if let a1 = address1 { writer.writeBytes(Data(a1.bytes)) }
        if let a2 = address2 { writer.writeBytes(Data(a2.bytes)) }
        if let a3 = address3 { writer.writeBytes(Data(a3.bytes)) }
        if let seq = sequenceControl { writer.writeUInt16LE(seq) }
        if let a4 = address4 { writer.writeBytes(Data(a4.bytes)) }
        if let qos = qosControl { writer.writeUInt16LE(qos) }
        buffer.prepend(writer.data)
    }
}

extension CDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension EAP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension OSPF: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension WireGuard: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension RADIUS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension BFD: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}

extension Syslog: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(layerContents)
    }
}
