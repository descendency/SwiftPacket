import Foundation

// MARK: - Address bytes

extension IPv4Address {
    /// The address as four bytes, most-significant first.
    var dataBytes: Data {
        var writer = ByteWriter()
        writer.writeUInt32(rawValue)
        return writer.data
    }
}

extension IPv6Address {
    /// The address as sixteen bytes.
    var dataBytes: Data { Data(bytes) }
}

// MARK: - Link layer

extension Ethernet: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter()
        writer.writeBytes(Data(destination.bytes))
        writer.writeBytes(Data(source.bytes))
        writer.writeUInt16(etherType.rawValue)
        buffer.prepend(writer.data)
    }
}

// MARK: - Network layer

extension IPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let payloadLength = buffer.bytes.count
        var paddedOptions = self.options
        let padCount = (4 - paddedOptions.count % 4) % 4
        if padCount > 0 { paddedOptions.append(Data(repeating: 0, count: padCount)) }
        let actualHeaderLength = 20 + paddedOptions.count
        let ihl = (options.fixLengths ? actualHeaderLength : headerLength) / 4
        let total = options.fixLengths ? actualHeaderLength + payloadLength : totalLength

        var writer = ByteWriter(capacity: actualHeaderLength)
        writer.writeUInt8((version << 4) | UInt8(ihl & 0x0F))
        writer.writeUInt8((dscp << 2) | (ecn & 0x03))
        writer.writeUInt16(UInt16(total & 0xFFFF))
        writer.writeUInt16(identification)

        var flagsAndFragment = fragmentOffset & 0x1FFF
        if dontFragment { flagsAndFragment |= 0x4000 }
        if moreFragments { flagsAndFragment |= 0x2000 }
        writer.writeUInt16(flagsAndFragment)

        writer.writeUInt8(ttl)
        writer.writeUInt8(proto.rawValue)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt32(sourceAddress.rawValue)
        writer.writeUInt32(destinationAddress.rawValue)
        writer.writeBytes(paddedOptions)

        var header = writer.data
        let checksumValue = options.computeChecksums ? internetChecksum(header) : headerChecksum
        header[header.startIndex + 10] = UInt8(checksumValue >> 8)
        header[header.startIndex + 11] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

extension IPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let length = options.fixLengths ? buffer.bytes.count : payloadLength
        var writer = ByteWriter(capacity: 40)
        let word = (UInt32(version) << 28) | (UInt32(trafficClass) << 20) | (flowLabel & 0x000F_FFFF)
        writer.writeUInt32(word)
        writer.writeUInt16(UInt16(length & 0xFFFF))
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hopLimit)
        writer.writeBytes(Data(sourceAddress.bytes))
        writer.writeBytes(Data(destinationAddress.bytes))
        buffer.prepend(writer.data)
    }
}

extension ARP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 8 + senderHardwareAddress.count * 2 + senderProtocolAddress.count * 2)
        writer.writeUInt16(hardwareType)
        writer.writeUInt16(protocolType)
        writer.writeUInt8(UInt8(truncatingIfNeeded: hardwareSize))
        writer.writeUInt8(UInt8(truncatingIfNeeded: protocolSize))
        writer.writeUInt16(operation)
        writer.writeBytes(senderHardwareAddress)
        writer.writeBytes(senderProtocolAddress)
        writer.writeBytes(targetHardwareAddress)
        writer.writeBytes(targetProtocolAddress)
        buffer.prepend(writer.data)
    }
}

// MARK: - Transport layer

extension UDP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let payload = buffer.bytes
        let udpLength = options.fixLengths ? 8 + payload.count : length

        var writer = ByteWriter()
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt16(UInt16(udpLength & 0xFFFF))
        writer.writeUInt16(0)  // checksum placeholder
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            var segment = header
            segment.append(payload)
            let computed = transportChecksum(pseudo: pseudo, protocolNumber: 17, transportLength: udpLength, segment: segment)
            checksumValue = computed == 0 ? 0xFFFF : computed  // 0 means "no checksum" in UDP
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 6] = UInt8(checksumValue >> 8)
        header[header.startIndex + 7] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

extension TCP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        let payload = buffer.bytes
        var paddedOptions = self.options
        let padCount = (4 - paddedOptions.count % 4) % 4
        if padCount > 0 { paddedOptions.append(Data(repeating: 0, count: padCount)) }
        let actualHeaderLength = 20 + paddedOptions.count
        let dataOffset = (options.fixLengths ? actualHeaderLength : headerLength) / 4

        var writer = ByteWriter(capacity: actualHeaderLength)
        writer.writeUInt16(sourcePort)
        writer.writeUInt16(destinationPort)
        writer.writeUInt32(sequenceNumber)
        writer.writeUInt32(acknowledgmentNumber)

        var offsetAndFlags = UInt16(dataOffset & 0x0F) << 12
        if ns { offsetAndFlags |= 0x0100 }
        if cwr { offsetAndFlags |= 0x0080 }
        if ece { offsetAndFlags |= 0x0040 }
        if urg { offsetAndFlags |= 0x0020 }
        if ack { offsetAndFlags |= 0x0010 }
        if psh { offsetAndFlags |= 0x0008 }
        if rst { offsetAndFlags |= 0x0004 }
        if syn { offsetAndFlags |= 0x0002 }
        if fin { offsetAndFlags |= 0x0001 }
        writer.writeUInt16(offsetAndFlags)

        writer.writeUInt16(window)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt16(urgentPointer)
        writer.writeBytes(paddedOptions)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            var segment = header
            segment.append(payload)
            checksumValue = transportChecksum(pseudo: pseudo, protocolNumber: 6, transportLength: segment.count, segment: segment)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 16] = UInt8(checksumValue >> 8)
        header[header.startIndex + 17] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

extension ICMPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(type)
        writer.writeUInt8(code)
        writer.writeUInt16(0)  // checksum placeholder
        writer.writeUInt32(restOfHeader)
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            var message = header
            message.append(buffer.bytes)
            checksumValue = internetChecksum(message)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 2] = UInt8(checksumValue >> 8)
        header[header.startIndex + 3] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

extension ICMPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt8(type)
        writer.writeUInt8(code)
        writer.writeUInt16(0)  // checksum placeholder
        var header = writer.data

        let checksumValue: UInt16
        if options.computeChecksums {
            guard let pseudo = context.pseudoHeader else {
                throw SerializationError.missingNetworkLayerForChecksum
            }
            var message = header
            message.append(buffer.bytes)
            checksumValue = transportChecksum(
                pseudo: pseudo, protocolNumber: 58, transportLength: message.count, segment: message)
        } else {
            checksumValue = checksum
        }
        header[header.startIndex + 2] = UInt8(checksumValue >> 8)
        header[header.startIndex + 3] = UInt8(checksumValue & 0xFF)
        buffer.prepend(header)
    }
}

// MARK: - Application layer and payloads

extension DNS: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 64)
        writer.writeUInt16(id)
        var flags: UInt16 = 0
        if isResponse { flags |= 0x8000 }
        flags |= UInt16(opcode & 0x0F) << 11
        if authoritativeAnswer { flags |= 0x0400 }
        if truncated { flags |= 0x0200 }
        if recursionDesired { flags |= 0x0100 }
        if recursionAvailable { flags |= 0x0080 }
        flags |= UInt16(responseCode & 0x0F)
        writer.writeUInt16(flags)
        writer.writeUInt16(UInt16(truncatingIfNeeded: questions.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: answers.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: authorities.count))
        writer.writeUInt16(UInt16(truncatingIfNeeded: additionals.count))

        func writeName(_ name: String) {
            if !name.isEmpty {
                for label in name.split(separator: ".") {
                    let bytes = Data(label.utf8.prefix(63))
                    writer.writeUInt8(UInt8(bytes.count))
                    writer.writeBytes(bytes)
                }
            }
            writer.writeUInt8(0)
        }

        for q in questions {
            writeName(q.name)
            writer.writeUInt16(q.type)
            writer.writeUInt16(q.recordClass)
        }
        for section in [answers, authorities, additionals] {
            for rr in section {
                writeName(rr.name)
                writer.writeUInt16(rr.type)
                writer.writeUInt16(rr.recordClass)
                writer.writeUInt32(rr.ttl)
                writer.writeUInt16(UInt16(truncatingIfNeeded: rr.rdata.count))
                writer.writeBytes(rr.rdata)
            }
        }
        buffer.prepend(writer.data)
    }
}

extension Payload: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(bytes)
    }
}

extension Loopback: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 4)
        writer.writeUInt32LE(family)
        buffer.prepend(writer.data)
    }
}

extension DecodeFailure: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(unconsumed)
    }
}

// MARK: - IPv6 extension headers

extension IPv6HopByHop: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var opts = self.options
        let rem = (2 + opts.count) % 8
        if rem != 0 { opts.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (2 + opts.count) / 8 - 1))
        var writer = ByteWriter(capacity: 2 + opts.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeBytes(opts)
        buffer.prepend(writer.data)
    }
}

extension IPv6Routing: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var rdata = self.routingData
        let rem = (4 + rdata.count) % 8
        if rem != 0 { rdata.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (4 + rdata.count) / 8 - 1))
        var writer = ByteWriter(capacity: 4 + rdata.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeUInt8(routingType)
        writer.writeUInt8(segmentsLeft)
        writer.writeBytes(rdata)
        buffer.prepend(writer.data)
    }
}

extension IPv6DestinationOptions: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var opts = self.options
        let rem = (2 + opts.count) % 8
        if rem != 0 { opts.append(Data(repeating: 0, count: 8 - rem)) }
        let hdrExtLen = UInt8(max(0, (2 + opts.count) / 8 - 1))
        var writer = ByteWriter(capacity: 2 + opts.count)
        writer.writeUInt8(nextHeader.rawValue)
        writer.writeUInt8(hdrExtLen)
        writer.writeBytes(opts)
        buffer.prepend(writer.data)
    }
}

// MARK: - Tunnels & tags (Phase 13 breadth)

extension Dot1Q: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 4)
        let tci = (UInt16(priority) << 13) | (dropEligible ? 0x1000 : 0) | (vlanID & 0x0FFF)
        writer.writeUInt16(tci)
        writer.writeUInt16(etherType.rawValue)
        buffer.prepend(writer.data)
    }
}

extension VXLAN: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        var writer = ByteWriter(capacity: 8)
        writer.writeUInt8(vniValid ? 0x08 : 0)
        writer.writeUInt8(0)
        writer.writeUInt8(0)
        writer.writeUInt8(0)
        // The 24-bit VNI, then a reserved byte.
        writer.writeUInt24(vni)
        writer.writeUInt8(0)
        buffer.prepend(writer.data)
    }
}

extension GRE: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var flags: UInt16 = UInt16(version & 0x07)
        if checksumPresent { flags |= 0x8000 }
        if keyPresent || version == 1 { flags |= 0x2000 }
        if sequencePresent { flags |= 0x1000 }
        if acknowledgmentPresent { flags |= 0x0080 }

        var writer = ByteWriter(capacity: 16)
        writer.writeUInt16(flags)
        writer.writeUInt16(protocolType.rawValue)
        if version == 1 {
            writer.writeUInt32(key ?? 0)
            if sequencePresent { writer.writeUInt32(sequenceNumber ?? 0) }
            if acknowledgmentPresent { writer.writeUInt32(acknowledgmentNumber ?? 0) }
        } else {
            if checksumPresent {
                writer.writeUInt16(checksum ?? 0)
                writer.writeUInt16(0)
            }
            if keyPresent { writer.writeUInt32(key ?? 0) }
            if sequencePresent { writer.writeUInt32(sequenceNumber ?? 0) }
        }
        buffer.prepend(writer.data)
    }
}

// MARK: - UDP applications (field-based + byte-preserving)

extension DHCPv4: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 300)
        writer.writeUInt8(op)
        writer.writeUInt8(hardwareType)
        writer.writeUInt8(UInt8(min(clientHardwareAddress.count, 16)))
        writer.writeUInt8(hops)
        writer.writeUInt32(transactionID)
        writer.writeUInt16(seconds)
        writer.writeUInt16(broadcast ? 0x8000 : 0)
        writer.writeUInt32(clientAddress.rawValue)
        writer.writeUInt32(yourAddress.rawValue)
        writer.writeUInt32(serverAddress.rawValue)
        writer.writeUInt32(gatewayAddress.rawValue)
        var chaddr = clientHardwareAddress.prefix(16)
        if chaddr.count < 16 { chaddr.append(Data(repeating: 0, count: 16 - chaddr.count)) }
        writer.writeBytes(chaddr)
        writer.writeBytes(Data(repeating: 0, count: 64 + 128))  // sname + file
        if !self.options.isEmpty {
            writer.writeUInt32(0x6382_5363)  // DHCP magic cookie
            for opt in self.options {
                let val = opt.value.prefix(255)
                writer.writeUInt8(opt.code)
                writer.writeUInt8(UInt8(val.count))
                writer.writeBytes(val)
            }
            writer.writeUInt8(255)  // end option
        }
        buffer.prepend(writer.data)
    }
}

extension DHCPv6: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 32)
        writer.writeUInt8(messageType)
        writer.writeUInt24(transactionID)
        for opt in self.options {
            writer.writeUInt16(opt.code)
            writer.writeUInt16(UInt16(truncatingIfNeeded: opt.value.count))
            writer.writeBytes(opt.value)
        }
        buffer.prepend(writer.data)
    }
}

extension NTP: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        if !layerContents.isEmpty {
            buffer.prepend(layerContents)
            return
        }
        var writer = ByteWriter(capacity: 48)
        let first = ((leapIndicator & 0x03) << 6) | ((version & 0x07) << 3) | (mode & 0x07)
        writer.writeUInt8(first)
        writer.writeUInt8(stratum)
        writer.writeUInt8(UInt8(bitPattern: poll))
        writer.writeUInt8(UInt8(bitPattern: precision))
        writer.writeUInt32(rootDelay)
        writer.writeUInt32(rootDispersion)
        writer.writeUInt32(referenceID)
        writer.writeUInt64(referenceTimestamp)
        writer.writeUInt64(originTimestamp)
        writer.writeUInt64(receiveTimestamp)
        writer.writeUInt64(transmitTimestamp)
        buffer.prepend(writer.data)
    }
}
