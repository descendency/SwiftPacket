# ``SwiftPacketCore``

Decode, build, and read or write captures of network packets in pure Swift:
the core of SwiftPacket, a Swift 6 library modeled on Google's gopacket.

## Overview

SwiftPacket turns raw bytes on the wire into typed, inspectable layers and back
again. It is built around a few small ideas:

- **Capture** live from an interface or from a `.pcap` file, delivered as a
  backpressured `AsyncSequence` — nothing is read until you ask for it. Every
  source is a ``PacketSource``: owned packets, batches, or zero-copy
  ``BorrowedPacketView`` batches with caller-owned state.
- **Decode** bytes into a chain of protocol layers (Ethernet → IPv4 → TCP → …)
  through a bounds-checked reader that *throws* on malformed input rather than
  trapping. A hostile packet yields a partial ``Packet`` with a
  ``DecodeFailure`` layer, never a crash.
- **Serialize** typed layers back to bytes, with automatic length fix-up and
  checksum computation.
- **Filter** with BPF expressions, either in the kernel (`LiveCapture.setFilter(_:)`)
  or in userspace (`BPFProgram`).

## Modules

SwiftPacket ships as several modules. This catalog documents
`SwiftPacketCore`, which holds the decoding model, every protocol layer,
serialization, checksums, and the pure-Swift pcap/pcapng reader and writer.
It has no C dependencies and builds without libpcap.

- `SwiftPacketCapture` adds live capture (`LiveCapture`, and `AFPacketCapture`
  on Linux), the libpcap-backed `PcapFileReader` / `PcapFileWriter`, BPF
  filtering (`BPFProgram`, `MultiLinkBPFProgram`), `Devices` / `Interface`,
  `CaptureConfig`, `CaptureStatistics` / `StatisticsReportingPacketSource`,
  and the typed `PcapError` (switch on `PcapError.Kind`). It needs libpcap.
- `SwiftPacketReassembly` adds `IPDefragmenter`, `TCPReassembler`,
  `TCPConnectionAssembler`, and the TLS, HTTP, and SSH stream assemblers.
  Each is an actor wrapping a synchronous, embeddable `Engine` value
  (`TCPReassembler.Engine`, …) that takes ``Packet`` or ``DecodedStack``
  input and times out by packet time (``CaptureInfo/timestampNanoseconds``).
- `SwiftPacket` re-exports all three, so `import SwiftPacket` gives the whole
  library, as in the examples here.

```swift
let reader = try PcapFileReader(path: "capture.pcap")
try reader.setFilter("udp port 53")

for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)
    if let dns = packet.layer(DNS.self), let question = dns.questions.first {
        print(packet.summary, "—", question.name)
    }
}
```

## Topics

### Essentials

- <doc:GettingStarted>
- <doc:ChoosingADecodePath>
- <doc:BytesAndLifetimes>
- <doc:CaptureSources>
- <doc:Reassembly>
- <doc:ExtendingDecoding>

### Captured packets and capture files

- ``CapturedPacket``
- ``CaptureInfo``
- ``LinkType``
- ``PacketSource``
- ``ClosablePacketSource``
- ``FilterablePacketSource``
- ``PacketSequence``
- ``PacketBatchSequence``
- ``BorrowedPacketView``
- ``CaptureFileReader``
- ``CaptureFileWriter``
- ``CaptureFileError``
- ``CaptureFileWriteError``

### Decoding

- ``Packet``
- ``Layer``
- ``LayerType``
- ``LayerCategory``
- ``DecoderRegistry``
- ``LayerDecoder``
- ``DecodeResult``
- ``NextDecode``
- ``PortRoute``
- ``PayloadSniffer``
- ``StackDecoder``
- ``DecodedStack``
- ``ByteReader``
- ``DecodingError``
- ``Payload``
- ``DecodeFailure``

### Protocol layers

- ``Ethernet``
- ``Loopback``
- ``IPv4``
- ``IPv6``
- ``ARP``
- ``TCP``
- ``UDP``
- ``ICMPv4``
- ``ICMPv6``
- ``DNS``
- ``MACAddress``
- ``IPv4Address``
- ``IPv6Address``

### Serializing

- ``SerializableLayer``
- ``SerializeBuffer``
- ``SerializeOptions``
- ``ByteWriter``
- ``internetChecksum(_:)``
