# SwiftPacket / SwiftFlow / SwiftBeat Architecture Boundary

SwiftPacket serves two complementary roles:
1. **Standalone GoPacket-class Swift packet library** — capture, BPF filtering, packet/layer decoding, serialization, checksum validation, fingerprints, and standalone IP/TCP/stream reassembly for general Swift consumers.
2. **Stateless wire-level foundation** for the sibling monitoring and detection stack (**SwiftFlow** and **SwiftBeat**).

To prevent duplicated protocol logic on one hand and stateful bloat inside the packet library on the other, responsibilities are partitioned along a clear stateless vs. stateful boundary.

---

## Modules inside SwiftPacket

Everything SwiftPacket owns in the matrix below is split across focused
SwiftPM targets, all re-exported by the `SwiftPacket` umbrella module:

- **`SwiftPacketCore`**: decoding, protocol framers and parsers,
  fingerprints, serialization and checksums, and pure-Swift pcap/pcapng I/O
  (`CaptureFileReader` / `CaptureFileWriter`). No C dependencies; this is the
  module stateless consumers such as SwiftFlow can depend on without libpcap.
- **`SwiftPacketCapture`**: libpcap and AF_PACKET capture, libpcap file I/O
  (`PcapFileReader` / `PcapFileWriter`), and BPF.
- **`SwiftPacketReassembly`**: the standalone reassembly actors described
  below, and the synchronous engines behind them. Depends on the core only.

The `SwiftPacket` umbrella also provides `ParallelPipeline`, `ContinuousArchive`
and `QueueProfiler`. The pipeline orchestrates the standalone engines and
keeps bounded, per-run counters. Connection lifecycle policies and persistent
telemetry remain in SwiftFlow. See [Parallel monitoring](ParallelPipeline.md).

## Layer Ownership Matrix

| Capability | Owner | Rationale |
|---|---|---|
| Live & offline capture (`LiveCapture`, `AFPacketCapture`, `CaptureFileReader`, `CaptureFileWriter`, `PcapFileReader`, `PcapFileWriter`), batched `pcap_dispatch`, wakeup-pipe cancellation, zero-copy `BorrowedPacketView`, BPF compilation/matching (`BPFProgram`, `MultiLinkBPFProgram`) | **SwiftPacket** | OS / libpcap / pcapng container I/O and filtering primitives |
| Packet & layer decoding (`Packet`, `StackDecoder`, `DecodedStack`, inline `MACAddress`/`IPv4Address`/`IPv6Address`/`Endpoint`, `IPv4Prefix`/`IPv6Prefix`, outer tunnel IP retention, `Dot1Q`/`LinuxSLL`/`LinuxSLL2` fast slots) | **SwiftPacket** | Stateless single-packet / per-frame wire parsing |
| Wire serialization & streaming checksums (`SerializableLayer`, `InternetChecksumAccumulator`, `Packet.isTransportChecksumValid`) | **SwiftPacket** | Stateless wire encoding and RFC checksum arithmetic |
| Stateless app-layer framers & wire parsers (`TLSClientHello.parse`, `TLSServerHello.parse`, `TLSCipherSuite`, `DTLS`, `QUIC` Initial decryption + `cryptoFragments` + transport params, offline `TLS13TrafficKeys` / `TLS12KeyBlock` + `SSLKeyLog`, `HTTPFramer` + `HTTPChunkFramer` + `HTTPFramingAnomalies`, `HTTP2Framer` + `HPACKDecoder`, `SSHBinaryPacket` + `SSHKEXDHReply`, `SMTP`/`FTP`/`IMAP`/`POP3`, `SMB2`/`NTLM`, `Kerberos`, `LDAP`, `PostgreSQL`, `MySQL`, `Redis RESP`, `OSPFv3`, `NDP`, `LLDP`, `OCSPRequest` + `OCSPResponse`, `PortableExecutable`, `MIMESniffer`) | **SwiftPacket** | Stateless byte-buffer parsers and pure crypto/decompression primitives shared by all consumers |
| Pure fingerprints & flow hashes (`JA3`/`JA3S`, `JA4`/`JA4S`, `JA4T`/`JA4TS`, `JA4X`, `JA4H`, `JA4SSH` mode/format primitives, `HASSH`, `CYU`, `DHCPv4`/`DHCPv6` fingerprints, `CommunityID.compute`) | **SwiftPacket** | Pure deterministic functions of decoded headers or caller-supplied counters |
| Connection tables, flow lifecycle, bidirectional stream state, DPD orchestration, multi-packet QUIC Initial CRYPTO reassembly, JA4SSH packet-window aggregation, HPACK dynamic-table ownership per connection, protocol analyzers, typed network observations, file carving & extraction | **SwiftFlow** | Stateful, connection-scoped network monitoring & telemetry engine |
| Live TUI / monitoring dashboard, alerting & IDS/Suricata rule evaluation policy (consuming anomalies/facts exposed by SwiftPacket & SwiftFlow), capture orchestration, Zeek log schemas, Suricata EVE JSON, metrics and output delivery | **SwiftBeat** | Interactive monitoring UX, detection policy, and operational runtime |

---

## Disposition of Existing Stateful Assemblers in SwiftPacket

SwiftPacket ships seven standalone reassembly actors in the `SwiftPacketReassembly` module (`Sources/SwiftPacketReassembly/`):

- `IPDefragmenter` (IPv4/IPv6 datagram defragmentation + stateless `mayBeFragment(_:)` pre-check)
- `TCPReassembler` & `TCPConnectionAssembler` (GoPacket `tcpassembly` counterpart)
- `TLSStreamAssembler`
- `HTTPStreamAssembler`
- `SSHStreamAssembler`
- `StreamAssembler` (HTTP, TLS and SSH over one shared TCP reassembly)

Each actor is a thin wrapper (one actor hop per call) around a synchronous, embeddable value type with the same results: `IPDefragmenter.Engine`, `TCPReassembler.Engine`, `TCPConnectionAssembler.Engine`, `TLSStreamAssembler.Engine`, `HTTPStreamAssembler.Engine`, `SSHStreamAssembler.Engine`, `StreamAssembler.Engine`. The stream engines store a `TCPReassembler.Engine` inline instead of calling an actor. Engines are `Sendable` but not thread-safe; the owner provides isolation. They take `Packet` or `DecodedStack` input (with `PacketBufferOwnership` saying whether retained bytes must be copied off a borrowed buffer). Their timeouts run on packet time, as `Int64` nanoseconds from `CaptureInfo`, not the wall clock, and each table cap evicts the least recently active entry in O(1).

### Policy
- **Retained for GoPacket parity and standalone CLI/library callers** (such as `dump-pcap --tls`, small scripts, and GoPacket-style single-purpose tools). No breaking removals are planned.
- **Embeddable by the sibling projects.** A SwiftFlow-style engine runs a single-threaded decode loop and owns its connection state. It can store these engines as plain values inside that state and call them synchronously, with no actor hops and no second clock, rather than reimplementing defragmentation or TCP ordering. Its own richer stateful logic stays in SwiftFlow.
- **Not extended into a full Zeek/Suricata monitoring engine**: new multi-packet stateful protocol engines (e.g., QUIC Initial multi-datagram reassembly, HTTP/2 connection/stream state machines, SMB session tracking, JA4SSH sliding windows, file carving, rule matching) belong in **SwiftFlow** / **SwiftBeat**, built on top of SwiftPacket's stateless framers (`QUIC.cryptoFragments`, `HTTPChunkFramer`, `HTTP2Framer` + caller-owned `HPACKDynamicTable`, `SSHBinaryPacket`, `SSLKeyLog` + `TLS13TrafficKeys`/`TLS12KeyBlock`, `MIMESniffer`, etc.).
- **Shared stateless primitives**: whenever SwiftFlow or SwiftBeat needs a protocol parser, checksum helper, or pure fingerprint, implement the stateless parser once in SwiftPacket so both projects consume the same battle-tested implementation.
