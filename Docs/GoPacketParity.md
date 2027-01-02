# GoPacket feature parity: gap analysis & status

Audited against [google/gopacket](https://github.com/google/gopacket).
GoPacket is the core package plus fifteen sub-packages; this compares each
against SwiftPacket 0.5.6. Priorities are chosen for SwiftPacket's driving
consumer — a Zeek-style network monitor — where that differs from generic
parity.

## Where SwiftPacket leads GoPacket

Worth stating first, because parity is not the ceiling:

- **TLS 1.3, QUIC & X.509**: ClientHello/ServerHello field extraction,
  SNI/ALPN/key_share/HelloRetryRequest, TLS alerts, JA3/JA3S/JA4/JA4S,
  QUIC v1/v2 Initial packet decryption (`q13d` JA4 + SNI), and full X.509
  certificate-chain parsing (`X509Certificate` including SAN, KU/EKU, SKI/AKI).
  GoPacket's `layers.TLS` stops at record/handshake framing and has no QUIC
  decryption or X.509 parser.
- **Fingerprinting & application stream assemblers**: JA4/JA4S, HASSH/HASSH-Server,
  Community ID v1 (including ICMPv4/v6 pairing), plus stateful
  `TLSStreamAssembler`, `HTTPStreamAssembler`, and `SSHStreamAssembler` actors
  (or `StreamAssembler` for all three over one TCP reassembly).
- **Memory safety as a tested invariant**: bounds-checked reads that throw,
  never trap, backed by fuzz suites. GoPacket recovers from panics instead.
- **Structured concurrency**: backpressured `AsyncSequence` capture with
  cancellation and Swift 6 actor-isolated reassembly (each actor wraps a
  synchronous `Engine` for single-threaded or embedded use).
- **DNS rdata & ICMP ergonomics**: decoded TXT/MX/SRV/SOA/CAA/SVCB/HTTPS/EDNS0
  plus DNS-over-TCP framing, and quoted-flow recovery from truncated ICMP errors.

## Feature matrix

| GoPacket component | What it is | SwiftPacket 0.5.6 status |
|---|---|---|
| core: Packet/Layer/lazy decode | decode model | ✅ have (`Packet`, `LayerIterator`, `layers(ofType:)`, `lastLayer(_:)`) |
| core: `DecodeFailure`-style recovery | partial packets survive | ✅ have |
| core: `flows.go` — `Endpoint`/`Flow` | hashable 5-tuple keys | ✅ have (`Endpoint`/`Flow`/5-tuple `ConnectionKey`) |
| core: `parser.go` — `DecodingLayerParser` | allocation-free repeated decode | ✅ have (`StackDecoder`, ~2.9M pkt/s) |
| core: `Packet.Dump()` | hex + per-layer dump | ✅ have (`Packet.hexDump()`) |
| core: `writer.go` — serialization | build packets | ✅ ~48 `SerializableLayer` conformances with public craft initializers & tunneled checksums |
| `layers/` (~68 files) | protocol decoders | ✅ ~60+ protocols incl. IPv6 ext headers, IP-in-IP/6in4, Geneve, L2TP, ERSPAN I/II/III, RUDP, SCTP chunks + CRC-32C, Radiotap bits 0–19, 802.11 management IEs/WDS/QoS, WireGuard, RADIUS, SIP, GTPv1, BFD, Syslog, NetFlow, sFlow, BGP, Modbus/TCP, QUIC |
| `pcap/`: live capture, offline, BPF | libpcap binding | ✅ have (incl. `setDirection`, `availableDatalinks`, `setDatalink`, `statistics`, `send`, `close`, `Interface.addresses`) |
| `pcap/`: monitor mode, timestamp sources, buffer size | capture tuning | ✅ have (`CaptureConfig`: `monitorMode`, `bufferSize`, `timestampPrecision`, `timestampSource`) |
| `pcapgo/`: pure-Go classic pcap & pcapng I/O | libpcap-free file I/O | ✅ have (`CaptureFileReader` streaming mmap + `CaptureFileWriter` multi-IDB, comments, ISB, NRB, DSB, and in-memory `encode`) |
| `tcpassembly/` + `reassembly/` | TCP stream reassembly | ✅ have (`TCPReassembler` with `OverlapPolicy` + bidirectional `TCPConnectionAssembler`) |
| `ip4defrag/` | IPv4 defragmentation | ✅ have (`IPDefragmenter` for IPv4 + IPv6 with `firstWins`/`lastWins`/`bsd`/`linux` `OverlapPolicy`) |
| `afpacket/` | native Linux AF_PACKET + fanout | ✅ have (`AFPacketCapture`, TPACKET_V3 ring, all `AFPacketFanoutMode`s, HW VLAN tag re-insertion) |
| `macs/` | MAC OUI → vendor database | ✅ have (`SwiftPacketOUI` with MA-L/MA-M/MA-S longest-prefix lookup) |
| `bytediff/` | packet byte diffing | ✅ have (`ByteDiff.diff` & `ByteDiff.format`) |
| `bsdbpf/` | direct `/dev/bpf` on BSD/macOS | ❌ non-goal (libpcap uses `/dev/bpf` natively) |
| `pfring/` | PF_RING binding | ❌ non-goal (commercial niche) |
| `routing/` | Linux route-table lookup | ❌ deferred until a consumer needs it |
| Legacy/niche layers (`FDDI`, `USB`, `LCM`, `CTP`, `ASF/RMCP`) | niche protocols | ❌ non-goal unless requested |

## Plan of action

Phases continue the README roadmap numbering. Ordered by value-to-effort for
a network monitor; each phase is independently shippable.

### Phase 9 — Monitor-critical capture plumbing ✅ done

1. **Capture statistics** — ✅ `LiveCapture.statistics() -> CaptureStatistics`
   (`pcap_stats`), and `AFPacketCapture.statistics()` (`PACKET_STATISTICS`),
   with a `dropRate` convenience.
2. **Packet injection** — ✅ `LiveCapture.send(_:)` (`pcap_inject`) and
   `AFPacketCapture.send(_:)`. Pair with `Packet.serializedData(_:)` to craft
   and emit frames.
3. **Flow/Endpoint model** — ✅ `Endpoint` (mac/ipv4/ipv6/port), `Flow`
   (directional, with `reversed`/`canonical`), `Packet.linkFlow` /
   `networkFlow` / `transportFlow`, and `ConnectionKey` — a canonical 5-tuple
   that folds both directions of a conversation to one bucket.
4. **`Packet.hexDump()`** — ✅ per-layer legend + classic hex/ASCII dump;
   `Data.hexDump()`; `dump-pcap -x`.
5. **Capture tuning** — ✅ `CaptureConfig.monitorMode` (`pcap_set_rfmon`) and
   `bufferSize` (`pcap_set_buffer_size`), plus AF_PACKET ring sizing. The
   timestamp-source selector (`pcap_set_tstamp_type`) is deferred.

### Phase 10 — Reassembly & defragmentation ✅ done

1. **IP defragmentation** — ✅ `IPDefragmenter` (actor), keyed by
   (src, dst, id, proto), overlap first-fragment-wins, per-datagram byte/
   fragment caps, time + count eviction. Returns `passThrough` / `incomplete`
   / `reassembled(Packet)` (reassembled datagrams are re-decoded).
2. **IPv6 fragment support** — ✅ `IPv6Fragment` layer + decoder (next-header
   44), reassembled by the same engine.
3. **TCP stream reassembly** — ✅ `TCPReassembler` (actor): per-direction
   (`TCPStreamKey`) sequence tracking, out-of-order buffering,
   overlap/retransmit trimming, 32-bit wraparound, gap ("skip") reporting on
   `flush(force:)`, SYN adoption / mid-stream start, FIN/RST teardown, idle
   eviction. Returns `[TCPSegmentDelivery]` (a pull model rather than a
   delegate, keeping ordering explicit under Swift concurrency).
4. **TLS session helper** — ✅ `TLSStreamAssembler`: drives a `TCPReassembler`
   and re-parses each direction's stream, emitting `TLSHandshakeEvent`s for
   ClientHello / ServerHello / certificate chains — so a handshake spanning
   segments yields certificates with no consumer plumbing. Completes the
   ssl.log story end-to-end.

### Phase 11 — File formats without libpcap ✅ done

1. **Pure-Swift classic pcap reader/writer** — ✅ `CaptureFileReader` /
   `CaptureFileWriter` handle both byte orders and both magic numbers (µs and
   ns precision) and tolerate a truncated tail. libpcap-free, so file-only
   consumers need no system library; the libpcap-backed `PcapFileReader` /
   `PcapFileWriter` remain for those who want them. Cross-checked both ways
   against libpcap in the test suite, and the output is read by `tcpdump`.
2. **pcapng reader/writer** — ✅ SHB / IDB / EPB / SPB blocks, per-interface
   link types and `if_tsresol` timestamp resolutions, both byte orders. The
   writer emits one interface + Enhanced Packet Blocks; `tcpdump -r` reads the
   result. (Multi-interface *writing* and ISB stats are a future nicety.)

### Phase 12 — Decode performance parity ✅ done

1. **`StackDecoder`** — ✅ the `DecodingLayerParser` analogue. Decodes the hot
   layers (Ethernet, loopback, IPv4/IPv6, ARP, TCP, UDP, ICMPv4/v6) into
   concrete value slots on a reusable `DecodedStack` — no `any Layer` boxing,
   no per-packet array allocation. Layers outside that set fall back to the
   registry and collect (boxed) in `DecodedStack.overflow`, so correctness
   never depends on a layer being "fast". The hot decoders each expose a
   `decodeValue` returning `(Self, NextDecode)`; their `LayerDecoder.decode`
   wraps it, so the boxed and unboxed paths share one implementation.
2. **Benchmark** — ✅ a dependency-free `packet-bench` executable (`swift run
   -c release packet-bench`). On an Apple Silicon laptop it decodes an
   Ethernet/IPv4/TCP frame at **~2.2M packets/sec** via `StackDecoder` vs
   ~1.1M/sec via `Packet.decode` — a **~1.97×** speedup, both above the 1M/sec
   goal. (A `swift-benchmark` dependency was avoided in favor of a
   zero-dependency harness with warmup and an anti-elision sink.)

### Phase 13 — Layer breadth ✅ Groups A & C done; B/D deferred

- **Group A (LAN/enterprise)** — ✅ done. Structured **NDP** (Router/Neighbor
  Solicitation & Advertisement, Redirect, with options: link-layer addresses,
  prefix information, MTU) and **MLDv1/v2** (queries and multicast-address
  records) as `ICMPv6` accessors; **CDP** (TLVs, auto-routed from LLC/SNAP with
  the Cisco OUI); **EAP** (message bodies, auto-routed from EAPOL EAP-Packet);
  **OSPFv2** (common header + Hello body). IGMPv3 query/record fields already
  landed in Phase 8's `IGMP`. (OSPFv3 is left for later — different header.)
- **Group C (wireless)** — ✅ done. **Radiotap** (presence bitmap, channel
  frequency, antenna signal) chaining to **802.11 / `Dot11`** (frame
  control/type/subtype, addresses, DS flags; data frames route to LLC). Wired
  to `DLT_IEEE802_11` and `DLT_IEEE802_11_RADIO`. Full management-frame body
  parsing and Prism headers are out of scope for now.
- **Serialization breadth** — ✅ `SerializableLayer` for `Dot1Q` (VLAN), GRE,
  VXLAN, DHCPv4/v6, NTP (ICMPv4/v6 already conformed); round-trip tested.
- **Group B (on demand)** — ⬜ deferred: SIP, RADIUS, GTPv1-U, sFlow, BFD,
  Modbus/TCP, RUDP, ERSPAN Type I/III. Each is a self-contained decoder to add
  when a consumer needs it.
- **Group D (explicit non-goals unless requested)** — FDDI, CTP, ASF/RMCP
  (IPMI), USB, LCM.

### Phase 14 — Capture backends & ecosystem ✅ done (Phase 2 ring deferred)

1. **AF_PACKET native backend** — ✅ `AFPacketCapture` (Linux): raw socket,
   promiscuous mode, ns timestamps, `PACKET_FANOUT`, packet injection,
   `PACKET_STATISTICS`, and tcpdump filters via `SO_ATTACH_FILTER`, delivered
   through a `TPACKET_V3` mmap ring (with a plain-socket fallback). Kernel
   structs isolated in the `CLinuxPacket` C shim. See [AFPacket.md](AFPacket.md).
2. **OUI vendor lookup** — ✅ `SwiftPacketOUI` (opt-in library):
   `MACAddress.vendor` / `OUIDatabase`, backed by a generated ~2 MB binary
   table from the IEEE registry (via Wireshark's `manuf`), memory-mapped and
   binary-searched with IEEE longest-prefix semantics (MA-S/MA-M/MA-L).
   Regenerate with `Sources/SwiftPacketOUI/Resources/generate-oui.py`.
3. **Examples** — ✅ `live-dump` (live capture with per-MAC vendor
   annotation).

### Status

All practical GoPacket parity gaps are **closed** (~93–95% practical parity,
~90% strict surface-area parity excluding non-goals `pfring`, `bsdbpf`,
`routing`, and legacy FDDI/CTP/IPMI/USB/LCM):

- **Serialization breadth**: ~48 `SerializableLayer` conformances with public
  crafting initializers and checksum/length fix-up across L2–L7 and tunnels.
- **Protocol depth**: Radiotap bitfields 0–19, 802.11 management IEs/WDS/QoS,
  SCTP DATA/INIT/SACK chunk decoders + CRC-32C validation, Geneve, L2TP,
  ERSPAN Type III, RUDP, IPv6 extension headers, QUIC Initial decryption, and
  all Group B protocols (WireGuard, RADIUS, SIP, GTPv1, BFD, Syslog, NetFlow,
  sFlow, BGP, Modbus/TCP).
- **Capture & pcapng**: `LiveCapture` direction & datalink selection,
  `AFPacketCapture` selectable fanout modes + Linux HW VLAN tag re-insertion,
  pcapng NRB & DSB read/write, and in-memory `CaptureFileWriter.encode(...)`.
- **Reassembly & utilities**: `IPDefragmenter.OverlapPolicy`
  (`firstWins`/`lastWins`/`bsd`/`linux`), `TCPReassembler.OverlapPolicy`,
  bidirectional `TCPConnectionAssembler`, and `ByteDiff`.
