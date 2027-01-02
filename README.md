# SwiftPacket

A packet capture, decoding, and serialization library for macOS and Linux,
written in idiomatic Swift 6. Spiritually a Swift analogue of Google's
[GoPacket](https://github.com/google/gopacket).

> **Version 0.12.0** — a complete, tested capture → decode → serialize → filter
> pipeline with GoPacket-class protocol breadth, QUIC/DTLS/HTTP2/TLS decryption,
> JA4-family fingerprints, zero-copy capture & fast-path decoding, on macOS 13+
> and Linux (Swift 6 toolchain + libpcap).

## Installation

Add SwiftPacket to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/descendency/SwiftPacket.git", from: "0.12.0")
]
```

and list `"SwiftPacket"` among your target's dependencies. That umbrella
product re-exports the core, capture and reassembly modules. Add the optional
`SwiftPacketOUI` product separately for vendor lookup.

To pull in less, depend on one of the focused products instead:

| Product | Contents | Needs libpcap |
|---|---|---|
| `SwiftPacket` | Core, capture and reassembly, plus `ParallelPipeline`, `ContinuousArchive` and `QueueProfiler` | yes |
| `SwiftPacketCore` | Byte readers/writers, addresses, `Packet` / `Layer` / `DecoderRegistry` / `StackDecoder`, every protocol decoder, serialization and checksums, fingerprints, TLS/QUIC decryption, `LinkType`, `CaptureInfo` / `CapturedPacket`, `PacketSource` / `PacketSequence`, and the pure-Swift pcap/pcapng `CaptureFileReader` / `CaptureFileWriter` | **no** (no C dependencies at all) |
| `SwiftPacketCapture` | `LiveCapture`, `AFPacketCapture` (Linux), libpcap-backed `PcapFileReader` / `PcapFileWriter`, `BPFProgram` / `MultiLinkBPFProgram`, `Devices` / `Interface`, `CaptureConfig`, `CaptureStatistics`, `PcapError` | yes |
| `SwiftPacketReassembly` | `IPDefragmenter`, `TCPReassembler`, `TCPConnectionAssembler`, `TLSStreamAssembler`, `HTTPStreamAssembler`, `SSHStreamAssembler`, `StreamAssembler` (actors, each with a synchronous `.Engine`) | no |
| `SwiftPacketOUI` | MAC OUI vendor lookup (depends on `SwiftPacketCore` only) | no |

For example, a tool that only decodes bytes or reads capture files can use
`.product(name: "SwiftPacketCore", package: "SwiftPacket")` and
`import SwiftPacketCore`, and builds on a machine with no libpcap headers.
(`SwiftPacketCore` still uses CryptoKit on Apple platforms and
[swift-crypto](https://github.com/apple/swift-crypto) on Linux for
fingerprint hashes and QUIC/TLS decryption.)

## Examples

Three runnable command-line tools ship with the package:

```sh
# List capture interfaces (no privileges needed).
swift run list-interfaces

# Decode every packet in a file, optionally filtered.
swift run dump-pcap capture.pcap "udp port 53"

# Capture live, annotating MAC addresses with their OUI vendor (needs privileges).
sudo swift run live-dump en0 "tcp port 443"
```

## Parallel monitoring

Use the `SwiftPacket` product with version 0.6.0 or later for parallel processing.
The serial readers and engines remain available.

```swift
import SwiftPacket

func analyze(_ source: any PacketSource) async throws {
    let pipeline = try ParallelPipeline()
    let report = try await pipeline.run(source: source, transform: { $0 }) { batch, _ in
        for event in batch { print(event.index, event.value.stream) }
    }
    print(report.packets, report.flows.count)
}
```

The default pipeline runs four workers with eight batches of up to 2,048
packets in flight. Each worker owns its flow and reassembly state. The
transform runs concurrently and the consumer receives events in capture order.
Use a dedicated `CaptureFileWriter` for one output file or a `ContinuousArchive`
for rotating PCAP segments. Call `finish()` on the archive even after a failure.

See [Parallel monitoring](Docs/ParallelPipeline.md) for limits, failure
handling, replay benchmarks and optional queue profiling.

## Vendor lookup

The optional `SwiftPacketOUI` library resolves a MAC address to its registered
vendor using the IEEE OUI registry (bundled as a generated table):

```swift
import SwiftPacket
import SwiftPacketOUI

MACAddress([0x00, 0x1B, 0x63, 0, 0, 1])?.vendor  // "Apple, Inc."
```

## Flows, statistics, and injection

```swift
let capture = try LiveCapture(interface: "en0")
for try await captured in capture.packets() {
    let packet = captured.decoded(using: .standard)
    // A canonical 5-tuple that keys both directions of a connection alike:
    if let key = packet.connectionKey { flowTable[key, default: 0] += 1 }
}
let stats = try capture.statistics()   // received / dropped counters
print(stats.dropRate)

// Craft and inject a frame:
try capture.send(packet.serializedData())
```

## Capture sources

`LiveCapture`, `PcapFileReader`, `AFPacketCapture` (Linux) and the pure-Swift
`CaptureFileReader` all conform to `PacketSource`, so generic code
(`some PacketSource` / `any PacketSource`) gets three ways to read from any of
them:

```swift
func consume(_ source: any PacketSource) async throws {
    for try await captured in source.packets() { … }               // owned packets
    for try await batch in source.packetBatches(maxCount: 64) { … } // [CapturedPacket]
    var stack = DecodedStack()                                       // zero-copy, see Fast path
    while try await source.forEachBorrowedPacket(maxCount: 64, state: &stack, { view, stack in
        decoder.decode(view, into: &stack)
    }) > 0 {}
}
```

Optional capabilities are small refinement protocols that generic code can
ask for: `ClosablePacketSource` (`close()`; every built-in source),
`FilterablePacketSource` (`setFilter(_:)`; the libpcap and `AF_PACKET`
sources) and `StatisticsReportingPacketSource` (`statistics()`; `LiveCapture`
and `AFPacketCapture`).

The lifecycle is the same for every source:

- **Single pass, one cursor.** `packets()`, `packetBatches` and borrowed reads
  all draw from the same position; calling `packets()` twice does not restart
  the source, and each packet goes to exactly one reader. Leaving a loop early
  loses nothing: the next read continues with the next packet.
- **End of source** is `nil` from an iterator and `0` from
  `forEachBorrowedPacket`, and stays that way.
- **Cancellation ends the source**: the read returns end of source (no
  `CancellationError`), packets a sequence had read ahead are discarded, and
  later reads also end. An idle libpcap capture wakes at once, an idle
  `AF_PACKET` capture within its poll interval.
- **Read errors** throw after every packet read before the error has been
  delivered, so a savefile cut off mid-packet still yields its whole packets.
- **`close()`** releases the handle, socket or file mapping early; reads after
  it end immediately and handle operations throw `PcapError` `.handleClosed`.
  A borrowed-read body may close its own source (the current view stays
  valid until the body returns), but should not call other operations on a
  libpcap or `AF_PACKET` source: the body runs on that source's read queue.

## Fingerprints & app-layer framing

TLS and SSH handshakes yield JA3/JA4 and HASSH fingerprints; connections yield
a Community ID (v1) that correlates with Zeek/Suricata. HTTP and SSH have
stateless framers for stream consumers to build on:

```swift
tls.clientHello?.ja4               // "t13d1516h2_…_…"
sshKexInit.hassh                   // "ec7378c1a92f5a8d…"
packet.communityID()               // "1:LQU9qZlK+B5F3KDmev6m5PMibrg="

if case let .message(head) = HTTPFramer.parse(streamBytes) {
    head.host; head.bodyFraming    // .length(n) / .chunked / .untilClose
}
SSHIdentification.parse(bytes)?.softwareVersion   // "OpenSSH_9.6p1"
```

Checksums validate against the pseudo-header (`packet.isTransportChecksumValid`,
`ipv4.isChecksumValid`), and addresses round-trip both ways
(`IPv6Address(string: "2001:db8::1")`).

## Reassembly

Fragmented datagrams and TCP streams reassemble through assemblers you feed
every packet. The `TLSStreamAssembler` completes the story for TLS — it
recovers a certificate chain even when the handshake is split across many TCP
segments:

```swift
let tls = TLSStreamAssembler()
for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)
    for event in await tls.process(packet) where event.discovery == .certificates {
        for cert in event.tls.certificates {
            print(cert.subject.commonName ?? "?", cert.sha256Fingerprint)
        }
    }
}

// Lower-level building blocks are available too:
let defrag = IPDefragmenter()          // IPv4/IPv6 defragmentation
let streams = TCPReassembler()         // ordered per-direction byte streams
let pairs = TCPConnectionAssembler()   // client↔server pairing
// … plus HTTPStreamAssembler and SSHStreamAssembler.
```

To recover more than one of HTTP, TLS and SSH, use a `StreamAssembler`. It
gives the same events as the separate assemblers but reassembles TCP only once:

```swift
let all = StreamAssembler(configuration: .init(ssh: nil))   // HTTP and TLS
for event in await all.process(captured) {
    switch event {
    case .http(let http): print(http.message.kind, http.body.count)
    case .tls(let tls): print(tls.tls.serverName ?? "-")
    case .ssh: break
    }
}
```

Pass a `CapturedPacket` directly for stream-only work. The engine also accepts
a `BorrowedPacketView` inside the capture callback. Both use standard routes
and skip packet application decoding. If you already decoded a packet or
stack, pass it instead. The composite and TLS assemblers reuse a complete
packet TLS parse when it exactly matches the first assembled bytes. Partial,
overlapping or reordered input that changes those bytes goes through the
stream parser.

**Synchronous engines.** Each of the seven assemblers is an `actor` wrapping a
synchronous value type, `IPDefragmenter.Engine`, `TCPReassembler.Engine`,
`TCPConnectionAssembler.Engine`, `TLSStreamAssembler.Engine`,
`HTTPStreamAssembler.Engine`, `SSHStreamAssembler.Engine` and
`StreamAssembler.Engine`, with the same results. The actor does one hop per call. A single-threaded decode loop, or a
larger engine that wants reassembly inside its own state, uses the engine
directly with no `await`. The stream engines store a `TCPReassembler.Engine`
inline, and the sink-style `process(_:into:)` overloads append to an array you
reuse:

```swift
var http = HTTPStreamAssembler.Engine()
var events: [HTTPStreamEvent] = []
for captured in try CaptureFileReader(contentsOf: url).parsedPackets {
    events.removeAll(keepingCapacity: true)
    http.process(captured.decoded(using: .standard), into: &events)
    for event in events { print(event.message.kind, event.body.count) }
}
let pending = http.close()
```

Engines are `Sendable` values with no locking. Don't mutate one from two
threads at once: put it behind your own isolation, or use the actor.

**Time comes from the packets.** Timeouts (`streamTimeout`,
`reassemblyTimeout`) are measured in packet time, as `Int64` nanoseconds since
the epoch. A packet decoded from a `CapturedPacket` uses its capture
timestamp unless you pass `now:` / `nowNanoseconds:`, so replaying an old
capture ages streams by the capture's own clock. A packet without metadata
uses the latest time the engine has seen. `flush()` and `close()` with no time
do the same. The wall clock is used only before the first timestamp arrives.
An engine's clock is the maximum time it has seen, so an out-of-order or merged
capture can't underflow an idle check or evict everything at once. It moves
back only after 16 times in a row that are more than the timeout behind it, so
one bogus far-future timestamp can't switch off idle eviction.

**`DecodedStack` input.** Every engine also takes a `DecodedStack` filled by
`StackDecoder`, so you can feed it from the fast path:

```swift
// Called inside a borrow callback: `view` is valid only until it returns.
func handle(_ view: borrowing BorrowedPacketView) {
    decoder.decode(view, into: &stack)                     // a reused DecodedStack
    for delivery in tcp.process(stack, ownership: .borrowed) {
        consume(delivery.data)          // aliases the receive buffer: use it now
    }
}
```

To feed an engine from a capture source, pass it (with the stack) as the
`state` of `forEachBorrowedPacket(maxCount:state:_:)`; see *Fast path*. No
lock is needed: the state is moved to the reading thread and back. With
`CaptureFileReader`'s synchronous `forEachBorrowedPacket(maxCount:_:)` the
engine can simply be a local variable.

Bytes an engine keeps between calls (out-of-order segments, IP fragments) are
copied under `.borrowed`, the default. Use `.owned` when the stack was decoded
from a `CapturedPacket` or from `Data`, and the engine keeps zero-copy slices
instead. Delivered TCP bytes are slices of the packet, so index
`delivery.data` from `startIndex`.

Each table cap (`maximumStreams`, `maximumDatagrams`) evicts the least
recently active entry in O(1). The HTTP, TLS and SSH engines drop their own
state for a stream the cap evicts.

**Closes and port reuse.** Ended streams are remembered for `streamTimeout`, so
the final ACK and late retransmits don't start a new stream. A SYN with a new
initial sequence number on ports still in use ends the old stream and starts
another.

## Native AF_PACKET capture (Linux)

For high-rate or multi-core capture, `AFPacketCapture` (Linux only) reads from
a memory-mapped `TPACKET_V3` ring and supports kernel `PACKET_FANOUT` load
balancing — several instances on the same interface share its traffic across
cores, which libpcap's portable API cannot express. Filters still use tcpdump
syntax. `LiveCapture` (libpcap) remains the cross-platform default. See
[Docs/AFPacket.md](Docs/AFPacket.md).

Both read `CaptureConfig`. Options only libpcap uses (`immediate`,
`bufferSize`, `monitorMode`, `timestampPrecision`, `timestampSource`) and the
`AF_PACKET` ring geometry (`afPacket: .init(blockSize:blockCount:)`) are
documented per backend; out-of-range values throw `.invalidConfiguration`
when the capture is opened:

```swift
let config = CaptureConfig(
    snapshotLength: 2048, timestampSource: .adapter,
    afPacket: .init(blockSize: 1 << 22, blockCount: 64))
```

## Filtering

```swift
// Kernel-side: only matching packets are read.
let reader = try PcapFileReader(path: "capture.pcap")
try reader.setFilter("tcp port 443")

// Generic code can ask for the capability:
if let filterable = source as? any FilterablePacketSource {
    try filterable.setFilter("udp port 53")
}

// Userspace: test any packet against a compiled program (no privileges needed).
let dnsFilter = try BPFProgram("udp port 53")
for try await captured in reader.packets() where dnsFilter.matches(captured) {
    // …
}
```

## Errors

Capture errors are typed, so code can react without parsing messages:

```swift
do {
    let capture = try LiveCapture(interface: "en0")
    try capture.setFilter(userExpression)
} catch let error as PcapError {
    switch error.kind {
    case .permissionDenied: print("needs capture privileges")
    case .noSuchDevice: print("no such interface")
    case .filterCompileFailed: print("bad filter: \(error.message)")
    default: print(error)  // new kinds may be added; keep a default
    }
}
```

`PcapError.kind` covers permission and promiscuous-permission denial, missing
or down interfaces, unsupported monitor mode and timestamp settings,
activation misuse, filter compile and install failures, closed handles,
unsupported operations (statistics or injection on a savefile), missing,
unreadable, or invalid files, I/O, and invalid configuration. `message` keeps
libpcap's text and `code` the raw status (or, for `AF_PACKET`, the negated
`errno`). On macOS, when libpcap reports a generic activation failure with
`EPERM` or `EACCES`, `LiveCapture` reports `.permissionDenied` and preserves
the original status. `PcapError.Kind(pcapStatus:)` alone maps generic errors
to `.other`.
The pure-Swift file I/O throws `CaptureFileError` (`.fileNotFound`,
`.cannotOpen`, `.unrecognizedFormat`, `.truncatedHeader`, `.malformed`) and
`CaptureFileWriteError`.

Decoding never throws: a decoder error becomes a trailing `DecodeFailure`
layer. `packet.failedLayerType` (also on `DecodedStack` and the failure itself)
names the layer whose decoder failed, and `DecodeFailure.decodingError` gives
the typed `DecodingError`.

## Lazy decoding

```swift
// Decodes only as far as the transport layer — never touches the payload.
if let udp = captured.firstLayer(UDP.self, using: .standard) {
    print(udp.sourcePort, "->", udp.destinationPort)
}
```

## Fast path

For throughput-bound loops, `StackDecoder` decodes the common stack into a
reusable `DecodedStack` with no per-packet allocation — roughly twice as fast
as `Packet.decode` on Ethernet/IPv4/TCP:

```swift
let decoder = StackDecoder()
var stack = DecodedStack()          // reused across packets
for try await captured in reader.packets() {
    decoder.decode(captured, into: &stack)
    if let tcp = stack.tcp { tally(tcp.destinationPort, at: stack.timestampNanoseconds!) }
}
```

To defer TLS to reassembly while keeping DNS, QUIC and other packet
applications, configure the registry once outside the loop.

```swift
let registry = DecoderRegistry.standard.selectingApplications(.excluding([.tls]))
let decoder = StackDecoder(registry: registry)
```

Use `.only([.dns])` for DNS plus lower layers or `.none` for headers and
opaque payloads. The default remains `.all`. The same registry works with
`captured.decoded(using:)` and `captured.lazyLayers(using:)`.

For the last bit of speed, skip the copy out of the capture buffer as well:
`forEachBorrowedPacket(maxCount:state:_:)` lends up to `maxCount` packets per
call as `BorrowedPacketView`s pointing into libpcap's buffer, the
`TPACKET_V3` ring, or the memory-mapped file. The body may run on the
source's private read queue, so it is `@Sendable`; the mutable state the loop
needs is passed as `state` instead of being captured. It is moved to the
reading thread, handed to the body `inout`, and moved back into your local
variable before the call returns (also when it throws). Nothing copies it and
nothing else can reach it meanwhile, so no lock is needed:

```swift
let decoder = StackDecoder()
var state = (stack: DecodedStack(), engine: TCPReassembler.Engine(), bytes: 0)
while try await source.forEachBorrowedPacket(maxCount: 64, state: &state, { view, state in
    decoder.decode(view, into: &state.stack)
    // .borrowed: the engine copies whatever it keeps past this call.
    for delivery in state.engine.process(state.stack, ownership: .borrowed) {
        state.bytes += delivery.data.count
    }
}) > 0 {}
```

A view, and every `Data` slice decoded from it, is valid only until the body
returns for that packet; copy what must outlive it (`view.toCapturedPacket()`).
`CaptureFileReader` reads its file without any thread hop, so it also has a
synchronous `forEachBorrowedPacket(maxCount:_:)` whose body is an ordinary
closure that can use any local variable. It is the fastest way to read a
capture:

```swift
var stack = DecodedStack()
var engine = TCPReassembler.Engine()
try CaptureFileReader(contentsOf: url).forEachBorrowedPacket { view in
    decoder.decode(view, into: &stack)
    _ = engine.process(stack, ownership: .borrowed)
}
```

Measure it yourself: `swift run -c release packet-bench` (the `borrowed`
lines).

The fast path stays on for customized registries: routing (what comes after
Ethernet, IP, UDP, TCP) is resolved through the registry's tables, with the
untouched standard tables still resolved by static switches, and registering
a decoder for a *new* layer type keeps the inline decoders. Only replacing the
decoder for one of the inline layers (Ethernet, IPv4/IPv6, TCP, UDP, …) sends
every layer through the registry.

## Extending decoding

Routing is data on the registry, not code in the decoders. Copy
`DecoderRegistry.standard` and add routes by EtherType, IP protocol number,
or UDP/TCP port, or a payload sniffer that recognizes your protocol's bytes:

```swift
extension LayerType {
    // Ids are derived from the identifier (FNV-1a), outside SwiftPacket's
    // reserved range 0..<65536, and stable across processes and platforms.
    static let modbus = LayerType(identifier: "com.example.modbus", name: "Modbus", category: .application)
}

var registry = DecoderRegistry.standard
registry.register(.modbus, decoder: ModbusDecoder())
registry.route(tcpPort: 502, to: .modbus)
registry.route(udpPort: 9999, to: .myProto)
registry.route(etherType: EtherType(rawValue: 0x88B5), to: .myProto)
registry.removeRoutes(udpPort: 53)                 // DNS port now decodes as Payload
registry.addUDPSniffer(PayloadSniffer(name: "myproto", layerType: .myProto) { payload, _, _ in
    payload.starts(with: [0x4D, 0x59, 0x50, 0x31])
})

let packet = captured.decoded(using: registry)     // StackDecoder(registry:) honours it too
```

Third-party decoders can route through the same tables by returning
`.etherType(_:_:)`, `.ipProtocol(_:_:)`, `.udpPorts(source:destination:_:)`, or
`.tcpPorts(source:destination:_:)` as their next decode. The DocC article
*Extending decoding* covers precedence and sniffer phases.

## TLS & certificates

TCP payloads that begin with a well-formed TLS record header decode as a
`TLS` layer automatically — SNI, ALPN, JA3/JA3S, and (for TLS ≤ 1.2)
certificate chains:

```swift
if let tls = packet.layer(TLS.self) {
    tls.serverName                       // "example.com" (SNI)
    tls.clientHello?.ja3                 // "0dcde0fb73b656fd…"
    if let cert = tls.certificates.first {
        print(cert.subject.commonName ?? "?", cert.notAfter, cert.sha256Fingerprint)
    }
}

// A handshake flight that spans TCP segments (certificate chains usually do)
// can be parsed from the reassembled stream, or certificates parsed directly:
let tls = try TLSDecoder.parse(reassembledStreamBytes)
let cert = try X509Certificate(der: derBytes)

// Whether a certificate was revoked: an OCSP answer, from HTTP or stapled to a handshake.
if let answer = OCSPResponse(der: responseBody)?.answers.first {
    print(answer.certificate.serialNumberHex, answer.status)
}
```

## ICMP error correlation

ICMP error messages expose the packet that triggered them:

```swift
if let icmp = packet.layer(ICMPv4.self), icmp.isError {
    icmp.quotedFlow      // 5-tuple of the original packet, even from truncated quotes
    icmp.quotedPacket(using: .standard)  // full decode of the quoted bytes
}
```

## Reading & writing capture files (no libpcap)

`CaptureFileReader` and `CaptureFileWriter` handle classic pcap **and** pcapng
in pure Swift, so file-only tools need no system library. They live in
`SwiftPacketCore`, so `import SwiftPacketCore` is enough:

```swift
// Reads pcap or pcapng, autodetected; each packet carries its own link type.
let reader = try CaptureFileReader(contentsOf: url)
for try await captured in reader.packets() {
    print(captured.decoded(using: .standard).summary)
}

// Write pcapng (or .pcap) with microsecond or nanosecond timestamps.
let writer = try CaptureFileWriter(
    url: out, linkType: .ethernet, format: .pcapng, timestampPrecision: .nanosecond)
for packet in packets { try writer.write(packet) }
try writer.flush()  // optional: reports I/O errors, which close() does not
writer.close()
```

A packet lent by a borrowed read can be written as it is: `try writer.write(view)`.

The writer keeps up to 64 KiB of recent packets in memory. Call `flush()` when
another process should see them, or before the process may be killed.

The libpcap-backed `PcapFileReader`/`PcapFileWriter` remain available in
`SwiftPacketCapture`.

## Timestamps and capture metadata

Capture times are stored exactly, as integer nanoseconds since the Unix epoch
(`Int64`, covering 1677–2262). Every reader (classic pcap at either precision,
pcapng at any `if_tsresol`, libpcap, Linux `AF_PACKET`) and every writer works
in integers, so a nanosecond capture round-trips without loss.
`CaptureInfo.timestamp` is still there as a `Date`, but a `Date` only resolves
to about 120 ns for current dates, so prefer `timestampNanoseconds` for
ordering, arithmetic, and re-writing.

A packet decoded from a `CapturedPacket` keeps its capture metadata, so
downstream code needs nothing else:

```swift
for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)
    packet.timestampNanoseconds         // Int64? — exact
    packet.timestamp                    // Date? — convenience, lossy
    packet.captureInfo?.interfaceID     // lengths, pcapng interface/comment/direction
    packet.linkType                     // LinkType?
}
```

`captureInfo` and `linkType` are `nil` for packets decoded from bare bytes
(`Packet.decode(_:startingAt:using:)`) or built by hand, and serialization
ignores them. `DecodedStack` carries the same fields after
`StackDecoder.decode(captured, into:)`, and `CapturedPacket(packet)` turns a
decoded packet back into a capture.

`PcapFileReader` opens files at nanosecond precision (libpcap scales
microsecond files up exactly), `PcapFileWriter(path:linkType:timestampPrecision:)`
writes either precision, and `LiveCapture.timestampPrecision` reports what the
device actually delivers when `CaptureConfig.timestampPrecision = .nanosecond`
is requested.

## Usage

```swift
import SwiftPacket

let reader = try PcapFileReader(path: "capture.pcap")
for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)
    print(packet.summary)  // e.g. "Ethernet | IPv4 | UDP | DNS"

    if let ip = packet.layer(IPv4.self) {
        print(ip.sourceAddress, "->", ip.destinationAddress, ip.proto)
    }
    if let dns = packet.layer(DNS.self), let q = dns.questions.first {
        print("DNS query:", q.name)
    }
}
```

## Requirements

### macOS

- macOS 13 or later
- Swift 6 toolchain (Xcode 16 or a matching open-source toolchain)
- libpcap (ships with macOS; only `SwiftPacketCapture` uses it)

### Linux

- A Swift 6 toolchain ([swift.org](https://www.swift.org/install/) or the
  `swift:6` container images)
- libpcap development headers: `apt-get install libpcap-dev` (Debian/Ubuntu)
  or `yum install libpcap-devel` (RHEL/Fedora). Only `SwiftPacketCapture`
  (and so the `SwiftPacket` umbrella) needs them; `SwiftPacketCore`,
  `SwiftPacketReassembly`, and `SwiftPacketOUI` do not.
- Hashing in the TLS/X.509 path uses [swift-crypto](https://github.com/apple/swift-crypto)
  on Linux (CryptoKit on Apple platforms); SwiftPM handles this automatically.

## Build & test

```sh
swift build
swift test                                   # every test target
swift test --filter SwiftPacketCoreTests     # one target (or a suite, e.g. VRRPTests)
swift run -c release packet-bench            # decode / read / reassembly benchmarks
swift run -c release stage-bench --parallel  # bounded pipeline, serial control and policy comparisons
swift run -c release stage-bench --parallel --native   # libpcap borrowed batch comparison
swift run -c release stage-bench --parallel --sustain  # continuous million-frame replay
swift run -c release stage-bench --parallel --soak     # repeated synchronized replays
swift run -c release stage-bench --scale     # parallel synthetic replay, add --large for 100k frames
swift run -c release stage-bench --io        # capture encoding, synchronized output and checksum sizes
swift run -c release stage-bench --dispatch  # HTTP rejection, queueing, split headers and pipelining
swift run -c release stage-bench --selection # verify stream parity and compare decode policies
swift run -c release stage-bench             # every pipeline stage on its own, then together
Scripts/check-core-c-free.sh                 # on Linux without libpcap-dev: Core builds C-free
```

CI (`.github/workflows/ci.yml`) builds and tests every push on macOS
(Xcode 16.2, Swift 6.0) and on Linux with Swift 6.1 and 6.2 (the 6.2 leg is
the one that compiles the `#if compiler(>=6.2)` paths), runs the tests under
AddressSanitizer, builds in release, smoke-runs `packet-bench` and `stage-bench`, and builds
`SwiftPacketCore` in a container that has no libpcap installed.

Reading `.pcap` files needs no special permissions on either platform. Live
capture does:

- **macOS** — access to the BPF devices (`/dev/bpf*`): elevated privileges or
  a ChmodBPF-style permission grant, the same approach Wireshark uses.
- **Linux** — root, or grant the binary raw-socket capabilities:
  `sudo setcap cap_net_raw,cap_net_admin+eip <binary>`.

Live capture uses libpcap on both platforms (`LiveCapture`), or the native
`AF_PACKET` backend on Linux (`AFPacketCapture`); its design notes are in
[Docs/AFPacket.md](Docs/AFPacket.md).

## Project layout

```
Sources/
  SwiftPacketCore/        pure Swift, no C: decoding, protocols, serialization, capture files
    Decode/               Packet, Layer, LayerType, DecoderRegistry and routing, StackDecoder, ByteReader
    Protocols/            one file per protocol, by domain (see Protocols/README.md):
                          Link/ Network/ Transport/ Tunnel/ Wireless/ Routing/ Application/ Security/
    Serialize/            SerializeBuffer, ByteWriter, checksums and checksum validation
    Capture/              CapturedPacket, CaptureInfo, LinkType, PacketSource, pcap/pcapng reader & writer
    Utilities/            hexDump, ByteDiff
    SwiftPacketCore.docc/ the DocC catalog
  SwiftPacketCapture/     libpcap and AF_PACKET capture, PcapFileReader/Writer, BPF, PcapError
  SwiftPacketReassembly/  IPDefragmenter, TCP reassembly, TLS/HTTP/SSH stream assemblers
  SwiftPacket/            parallel monitoring, archiving and profiling, re-exports the three above
  SwiftPacketOUI/         MAC vendor lookup
  Cpcap/, CLinuxPacket/   C shims for libpcap and AF_PACKET
  list-interfaces/, dump-pcap/, live-dump/, packet-bench/, stage-bench/   example tools and benchmarks
Tests/
  SwiftPacketCoreTests/   mirrors the core: Decode/, Protocols/<Domain>/<Protocol>Tests.swift,
                          Serialize/ (including RoundTripTests, which covers every SerializableLayer),
                          Capture/, Utilities/, OUI/
  SwiftPacketCaptureTests/, SwiftPacketReassemblyTests/   one file per source type or feature
  SwiftPacketTests/       umbrella re-exports and cross-module integration tests
  SwiftPacketTestSupport/ shared fixtures and builders (package access)
Scripts/                  CI helper scripts
Docs/                     design notes
```

A new protocol goes in `Sources/SwiftPacketCore/Protocols/<Domain>/Name.swift`
with its decoder and, if it serializes, its `SerializableLayer` conformance;
its tests go in `Tests/SwiftPacketCoreTests/Protocols/<Domain>/NameTests.swift`,
and a new `SerializableLayer` needs a case in `RoundTripTests` (a test fails
until it has one).

## Roadmap

- [x] **Phase 0** — Project bootstrap: SwiftPM package, libpcap C bridge, CI, license, passing test.
- [x] **Phase 1** — Capture & file I/O foundation (`PacketSource`, libpcap backend, pcap read/write, async sequence).
- [x] **Phase 2** — Core decoding model (`Layer` protocol, `Packet`, bounds-checked reader, `LayerType` registry).
- [x] **Phase 3** — Protocol decoders (Ethernet, IPv4/IPv6, ARP, TCP/UDP/ICMP, DNS).
- [x] **Phase 4** — Serialization (`SerializeBuffer`, checksums, length fixup).
- [x] **Phase 5** — Filtering (BPF) & performance.
- [x] **Phase 6** — Hardening (fuzzing), DocC docs, examples, tagged release.
- [x] **Phase 7** — Monitor-grade decoding: uniform IP protocol access, ICMP quoted packets, structured DNS rdata (TXT/MX/SRV/SOA), TLS (SNI/ALPN/JA3) and X.509 certificate parsing.
- [x] **Phase 8** — GoPacket layer parity (practical set): 802.1Q/Q-in-Q, MPLS, LLC/SNAP, STP, LLDP, EAPOL, Linux SLL, pflog, GRE, VXLAN, EtherIP, ERSPAN II, PPPoE/PPP, IGMP, ESP/AH, SCTP, UDP-Lite, VRRP, DHCPv4/v6, NTP.
- [x] **Phase 9** — Monitor-critical capture plumbing: capture statistics, packet injection, `Flow`/`Endpoint`/`ConnectionKey`, `hexDump()`, RFMON & buffer-size tuning.
- [x] **Phase 10** — Reassembly: IPv4/IPv6 defragmentation (`IPDefragmenter`), TCP stream reassembly (`TCPReassembler`), and a `TLSStreamAssembler` that recovers certificates from handshakes spanning segments.
- [x] **Phase 11** — Pure-Swift capture-file I/O: `CaptureFileReader`/`CaptureFileWriter` read and write classic pcap (both byte orders, µs/ns) and pcapng, with no libpcap dependency.
- [x] **Phase 12** — Allocation-free `StackDecoder` fast path (~2× faster on the Ethernet/IPv4/TCP stack) + `packet-bench`.
- [x] **Phase 13** — Layer breadth: NDP/MLD (ICMPv6 accessors), CDP, EAP, OSPFv2, the Radiotap + 802.11 wireless stack, and serialization for VLAN/GRE/VXLAN/DHCP/NTP.
- [x] **Phase 14** — Native Linux AF_PACKET capture (`TPACKET_V3` ring + `PACKET_FANOUT`), OUI vendor lookup, `live-dump` example.

Full GoPacket parity is reached, plus on-demand protocols (WireGuard, RADIUS, SIP, GTPv1-U, BFD, Syslog, NetFlow, sFlow, BGP, Modbus, DNP3, MQTT, RFB, IRC, XMPP, and the enterprise, mail, and database framers). Gap analysis: [Docs/GoPacketParity.md](Docs/GoPacketParity.md).

## Documentation

API docs are provided as a DocC catalog. Build them with the
[Swift-DocC plugin](https://github.com/swiftlang/swift-docc-plugin):

```sh
swift package generate-documentation --target SwiftPacketCore
```

(The catalog lives in `SwiftPacketCore`, which owns nearly all the public
symbols; `SwiftPacket` itself is only a re-exporting umbrella.) Besides the
symbol reference it has articles on getting started, choosing a decode path
(with measured costs), bytes and lifetimes (slices, borrowed views,
`PacketBufferOwnership`), capture sources and errors, reassembly and packet
time, and extending decoding.

or in Xcode via **Product → Build Documentation**.

## License

BSD 3-Clause. See [LICENSE](LICENSE).
