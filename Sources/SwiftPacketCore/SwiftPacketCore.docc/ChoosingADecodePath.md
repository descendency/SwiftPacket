# Choosing a decode path

Pick between `Packet.decode`, `StackDecoder`, and lazy layers by what you
need from each packet.

## Overview

All three paths use the same decoders and the same ``DecoderRegistry``
routing, so they agree on what a packet contains (tests check that the
`StackDecoder` fast path matches `Packet.decode`). They differ in what they
allocate and in how you get at the layers.

| Path | Gives you | Cost per packet¹ | Use it for |
|---|---|---|---|
| `Packet.decode(_:startingAt:using:)`, `CapturedPacket.decoded(using:)` | A ``Packet``: an array of boxed `any Layer`, `layer(_:)` lookup, serialization | ~480 ns (Ethernet/IPv4/TCP), ~400 ns (UDP) | General inspection, crafting and re-serializing, anything that keeps packets |
| `StackDecoder` into a reused ``DecodedStack`` | Typed slots (`ethernet`, `ipv4`, `ipv6`, `tcp`, `udp`, …) plus `overflow` for other layers | ~150 ns (TCP or UDP), ~165 ns from a `CapturedPacket` | Hot loops over many packets: flow tables, counters, feeding reassembly |
| `CapturedPacket.lazyLayers(using:)`, `firstLayer(_:using:)` | Layers decoded one at a time as you iterate | Not measured by `packet-bench`; you pay only for the layers you reach | Stopping early, e.g. "is there DNS?" |

¹ `packet-bench` on Apple Silicon, release build: `Packet.decode`,
`Packet.decode UDP`, `StackDecoder`, `StackDecoder UDP`, and
`StackDecoder CapturedPacket`. Run `swift run -c release packet-bench` to
measure your own machine.

### Selecting application layers

Build the registry once and share it across decode paths.

```swift
let registry = DecoderRegistry.standard.selectingApplications(.only([.dns, .quic]))
let decoder = StackDecoder(registry: registry)
```

The default is `.all`. Use `.none` to stop at application boundaries or
`.excluding([.tls])` to defer TLS to stream reassembly. Disabled application
decoders leave the original payload opaque, including malformed bytes.
You lose packet-level fields and validation for those protocols. Tunnel
decoding and layer limits still apply. A selection replaces any previous
selection on the returned copy. Custom routes and sniffers retain priority,
and a disabled custom application leaves payload without retrying other routes.

### Packet.decode

The general path. Each layer is boxed as `any Layer` in `Packet.layers`, so
a typical three- or four-layer packet costs a few allocations. A
``Packet`` is a self-contained value: keep it, pass it between tasks, look
layers up by type, and serialize it back with `serializedData(options:)`.

```swift
let bytes = Data([
    0x45, 0x00, 0x00, 0x1C, 0x00, 0x01, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
    0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x02,
    0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
])
let packet = Packet.decode(bytes, startingAt: .ipv4, using: .standard)
if let udp = packet.layer(UDP.self) {
    print(packet.summary, udp.destinationPort)  // "IPv4 | UDP" 53
}
```

### StackDecoder and DecodedStack

`StackDecoder` writes into a `DecodedStack` you reuse. The common protocols
(Ethernet, loopback, 802.1Q, Linux SLL/SLL2, IPv4, IPv6, ARP, TCP, UDP,
ICMPv4, ICMPv6) are decoded inline into typed, unboxed slots, with no
`any Layer` boxes and no per-packet layer array; anything else (DNS, TLS, third-party layers) goes to
`overflow`. Registering a replacement decoder for one of those types turns
the inline fast path off for that registry (results stay the same, decoding
gets slower); registering decoders for other types keeps it.

```swift
let decoder = StackDecoder()
var stack = DecodedStack()
var synCount = 0
let reader = try CaptureFileReader(contentsOf: URL(fileURLWithPath: "capture.pcap"))
reader.forEachBorrowedPacket { view in
    decoder.decode(view, into: &stack)
    if stack.tcp?.syn == true, stack.tcp?.ack == false { synCount += 1 }
}
```

A `DecodedStack` decoded from a ``BorrowedPacketView`` aliases the view's
buffer; see <doc:BytesAndLifetimes>.

Reading the file this way is also the cheapest read path: about 200 ns per
packet *including* `StackDecoder` decoding (`CaptureFileReader borrowed`),
against about 340 ns for `packets()` plus `StackDecoder`
(`CaptureFileReader +decode`) and about 550 ns for libpcap's
`PcapFileReader` plus decoding.

### Lazy layers

`lazyLayers(using:)` returns a sequence that decodes the next layer only when
you ask for it. It suits filters that stop early:

```swift
func isDNS(_ captured: CapturedPacket) -> Bool {
    captured.firstLayer(DNS.self, using: .standard) != nil
}
```

Use `Packet.decode` instead once you need most of the layers anyway: the
lazy sequence does the same work per layer, just on demand.

### Decoding on several threads

Decoding uses no locks and no shared mutable state, so packets can be decoded
on as many threads as you like. To keep the threads from slowing each other
down:

- Give each thread its own `StackDecoder`, `DecodedStack`, and reassembly
  engines.
- Give each thread its own packet bytes. `Data` slices share their parent's
  reference count, so threads that decode slices of *one* large buffer (one
  in-memory capture, or a file opened with `copiesPacketData: false`) all
  update the same counter, and several threads can be slower than one. Copy
  the packets when you hand them out, or split the file and open a reader per
  thread.
- A customized ``DecoderRegistry`` is reference counted too; ``DecoderRegistry/standard``
  is not. `Packet.decode` retains a customized registry for each packet, while
  a `StackDecoder` keeps the one it was created with.

`packet-bench` prints the decode rate for increasing numbers of threads.
