# Reassembly

Rebuild IP datagrams and TCP, TLS, HTTP, and SSH streams, timed by the
packets themselves.

## Overview

SwiftPacketReassembly (re-exported by `import SwiftPacket`) has six
reassemblers: `IPDefragmenter`, `TCPReassembler`, `TCPConnectionAssembler`,
`TLSStreamAssembler`, `HTTPStreamAssembler`, and `SSHStreamAssembler`.

### Actors or engines

Each reassembler comes in two forms with the same results:

- **The actor** (`TCPReassembler`, …) is safe to share between tasks.
  Every call is one actor hop.
- **The engine** (`TCPReassembler.Engine`, …) is a `Sendable` value type
  with `mutating`, synchronous methods. There is no hop and no `async`, but
  it is not thread-safe: own it in one place, such as a local variable, the
  `state:` of a borrowed read, or your own actor.

The actors are thin wrappers that own one engine each. The stream engines
embed a `TCPReassembler.Engine` inline rather than awaiting a nested actor.
Prefer the engine in a hot loop and the actor when several tasks feed one
reassembler.

```swift
var engine = TCPReassembler.Engine()
let reader = try CaptureFileReader(contentsOf: URL(fileURLWithPath: "capture.pcap"))
for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)  // carries captureInfo
    for delivery in engine.process(packet) {
        print(delivery.stream, delivery.data.count)
    }
}
for delivery in engine.close() {
    print("flushed", delivery.stream, delivery.data.count)
}
```

Engines take `Packet` or `DecodedStack` input. For a `DecodedStack`, pass
`PacketBufferOwnership` (`.owned`, or the default `.borrowed` for stacks
decoded from a `BorrowedPacketView`); see <doc:BytesAndLifetimes>. Every
engine also has `process(_:into:)`, `flush(force:nowNanoseconds:into:)`,
and `close(nowNanoseconds:into:)` overloads that append to an array you
reuse.

### Packet time

Timeouts and idleness are measured in packet time, so replaying an old
capture behaves like the live capture did. Time is kept as `Int64`
nanoseconds since 1970 (the scale of `CaptureInfo.timestampNanoseconds`).
For each call the time is, in order of preference:

1. the explicit `now:` (`Date`) or `nowNanoseconds:` argument;
2. the packet's capture timestamp: `Packet.captureInfo`, which
   `CapturedPacket.decoded(using:)` sets, or `DecodedStack.captureInfo`,
   set when decoding a `CapturedPacket` or `BorrowedPacketView`;
3. the latest time the reassembler has seen (packets without metadata, and
   `flush()` / `close()` with no time);
4. the wall clock, only until the first explicit or packet time arrives.

The clock never runs backwards: it is the largest time seen so far. A packet
stamped earlier (merged or non-monotonic captures) counts as arriving at the
current clock time. Wall-clock readings taken before the first real
timestamp are provisional and are replaced by it.

A packet decoded from bare bytes (`Packet.decode(_:startingAt:using:)`) has
no capture metadata. Pass `now:` or `nowNanoseconds:` with it, or the
reassembler falls back to rules 3 and 4.

### Limits and eviction

`TCPReassembler.Configuration.maximumStreams` (also the connection cap for
`TCPConnectionAssembler`) and `IPDefragmenter.Configuration.maximumDatagrams`
bound memory. At the cap the least recently active entry is evicted in
constant time. `flush` visits only idle streams unless `force` is `true`, and
results that span several streams come out least recently active first.
