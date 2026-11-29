# Bytes and lifetimes

Know which bytes you own, which you borrow, and for how long.

## Overview

SwiftPacket avoids copying packet bytes wherever it can. That makes the
fast paths fast, but it means some `Data` values are *slices* of a larger
buffer and some views are valid only inside a callback. Four rules cover it.

### Index `Data` from `startIndex`

A layer's fields such as `TCP.payload`, `Packet.data` sub-ranges, and
`CapturedPacket.data` from a reader that does not copy are `Data` slices.
A slice keeps its parent's indices, so its first byte is at
`data.startIndex`, which is often not 0:

```swift
let frame = Data([0xAA, 0xBB, 0x08, 0x00, 0x45, 0x00])
let tail = frame[2...]           // a slice: tail.startIndex == 2
let first = tail[tail.startIndex] // 0x08; tail[0] would trap
let copy = Data(tail)            // a fresh buffer indexed from 0
```

Every decoder in the library indexes from `startIndex`; custom decoders
must too (see <doc:ExtendingDecoding>). Copy with `Data(slice)` when you
want zero-based indices or need to drop the parent buffer.

### Opting out of per-packet copies when reading files

`CaptureFileReader(contentsOf:copiesPacketData:)` memory-maps the file. With
the default `copiesPacketData: true` each `CapturedPacket.data` is a fresh
copy. With `false`, `data` is a slice of the mapping: no allocation per
packet, but index it from `startIndex`, and remember that keeping any packet
alive keeps the whole mapping alive.

```swift
let reader = try CaptureFileReader(
    contentsOf: URL(fileURLWithPath: "capture.pcapng"), copiesPacketData: false)
for try await captured in reader.packets() {
    let packet = captured.decoded(using: .standard)
    _ = packet.summary
}
```

### Borrowed views live only inside the callback

``BorrowedPacketView`` is a non-copyable view straight into a source's
receive buffer: libpcap's buffer, a Linux `TPACKET_V3` ring slot, or the
mapped file. It is lent by `PacketSource.forEachBorrowedPacket(maxCount:state:_:)`
and, synchronously, by `CaptureFileReader.forEachBorrowedPacket(maxCount:_:)`.

The memory is valid only until the body returns *for that packet*. That
includes every `Data` slice a ``DecodedStack`` holds after
`StackDecoder.decode(_:into:)` decoded the view. To keep bytes, call
`copyData()` or `toCapturedPacket()` on the view, or copy the fields you
need, before returning.

```swift
let reader = try CaptureFileReader(contentsOf: URL(fileURLWithPath: "capture.pcap"))
let decoder = StackDecoder()
var stack = DecodedStack()
var kept: [CapturedPacket] = []
reader.forEachBorrowedPacket { view in
    decoder.decode(view, into: &stack)
    if stack.tcp?.syn == true {
        kept.append(view.toCapturedPacket())  // owned copy: safe to keep
    }
}
```

The asynchronous `forEachBorrowedPacket(maxCount:state:_:)` on
``PacketSource`` may run its body on the source's read thread, so the body
is `@Sendable` and cannot capture mutable locals. Pass that state, such as a
`DecodedStack` or a reassembly engine, as `state:`. It is moved to the
reading thread and back, never copied, so no lock is needed.

### Reassembly engines and `PacketBufferOwnership`

Reassembly engines keep some bytes between calls: out-of-order TCP
segments, IP fragments. When you feed them a `DecodedStack`, say whether its
bytes are owned with `PacketBufferOwnership`:

- `.owned`: the stack was decoded from a `CapturedPacket`, a `Packet`'s
  data, or plain `Data`. Retained bytes stay slices; nothing is copied.
- `.borrowed` (the default, because it is always safe): the stack aliases a
  `BorrowedPacketView`. Every retained byte is copied first.

Only retained bytes are covered. Bytes an engine returns at once, such as
in-order TCP deliveries, are slices of the input either way, so on the
borrowed path they too are valid only inside the callback. The HTTP, TLS,
and SSH stream engines always copy what they buffer.
