# Capture sources and errors

Read packets the same way from a live interface, libpcap, `AF_PACKET`, or a
capture file, and tell failures apart by kind.

## Overview

Every source conforms to ``PacketSource``:

| Source | Module | Backed by |
|---|---|---|
| ``CaptureFileReader`` | SwiftPacketCore | Pure Swift, memory-mapped pcap and pcapng |
| `PcapFileReader` | SwiftPacketCapture | libpcap savefiles |
| `LiveCapture` | SwiftPacketCapture | A libpcap live handle |
| `AFPacketCapture` | SwiftPacketCapture | Linux `AF_PACKET` with a `TPACKET_V3` ring |

Code written against `some PacketSource` (or `any PacketSource`) works with
all of them.

### Three ways to read

- `packets()`: an async sequence of owned ``CapturedPacket`` values. The
  sequence reads ahead in batches internally.
- `packetBatches(maxCount:)` (or `packetBatches()`, 64 at a time): arrays of
  whatever the source already holds, one hop per batch.
- `forEachBorrowedPacket(maxCount:state:_:)`: zero-copy
  ``BorrowedPacketView``s over the source's own buffer, with caller state
  passed `inout` (see <doc:BytesAndLifetimes>). ``CaptureFileReader`` adds a
  synchronous `forEachBorrowedPacket(maxCount:_:)`, the fastest way to read a
  file.

```swift
func countPackets(in source: some PacketSource) async throws -> Int {
    var count = 0
    for try await batch in source.packetBatches(maxCount: 128) {
        count += batch.count
    }
    return count
}
```

### Capabilities

Optional abilities are protocols that refine `PacketSource`, so generic code
can ask for exactly what it uses:

- ``ClosablePacketSource``: `close()`. Every built-in source adopts it.
- ``FilterablePacketSource``: `setFilter(_:)` with a BPF expression.
  `LiveCapture`, `PcapFileReader`, and `AFPacketCapture`.
- `StatisticsReportingPacketSource` (SwiftPacketCapture): `statistics()`.
  `LiveCapture` and `AFPacketCapture`.

```swift
func dnsOnly(_ source: some FilterablePacketSource & ClosablePacketSource) async throws {
    try source.setFilter("udp port 53")
    defer { source.close() }
    for try await captured in source.packets() {
        print(captured.decoded(using: .standard).summary)
    }
}
```

### Lifecycle and cancellation

The same rules hold for every built-in source:

- **One cursor.** `packets()`, batches, and borrowed reads all draw from the
  same position. Calling `packets()` twice does not restart the source;
  each packet goes to whichever reader asks first. Packets a sequence read
  ahead but did not deliver go back to the source when its iterator is
  released, so leaving a loop early and reading again loses nothing.
- **End of source** is `nil` from an iterator and `0` from
  `forEachBorrowedPacket`. Once ended, a source stays ended.
- **Cancellation ends the source.** A read in a cancelled task returns end
  of source (it does not throw `CancellationError`), drops anything read
  ahead, and stops the source for good. An idle libpcap capture wakes at
  once; an idle `AF_PACKET` capture within its poll interval.
- **After `close()`** reads end immediately, and operations that need the
  handle (filters, statistics, injection) throw. An iterator already in use
  first delivers what it had read ahead, at most 63 packets.
- **Read errors** throw once every packet read before the error has been
  delivered. A savefile cut off mid-packet yields all its whole packets, then
  throws. (``CaptureFileReader`` treats a cut-off tail as the end of the file.)

`CaptureConfig` is validated when a capture opens: a non-positive snapshot
length or buffer size, a negative timeout, or a bad `AF_PACKET` ring
geometry throws before anything reaches the system.

### Errors

The pure-Swift reader and writer throw `CaptureFileError` and
`CaptureFileWriteError` (both in SwiftPacketCore), for example
`.fileNotFound(path:)`, `.cannotOpen(path:reason:)`, and
`.unrecognizedFormat`.

Everything in SwiftPacketCapture throws `PcapError`. Switch on its `kind`
(`PcapError.Kind`) rather than parsing `message`, which is libpcap's text:

```swift
do {
    let capture = try LiveCapture(interface: "en0")
    for try await captured in capture.packets() {
        _ = captured.decoded(using: .standard)
    }
} catch let error as PcapError {
    switch error.kind {
    case .permissionDenied, .promiscuousPermissionDenied:
        print("needs capture privileges")
    case .noSuchDevice, .interfaceNotUp:
        print("pick another interface")
    case .filterCompileFailed:
        print("bad filter expression")
    default:
        print(error)  // "PcapError.<kind>(<code>): <message>"
    }
}
```

Kinds cover opening (`permissionDenied`, `noSuchDevice`, `interfaceNotUp`,
`monitorModeUnsupported`, `timestampTypeUnsupported`,
`timestampPrecisionUnsupported`), handle state (`notActivated`,
`alreadyActivated`, `handleClosed`, `unsupportedOperation`), filters
(`filterCompileFailed`, `filterInstallFailed`), files (`fileNotFound`,
`fileUnreadable`, `invalidFileFormat`), `io`, `invalidConfiguration`, and
`other`. New kinds may be added, so keep a `default`. `PcapError` equality
compares `kind` and `code`, not `message`.
