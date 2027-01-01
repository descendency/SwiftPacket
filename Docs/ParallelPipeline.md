# Parallel monitoring

Import `SwiftPacket` to process a single-pass `PacketSource` with independent
workers and ordered event delivery. Use a separate pipeline run for each
source. Every run starts with fresh flow, reassembly and routing state.
Serial readers, engines and writers remain available.

## Using the engine

```swift
import Foundation
import SwiftPacket

func monitor(_ source: any PacketSource, archive: CaptureFileWriter) async throws {
    var configuration = ParallelPipeline.Configuration()
    configuration.workers = 4
    configuration.batchSize = 2048
    let engine = try ParallelPipeline(configuration: configuration)
    let report = try await engine.run(source: source, writer: archive, transform: { event in
        // This closure runs concurrently. Project expensive fields here.
        event
    }) { ordered, latencyNanoseconds in
        // This callback runs serially. Avoid retaining unbounded event history.
        for item in ordered {
            print(item.index, item.value.stream)
        }
    }
    print(report.packets, report.peakQueuedBytes, report.workers)
}
```

Use a fresh source and a dedicated writer with the same link type. The caller opens and closes both. Use a different path for the archive, since creating a writer truncates its destination. Omit the writer for analysis only. For live sources, inspect the optional final `report.capture` counters and monitor source statistics during a run. Hardware and kernel loss are separate from the number of packets handed to the pipeline.

## How processing works

1. **Bounded processing.** Each batch owns copied packet bytes or retains a slice of a classic capture. Each worker gathers its own contiguous buffer for analysis. At most `inFlight` batches are admitted. Each actor processes its previous batch before starting the next. Slow consumers apply backpressure. Results retain frame order, including the order of multiple events at the same frame. Delivery runs independently of potentially idle reads.
2. **Independent archive.** A serial dispatch queue handles blocking file calls. The archive uses the original order, without waiting for decoding. With the default archive policy, delivery waits for the matching archive batch and all earlier deliveries. Enabling write-ahead permits earlier delivery. The final synchronization is part of the timed work. Callback completion does not imply durable storage before the final flush.
3. **Routing and load.** A symmetric address hash selects a stable virtual bucket. New buckets choose the less loaded of two candidate workers. Recent work is approximated by packet length plus 512 and decays every 65,536 packets. Existing buckets never migrate during a run. Ports are excluded for fragment affinity. Many conversations between the same hosts can therefore bottleneck one worker. Use `adaptive = false` to compare static routing. The report exposes per-worker packet, byte, event, validation, analysis-time and counter-eviction totals.
4. **Measurement.** The repeatable release workloads below track elapsed time, packet counts, queued payload, latency, native callback parity and output integrity. Batch latency starts just before reading and ends when the ordered callback is ready. It includes source waiting and earlier callbacks, and excludes the current callback and final file synchronization. `blockedNanoseconds` measures the time spent retiring batches at the configured limit, including bookkeeping.
5. **Decode and flow state.** The standard decoder builds a complete stack. Common IPv4 TCP/UDP packets reuse slots for checksum and key extraction. Other traffic uses the general accessors. Worker-local flow counters reuse the reassembly LRU implementation. Flow accounting and the protocol engines maintain separate state. Set `fused = false` for a comparison.
6. **Native capture.** The default libpcap path uses one synchronous `pcap_dispatch` with a nonthrowing borrowed callback per batch. It handles pending errors and returned packets on the capture queue. Disable with `nativeDispatch = false`. The ordinary throwing public reader keeps its single-packet semantics. Other sources use their borrowed APIs, including the existing Linux AF_PACKET ring. No interface is opened by the benchmarks.

## Configuration and limits

Invalid configurations throw `ParallelPipeline.Failure.invalidConfiguration`.

| Setting | Default | Allowed values |
|---|---:|---|
| `workers` | 4 | 1–64 |
| `batchSize` | 2,048 | 1–65,536 packets |
| `inFlight` | Twice the workers, 4–64 | 1–64 batches |
| `maximumBatchBytes` | 16 MiB | 1 byte through 1 GiB |
| `maximumFlows` | 65,536 | At least one slot per worker |
| `maximumStreams` | 65,536 | At least one slot per worker |
| `maximumDatagrams` | 4,096 | At least one slot per worker |

## Failure behavior and ownership

- The default payload limit is 16 MiB per batch. With four workers eight batches are in flight, so up to 128 MiB of payload. A longer queue keeps workers busy while one flow fills whole batches, but results can wait longer. The limit covers admitted packet payloads. Array capacity, packet metadata, the source mapping, writer, event values and protocol state cost additional memory. Choose a packet count and payload limit compatible with the source's snapshot length. A batch crossing its byte budget throws `batchTooLarge`. It is a terminal failure, and a native dispatch may already have consumed the rest of that batch.
- Defaults allow 65,536 flow counters, 65,536 TCP half-streams and 4,096 datagrams, divided across workers. Per-worker quotas preserve aggregate limits but may evict earlier under skew. A counter snapshot contains only retained flows. TCP and fragment limits follow their existing engines. Flow eviction counts refer to the counter table only.
- Reassembly follows the serial benchmark. Completed fragment sets are decoded and counted. TCP processing receives the original stack. A fragment's outer identity takes precedence when the first fragment exposes an inner tunnel. Complex tunnels and traffic dominated by one host pair merit separate workload validation.
- The writer preserves packet order for a single link type. A source with differing link types must be analyzed without a writer or separated before archival. The pipeline does not replicate pcapng interface tables. Writer errors can leave a valid prefix or a partial final record. This API is not transactional.
- On an input error the pipeline drains admitted work and reports the failure. On a downstream error it closes a closable source to wake blocked reads. A custom source must cooperate with cancellation. Already queued writes may complete. Cancellation propagates after accepted work joins. Default EOF drain events have the frame count as their index and zero batch latency. Benchmarks turn off EOF draining to match the original measurement.
- Frame indexes start at zero. The output callback is serialized, but can run on different threads. Avoid blocking it indefinitely. The transform must be thread-safe and should return bounded values.

## Reproduction

Use a release build. The first three profiles compare serial analysis and bounded workers, including checksums, flows, IP defragmentation, TCP, application streams, fingerprints and synchronized pcap writes. Preflight checks compare the serial flow table, event signatures by input position, aggregate checksum and datagram counts and complete archive bytes. Timed iterations check work totals.

```sh
swift run -c release stage-bench --parallel
swift run -c release stage-bench --parallel --large --rounds 7
swift run -c release stage-bench --parallel --native
swift run -c release stage-bench --parallel --sustain
swift run -c release stage-bench --parallel --soak
swift test --filter ParallelPipelineTests
```

The million-frame test needs roughly 2 GB of temporary space. It generates one trace incrementally and replays it twice per implementation in alternating order. The soak test reuses a short trace for ten seconds per path, replacing the output and synchronizing each pass. It can write tens of GB cumulatively. Add `--brief` for two seconds per path, plus `--serial-only` or `--workers-only` for separate process memory measurements.

Synthetic file replay does not measure live capture loss. For deployment, measure against authorized traffic at the intended frame distribution, including small packets, skew, bursts and slow storage. Verify source drop counters, ordered event latency, memory and sustained disk capacity before switching.

## Sustained throughput tuning

For the mixed-file workload, try setting `configuration.workers = 6` with 2,048 frames per batch and adaptive routing enabled. Leave the default of four workers for a lower CPU budget. Increasing the worker count repartitions the existing flow, stream and datagram limits. Check eviction counts and distribution on the intended traffic.

The generic file path skips a temporary Data slice when copying bytes into worker blocks. The writer reads each recorded byte range directly from its backing buffer. No borrowed pointer escapes its callback. Each active worker reserves initial flow and TCP storage from the size of its first nonempty block, capped at 384 entries and the local quota. Buffer reservations allow for moderate imbalance. These are capacity hints, so account for allocator slack separately from the queued payload metric.

At EOF, archive synchronization waits only for the last write and can overlap the remaining analysis. Once all batches finish, workers produce flat flow snapshots in parallel. The final dictionary reserves space once. The run still waits for synchronization and propagates failures before emitting EOF events.

```sh
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --seconds 10
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --seconds 30
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --frames 100000
```

The soak defaults remain 20,000 frames, ten seconds and the library's four-worker configuration. Use `--batch`, `--depth` and `--static` for controlled comparisons. The timer includes reader and writer setup, per-pass flow reporting, archive synchronization and close. Every iteration checks the aggregate against serial processing. At the end, the benchmark verifies the total packet count and compares the final archive byte for byte. Larger traces change traffic composition and amortize setup, so compare like sizes. A 30-second run at 3 million PPS on the standard trace writes about 72 GB cumulatively.

## Classic capture replay and longer trials

With a matching little-endian classic pcap source and writer, the reader validates each record and retains contiguous ranges of file data. Workers copy their own payloads concurrently, so retained event values do not pin the whole input through the decoder. The writer can submit complete record batches without reconstructing headers. On Darwin and Linux it sends batches of at least 256 KiB directly to the file descriptor, preserving any unwritten suffix after a partial failure. The writer still emits its own global header, respects the admitted prefix and synchronizes before returning.

Invalid subsecond values and original lengths smaller than captured lengths require regular encoding. Precision conversion, big-endian data, returned iterator packets, pcapng and non-file sources use the regular path. A dedicated FIFO queue serializes archive submission, including failure handling and final synchronization. Analysis still runs on every admitted frame.

```sh
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --seconds 60
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --seconds 60 --analysis-only
```

The first command is the full benchmark. The second omits the file writer to isolate analysis capacity. The benchmark records intervals ending at the first completed pass at least one second after the last boundary. The final partial interval counts toward overall throughput and is omitted from the interval list. For a 20,000-frame replay, four million PPS requires about 3.19 GB/s of logical output including pcap headers, or roughly 191 GB over 60 seconds. Storage consumption on disk stays bounded because each replay replaces the previous output.

## Continuous PCAP archives

A `ContinuousArchive` spans one or more pipeline runs. Each run still gets fresh analysis state. A single long-lived source keeps its flow state through file rotations. Supplying the original `writer:` parameter instead preserves per-run synchronization.

```swift
import Foundation
import SwiftPacket

func record(_ sources: [any PacketSource], folders: [URL]) async throws -> ContinuousArchive.Stats {
    var config = ParallelPipeline.Configuration()
    config.workers = 6
    let pipeline = try ParallelPipeline(configuration: config)
    let archive = try ContinuousArchive(
        directories: folders, linkType: .ethernet, targetBytes: 512 << 20,
        preallocate: false, writeAheadBatches: 16)
    do {
        for source in sources {
            _ = try await pipeline.run(source: source, continuous: archive,
                transform: { _ in 1 }, consume: { _, _ in })
        }
    } catch {
        _ = try? archive.finish()
        throw error
    }
    return try archive.finish()
}
```

Pass existing directories on separate devices to distribute sequential segments across independent queues. Each file has its own PCAP header. A unique session prefix and zero-padded segment number preserve capture order. Exclusive creation rejects collisions. Rotation occurs after the batch that reaches the target record bytes, excluding the global header. A segment can exceed its target by one batch. The library retains all files unless the caller explicitly removes them. The optional `didClose` callback receives segment index, location, packet count and bytes after successful synchronization and close. Callbacks can arrive out of order. Sort by index when replaying, and do not call back into the archive from a callback.

Only one producer may own a session. The default waits for each batch to be accepted by its writer before event delivery. An explicit write-ahead count allows up to that many submissions between completion barriers in addition to the pipeline's in-flight batches. A segment boundary also forces a barrier. Retained blocks can increase memory usage, particularly for batches holding different file mappings. A queue may be synchronizing its last segment while the next queue writes. Completion of an individual run does not guarantee durability. Always call `finish()` once, including on cancellation, to join the queues, flush partial segments and surface delayed failures. Treat any failure as an incomplete capture. The operation is synchronous and can block for storage. No automatic recovery or rollback is performed.

Set `prepareNext: true` to open one additional header-only file per active destination in the background. This can overlap file creation with the current segment's writes. The unused speculative file is removed by `finish()`. Leave the session files untouched until the callback or final completion. Only sealed files should be consumed. In this mode `openNs` includes time spent preparing used files on background queues. `openWaitNs` measures time on the writer queue waiting for a ready handle, including the first synchronous open. Neither counts unused speculative files. The overall timer includes their cleanup.

On macOS, optional preallocation requests physical blocks before payload writes. It never pads the logical file. When unavailable the writer continues normally. Check the successful reservation count in the final stats. Each writer also exposes cumulative `storageStats` for its lifetime. Write timings cover the operating system write loop. Sync timings cover file synchronization. Opening includes header I/O. Queue delay sums each batch's wait from submission to execution. Concurrent or overlapping intervals make these values non-additive. The per-run `archiveQueueNs` is for the single-writer API. Continuous sessions return queue statistics from `finish()`.

### Running the storage benchmarks

```sh
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --continuous --write-ahead 16 --seconds 60
swift run -c release stage-bench --parallel --soak --workers-only --workers 1 --continuous --write-ahead 16 --seconds 60
```

Use `--segment-passes 32` (default) for a target of 32 repeated traces. Add `--prepare-next` for speculative opening, `--preallocate` for a best-effort reservation, or repeat `--destination /path/to/existing/directory` for multiple storage paths. Omit `--write-ahead` to wait on every archive batch. Omit `--continuous` for the original one-file-per-pass comparison. Continuous mode runs only the parallel engine and is incompatible with `--analysis-only` and `--serial-only`.

The benchmark creates temporary subdirectories, validates every sealed file size, recycles old benchmark segments and verifies the last segment in each directory byte for byte after timing. Count and work checks run throughout. The timer includes file creation, queue drain, rotation, recycling callbacks, synchronization and close. Interval measurements count completed analysis passes. Write-ahead can leave storage work outstanding at interval boundaries. Only the whole-run rate includes the final drain. At the default trace size the benchmark targets about 510 MB per segment and can briefly hold multiple segments per directory. A minute at four million PPS writes about 191 GB cumulatively.

## Storage scheduling and worker scaling

The default continuous archive still uses periodic barriers, one batch per submission and ordinary cached writes. The following settings are independent, opt-in controls.

- `slidingWindow: true` waits for the oldest outstanding write once the queue reaches `writeAheadBatches`. Later writes can stay in flight. A segment boundary still waits for the last write on the current destination. The same per-run in-flight limit, deferred-error contract and mandatory `finish()` apply.
- `coalesceBatches` combines compatible classic record spans using `writev` on Darwin and Linux. The group size must be 1 through 16 and at most one greater than the write-ahead count. The group is submitted when it reaches its configured count, reaches 8 MiB, hits a barrier, needs an individually encoded packet or ends the segment. A large final batch may push the group over the byte threshold. A short write retains the unwritten suffix for the normal retry path. Other platforms use individual writes.
- `uncached: true` requests `F_NOCACHE` on each Darwin output file descriptor. It leaves all rotation and synchronization requirements intact. Unsupported platforms reject the option when opening the writer. A requested option that fails is an error. No system-wide caching settings are changed.

Omit `--nocache` outside macOS. The following minute trials use identical segment size, routing and synchronization. The last isolates analysis without creating archives.

```sh
swift run -c release stage-bench --parallel --soak --workers 6 --continuous --prepare-next --write-ahead 16 --sliding --nocache --seconds 60
swift run -c release stage-bench --parallel --soak --workers 1 --continuous --prepare-next --write-ahead 16 --sliding --nocache --seconds 60
swift run -c release stage-bench --parallel --soak --workers-only --workers 6 --analysis-only --seconds 60
```

Use `--coalesce 2` or `--coalesce 4` to test larger writes. The benchmark includes all final queue and synchronization work in the total elapsed time. Benchmark archives are temporary. Plan for about 191 GB of cumulative output per minute at 4 million PPS with this trace.

### Interpreting the counters

The producer alternates between admitting batches and retiring them in order. `admissionNs` includes source reads, routing and task submission. `retireNs` includes the waits at EOF. `archiveStallNs` counts only the portion of the producer's retirement wait that overlaps a pending archive receipt after that batch's analysis completed. It is a subset of retirement, not total storage cost. `finalizeNs` covers the flow report, remaining per-run sync and optional EOF events. `drainNs` measures the final continuous archive finish. Queue timings reported by the archive are cumulative across batches and can exceed elapsed time.

Per-worker analysis times measure wall time inside each worker, including any preemption. For P packets in T seconds with N workers, let W be the sum of worker analysis seconds. The measured throughput is N × [W / (N × T)] ÷ [W / P]. The first bracket describes how much of each worker's available time was inside analysis. The second measures aggregate worker time per packet. Comparing both terms across worker counts separates unused worker time from increased time inside analysis. Neither metric is a hardware cache-miss counter. The sum of the slowest worker's time per replay helps distinguish load imbalance from other stalls.

## Queue and worker profiling

Pass a fresh `QueueProfiler()` as `profiler:` to `run` for one pipeline at a time.
Reuse it across sequential runs of the same width. Take the start timestamp
with `DispatchTime.now().uptimeNanoseconds` before the first run and measure
elapsed time through `ContinuousArchive.finish()`. Then call
`try profiler.snapshot(start: start, elapsed: elapsed, workers: c.workers)`.
The profiler is off by default. It locks and records batch transitions, never
individual packets. The default event budget is six million stamps. Overflow
throws at snapshot time rather than silently truncating the trace. Sorting and
integration use additional memory after the run. Keep snapshot intervals at
10 ms for the report generator.

To profile a worker sweep, run the following from the repository root.
Remove `--nocache` on Linux. The report generator requires Python 3.
Each run writes and recycles potentially hundreds of GB of temporary capture data.
Use a dedicated test volume if available and pass `--destination PATH` to select it.

```sh
swift build -c release --product stage-bench
for w in 1 2 4 6 8; do
  .build/release/stage-bench --parallel --soak --workers-only --workers "$w" \
    --seconds 60 --frames 20000 --continuous --write-ahead 16 --prepare-next \
    --sliding --nocache --queue-profile "q$w.json"
done
python3 Scripts/queue-profile.py q1.json q2.json q4.json q6.json q8.json > queues.html
```

The archive depth counts submitted dispatch blocks that have not started.
A staged coalesced chunk can outlive its dispatch block. The sweep uses no
coalescing. A worker job spans one submitted block, including empty shards.
Queued idle time includes task dependencies, actor entry and scheduling.
Receipt time measures only the intersection of a producer retirement wait
with the retiring batch's post-analysis archive wait. It can include task
resumption and excludes storage delays hidden behind ongoing analysis.
Frame delivery in the charts uses exact one-second boundaries. Console
windows end at the next completed replay pass and can differ during stalls.
