import Cpcap
import Foundation
import SwiftPacketCore

extension CaptureInfo {
    /// Builds capture metadata from a libpcap packet header.
    ///
    /// `ts.tv_usec` holds microseconds on a handle with
    /// `PCAP_TSTAMP_PRECISION_MICRO` but *nanoseconds* on one with
    /// `PCAP_TSTAMP_PRECISION_NANO` (libpcap reuses the field), so the caller
    /// passes the handle's precision from `pcap_get_tstamp_precision`.
    /// Integer arithmetic only: the result is exact.
    ///
    /// Capture files store unsigned 32-bit seconds, but libpcap reads them as
    /// signed, so with `isSavefile` times that come out negative are from 2038
    /// or later, not from before 1970.
    @inline(__always)
    init(_ header: pcap_pkthdr, nanosecondPrecision: Bool, isSavefile: Bool) {
        var seconds = Int64(header.ts.tv_sec)
        if isSavefile, seconds < 0, seconds >= Int64(Int32.min) { seconds += 1 << 32 }
        let fraction = Int64(header.ts.tv_usec)
        self.init(
            timestampNanoseconds: seconds &* 1_000_000_000
                &+ (nanosecondPrecision ? fraction : fraction &* 1_000),
            captureLength: Int(header.caplen),
            originalLength: Int(header.len)
        )
    }
}
