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
    @inline(__always)
    init(_ header: pcap_pkthdr, nanosecondPrecision: Bool) {
        let seconds = Int64(header.ts.tv_sec)
        let fraction = Int64(header.ts.tv_usec)
        self.init(
            timestampNanoseconds: seconds &* 1_000_000_000
                &+ (nanosecondPrecision ? fraction : fraction &* 1_000),
            captureLength: Int(header.caplen),
            originalLength: Int(header.len)
        )
    }
}
