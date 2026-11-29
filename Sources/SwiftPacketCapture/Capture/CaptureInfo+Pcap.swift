import Cpcap
import Foundation
import SwiftPacketCore

extension CaptureInfo {
    /// Builds capture metadata from a libpcap packet header.
    init(_ header: pcap_pkthdr) {
        let seconds = Double(header.ts.tv_sec)
        let microseconds = Double(header.ts.tv_usec) / 1_000_000
        self.init(
            timestamp: Date(timeIntervalSince1970: seconds + microseconds),
            captureLength: Int(header.caplen),
            originalLength: Int(header.len)
        )
    }
}
