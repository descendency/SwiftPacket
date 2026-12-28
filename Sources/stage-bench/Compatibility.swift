import SwiftPacketCore

// What differs between versions of the library, kept in one place so that the
// stages can also be built against an older one and compared.

extension CaptureFileWriter {
    func write(borrowed view: borrowing BorrowedPacketView) throws { try write(view) }
}
