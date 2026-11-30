import Foundation

// Shared by several test targets, so it lives here rather than in one suite.

/// Temporary-file helpers (formerly a static on `CaptureFileTests`).
package enum TestFiles {

    package static func temporaryURL(_ ext: String) -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpacket-\(UUID().uuidString).\(ext)")
    }
}
