import Foundation

/// Locates the package's source tree from a test, for mechanical
/// completeness checks that scan the sources.
package enum SourceTree {
    /// The package root (the directory holding `Package.swift`).
    package static var packageRoot: URL {
        // This file is <root>/Tests/SwiftPacketTestSupport/SourceTree.swift.
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    /// The text of every `.swift` file under `Sources/<module>`, keyed by path
    /// relative to the package root.
    package static func swiftSources(module: String) throws -> [String: String] {
        let dir = packageRoot.appendingPathComponent("Sources/\(module)")
        guard let files = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil) else {
            return [:]
        }
        var result: [String: String] = [:]
        let rootPath = packageRoot.path
        for case let url as URL in files where url.pathExtension == "swift" {
            let relative = String(url.path.dropFirst(rootPath.count + 1))
            result[relative] = try String(contentsOf: url, encoding: .utf8)
        }
        return result
    }
}
