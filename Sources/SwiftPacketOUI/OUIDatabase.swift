import Foundation
import SwiftPacketCore

/// Maps MAC address prefixes to their registered vendor names, using the IEEE
/// OUI registry (as published in Wireshark's `manuf` file).
///
/// The table is a generated binary resource loaded once and memory-mapped;
/// lookups binary-search fixed-width keys, trying the longest IEEE allocation
/// first (36-bit MA-S, then 28-bit MA-M, then 24-bit MA-L), so a subdivided
/// block resolves to its specific assignee rather than the parent registrar.
///
/// ```swift
/// let database = try OUIDatabase.shared.get()
/// database.vendor(for: someMAC)          // "Apple, Inc."
/// ```
public struct OUIDatabase: Sendable {
    /// One IEEE allocation size, longest first (longest prefix wins).
    private struct Section: Sendable {
        let count: Int
        let bits: Int
        /// 0-relative offset of the 6-byte key array in `data`.
        let keysOffset: Int
        /// 0-relative offset of the u32 name-offset array in `data`.
        let offsetsOffset: Int
        /// 0-relative offset of the name blob in `data`.
        let blobOffset: Int
        /// Byte length of the name blob.
        let blobLength: Int
        let mask: UInt64
    }

    private let data: Data
    private let sections: [Section]

    /// The process-wide shared database, loaded from the bundled resource.
    public static let shared: Result<OUIDatabase, Error> = {
        Result { try OUIDatabase() }
    }()

    /// Loads the database from `url`, or the bundled resource when `url` is nil.
    public init(contentsOf url: URL? = nil) throws {
        let resolved: URL
        if let url {
            resolved = url
        } else {
            guard let bundled = Bundle.module.url(forResource: "oui", withExtension: "bin") else {
                throw OUIError.resourceMissing
            }
            resolved = bundled
        }
        // Memory-map: the table is read-only and shared across all lookups.
        let bytes = try Data(contentsOf: resolved, options: .mappedIfSafe)
        try self.init(data: bytes)
    }

    init(data: Data) throws {
        self.data = data
        let base = data.startIndex
        var offset = 0
        func readU32() throws -> Int {
            guard offset + 4 <= data.count else { throw OUIError.malformed }
            let i = base + offset
            let value =
                UInt32(data[i]) | UInt32(data[i + 1]) << 8
                | UInt32(data[i + 2]) << 16 | UInt32(data[i + 3]) << 24
            offset += 4
            return Int(value)
        }

        guard data.count >= 4, data[base] == 0x53, data[base + 1] == 0x50,
            data[base + 2] == 0x4F, data[base + 3] == 0x31  // "SPO1"
        else { throw OUIError.malformed }
        offset += 4

        // Sections are stored 24, 28, 36; search order is longest-first.
        var parsed: [Int: Section] = [:]
        for bits in [24, 28, 36] {
            let count = try readU32()
            let (keysBytes, kOverflow) = count.multipliedReportingOverflow(by: 6)
            let (offsetsBytes, oOverflow) = count.multipliedReportingOverflow(by: 4)
            guard !kOverflow, !oOverflow else { throw OUIError.malformed }
            let keysOffset = offset
            guard keysOffset + keysBytes <= data.count else { throw OUIError.malformed }
            offset += keysBytes
            let offsetsOffset = offset
            guard offsetsOffset + offsetsBytes <= data.count else { throw OUIError.malformed }
            offset += offsetsBytes
            let blobLength = try readU32()
            let blobOffset = offset
            guard blobOffset + blobLength <= data.count else { throw OUIError.malformed }
            offset += blobLength
            parsed[bits] = Section(
                count: count,
                bits: bits,
                keysOffset: keysOffset,
                offsetsOffset: offsetsOffset,
                blobOffset: blobOffset,
                blobLength: blobLength,
                mask: bits == 48 ? .max : (((1 << bits) - 1) as UInt64) << (48 - bits)
            )
        }
        self.sections = [36, 28, 24].compactMap { parsed[$0] }
    }

    /// The registered vendor for `mac`'s OUI, or `nil` if unassigned.
    public func vendor(for mac: MACAddress) -> String? {
        var value: UInt64 = 0
        for byte in mac.bytes { value = value << 8 | UInt64(byte) }
        for section in sections {
            if let name = lookup(value & section.mask, in: section) {
                return name
            }
        }
        return nil
    }

    private func lookup(_ key: UInt64, in section: Section) -> String? {
        let base = data.startIndex
        var low = 0
        var high = section.count - 1
        while low <= high {
            let mid = low + (high - low) / 2
            let keyStart = base + section.keysOffset + mid * 6
            var candidate: UInt64 = 0
            for index in 0..<6 { candidate = candidate << 8 | UInt64(data[keyStart + index]) }

            if candidate == key {
                return name(at: mid, in: section)
            } else if candidate < key {
                low = mid + 1
            } else {
                high = mid - 1
            }
        }
        return nil
    }

    private func name(at index: Int, in section: Section) -> String? {
        let base = data.startIndex
        let offsetStart = base + section.offsetsOffset + index * 4
        let nameOffset =
            Int(data[offsetStart]) | Int(data[offsetStart + 1]) << 8
            | Int(data[offsetStart + 2]) << 16 | Int(data[offsetStart + 3]) << 24
        guard nameOffset >= 0, nameOffset + 2 <= section.blobLength else { return nil }
        let entryStart = base + section.blobOffset + nameOffset
        let length = Int(data[entryStart]) | Int(data[entryStart + 1]) << 8
        guard nameOffset + 2 + length <= section.blobLength else { return nil }
        let textStart = entryStart + 2
        return String(decoding: data[textStart..<(textStart + length)], as: UTF8.self)
    }
}

public enum OUIError: Error, Sendable {
    /// The bundled `oui.bin` resource could not be located.
    case resourceMissing
    /// The table's bytes are not a valid `oui.bin`.
    case malformed
}

extension MACAddress {
    /// The registered vendor for this address's OUI, using ``OUIDatabase/shared``.
    /// Returns `nil` if the database failed to load or the OUI is unassigned.
    public var vendor: String? {
        guard case let .success(database) = OUIDatabase.shared else { return nil }
        return database.vendor(for: self)
    }
}
