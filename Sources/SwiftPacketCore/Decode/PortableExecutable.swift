import Foundation

/// The headers of a Windows program: a portable executable, such as an EXE, a DLL or a driver, as
/// Microsoft's "PE Format" defines it.
///
/// Everything is near the start of the file. ``headerLength(of:)`` tells how many bytes are needed,
/// so a program of any size can be read while it streams past:
///
/// ```swift
/// if PortableExecutable.headerLength(of: start) == start.count {
///     let program = PortableExecutable(start)
/// }
/// ```
///
/// A header that is cut off gives what is there. ``optionalHeader`` and ``sections`` are then missing.
public struct PortableExecutable: Sendable, Hashable, Codable {
    /// Where the signature `PE\0\0` is, which follows a program for DOS.
    public let headerOffset: Int
    /// The `Machine` field; ``machineName`` has its name.
    public let machine: UInt16
    /// How many sections the header announces. Windows loads at most 96.
    public let sectionCount: UInt16
    /// Seconds since 1970. Linkers can write anything here, such as a hash of the content.
    public let timestamp: UInt32
    public let characteristics: Characteristics
    /// The size of the optional header that the file announces. Object files have none.
    public let optionalHeaderSize: UInt16
    /// What only programs have, and not object files. `nil` also if it is cut off or invalid.
    public let optionalHeader: OptionalHeader?
    /// The sections in order, or none if their table is cut off or has more than 96.
    public let sections: [Section]

    public struct Characteristics: OptionSet, Sendable, Hashable, Codable {
        public let rawValue: UInt16
        public init(rawValue: UInt16) { self.rawValue = rawValue }

        public static let relocationsStripped = Characteristics(rawValue: 0x0001)
        public static let executable = Characteristics(rawValue: 0x0002)
        public static let largeAddresses = Characteristics(rawValue: 0x0020)
        public static let machine32Bit = Characteristics(rawValue: 0x0100)
        public static let debugStripped = Characteristics(rawValue: 0x0200)
        /// A system file, such as a driver.
        public static let system = Characteristics(rawValue: 0x1000)
        public static let library = Characteristics(rawValue: 0x2000)
    }

    /// The `DllCharacteristics`, which programs have too.
    public struct Protections: OptionSet, Sendable, Hashable, Codable {
        public let rawValue: UInt16
        public init(rawValue: UInt16) { self.rawValue = rawValue }

        /// ASLR with 64-bit addresses.
        public static let highEntropyAddresses = Protections(rawValue: 0x0020)
        /// ASLR: the program can load at any address.
        public static let dynamicBase = Protections(rawValue: 0x0040)
        /// Windows checks the signature before it loads the program.
        public static let codeIntegrity = Protections(rawValue: 0x0080)
        /// DEP: data cannot run as code.
        public static let noExecute = Protections(rawValue: 0x0100)
        public static let noIsolation = Protections(rawValue: 0x0200)
        /// The program has no structured exception handlers.
        public static let noExceptionHandlers = Protections(rawValue: 0x0400)
        public static let appContainer = Protections(rawValue: 0x1000)
        public static let driver = Protections(rawValue: 0x2000)
        public static let controlFlowGuard = Protections(rawValue: 0x4000)
        public static let terminalServer = Protections(rawValue: 0x8000)
    }

    public struct Version: Sendable, Hashable, Codable {
        public let major, minor: UInt16
        public init(major: UInt16, minor: UInt16) { (self.major, self.minor) = (major, minor) }
    }

    public struct OptionalHeader: Sendable, Hashable, Codable {
        /// PE32+, with 64-bit addresses, and not PE32.
        public let is64Bit: Bool
        public let linkerMajor, linkerMinor: UInt8
        public let entryPoint: UInt32
        public let imageBase: UInt64
        /// The oldest Windows that can run the program.
        public let system: Version
        public let subsystemVersion: Version
        public let imageSize, headerSize, checksum: UInt32
        /// The `Subsystem` field; ``PortableExecutable/subsystemName`` has its name.
        public let subsystem: UInt16
        public let protections: Protections
        /// The size of each table that the header lists, by the position in the format. 0 if there is none.
        public let tableSizes: [UInt32]

        /// Whether the program has a table that is not empty.
        public func has(_ table: Table) -> Bool {
            tableSizes.indices.contains(table.rawValue) && tableSizes[table.rawValue] > 0
        }
    }

    /// The data directories.
    public enum Table: Int, Sendable, CaseIterable {
        case exports, imports, resources, exceptions
        /// The signature of the publisher (Authenticode).
        case certificates
        case relocations, debug, architecture, globalPointer, threadStorage, loadConfiguration
        case boundImports, importAddresses, delayedImports
        /// The program is for .NET.
        case commonLanguageRuntime
    }

    public struct Section: Sendable, Hashable, Codable {
        /// Up to 8 bytes, such as `.text`.
        public let name: String
        public let virtualSize, virtualAddress, rawSize, rawOffset, characteristics: UInt32

        public var isExecutable: Bool { characteristics & 0x2000_0000 != 0 }
        public var isWritable: Bool { characteristics & 0x8000_0000 != 0 }
    }

    /// Windows loads no more.
    public static let maximumSectionCount = 96

    /// Reads the headers from the start of a file. `nil` if it is no portable executable, as a program
    /// for DOS, or if it ends before the file header does.
    public init?(_ data: Data) {
        guard let offset = Self.headerOffset(in: data), data.count - offset >= 24 else { return nil }
        let bytes = Bytes(data)
        guard bytes.uint32(offset) == 0x4550 else { return nil }
        headerOffset = offset
        machine = bytes.uint16(offset + 4)
        sectionCount = bytes.uint16(offset + 6)
        timestamp = bytes.uint32(offset + 8)
        optionalHeaderSize = bytes.uint16(offset + 20)
        characteristics = Characteristics(rawValue: bytes.uint16(offset + 22))
        let start = offset + 24
        let end = start + Int(optionalHeaderSize)
        optionalHeader = end <= data.count ? OptionalHeader(bytes, start..<end) : nil
        let count = Int(sectionCount)
        sections =
            count <= Self.maximumSectionCount && end + 40 * count <= data.count
            ? (0..<count).map { Section(bytes, at: end + 40 * $0) } : []
    }

    /// How many bytes from the start of a file ``init(_:)`` needs, as far as `data` tells. Once it has
    /// that many, the answer no longer changes. `nil` if the file is no portable executable.
    public static func headerLength(of data: Data) -> Int? {
        let bytes = Bytes(data)
        guard data.count >= 2 else { return data.isEmpty || data.first == 0x4D ? 64 : nil }
        guard bytes.uint16(0) == 0x5A4D else { return nil }
        guard data.count >= 64 else { return 64 }
        guard let offset = headerOffset(in: data) else { return nil }
        guard data.count - offset >= 24 else { return offset + 24 }
        guard bytes.uint32(offset) == 0x4550 else { return nil }
        let count = Int(bytes.uint16(offset + 6))
        return offset + 24 + Int(bytes.uint16(offset + 20)) + (count <= maximumSectionCount ? 40 * count : 0)
    }

    private static func headerOffset(in data: Data) -> Int? {
        let bytes = Bytes(data)
        guard data.count >= 64, bytes.uint16(0) == 0x5A4D else { return nil }
        let offset = bytes.uint32(60)
        // The signature can be inside the DOS header, but not at its start.
        return (4...UInt32(Int32.max)).contains(offset) ? Int(offset) : nil
    }

    public var compileTime: Date { Date(timeIntervalSince1970: Double(timestamp)) }
    public var isLibrary: Bool { characteristics.contains(.library) }

    /// The name of the machine in the specification, without `IMAGE_FILE_MACHINE_`, such as `AMD64`.
    public var machineName: String? {
        switch machine {
        case 0x014C: "I386"
        case 0x0162: "R3000"
        case 0x0166: "R4000"
        case 0x0169: "WCEMIPSV2"
        case 0x0184: "ALPHA"
        case 0x01A2: "SH3"
        case 0x01A3: "SH3DSP"
        case 0x01A6: "SH4"
        case 0x01A8: "SH5"
        case 0x01C0: "ARM"
        case 0x01C2: "THUMB"
        case 0x01C4: "ARMNT"
        case 0x01D3: "AM33"
        case 0x01F0: "POWERPC"
        case 0x01F1: "POWERPCFP"
        case 0x0200: "IA64"
        case 0x0266: "MIPS16"
        case 0x0284: "ALPHA64"
        case 0x0366: "MIPSFPU"
        case 0x0466: "MIPSFPU16"
        case 0x0EBC: "EBC"
        case 0x5032: "RISCV32"
        case 0x5064: "RISCV64"
        case 0x5128: "RISCV128"
        case 0x6232: "LOONGARCH32"
        case 0x6264: "LOONGARCH64"
        case 0x8664: "AMD64"
        case 0x9041: "M32R"
        case 0xA641: "ARM64EC"
        case 0xA64E: "ARM64X"
        case 0xAA64: "ARM64"
        default: nil
        }
    }

    /// The name of the subsystem in the specification, without `IMAGE_SUBSYSTEM_`, such as `WINDOWS_GUI`.
    public var subsystemName: String? {
        switch optionalHeader?.subsystem {
        case 1: "NATIVE"
        case 2: "WINDOWS_GUI"
        case 3: "WINDOWS_CUI"
        case 5: "OS2_CUI"
        case 7: "POSIX_CUI"
        case 8: "NATIVE_WINDOWS"
        case 9: "WINDOWS_CE_GUI"
        case 10: "EFI_APPLICATION"
        case 11: "EFI_BOOT_SERVICE_DRIVER"
        case 12: "EFI_RUNTIME_DRIVER"
        case 13: "EFI_ROM"
        case 14: "XBOX"
        case 16: "WINDOWS_BOOT_APPLICATION"
        default: nil
        }
    }
}

/// Little-endian numbers at places that the caller has checked.
private struct Bytes {
    let data: Data
    init(_ data: Data) { self.data = data }

    func uint8(_ place: Int) -> UInt8 { data[data.startIndex + place] }
    func uint16(_ place: Int) -> UInt16 { UInt16(uint8(place)) | UInt16(uint8(place + 1)) << 8 }
    func uint32(_ place: Int) -> UInt32 { UInt32(uint16(place)) | UInt32(uint16(place + 2)) << 16 }
    func uint64(_ place: Int) -> UInt64 { UInt64(uint32(place)) | UInt64(uint32(place + 4)) << 32 }
}

extension PortableExecutable.OptionalHeader {
    fileprivate init?(_ bytes: Bytes, _ range: Range<Int>) {
        let start = range.lowerBound
        guard range.count >= 2 else { return nil }
        switch bytes.uint16(start) {
        case 0x10B: is64Bit = false
        case 0x20B: is64Bit = true
        default: return nil
        }
        // The fields of fixed size. The tables follow.
        let fixed = is64Bit ? 112 : 96
        guard range.count >= fixed else { return nil }
        linkerMajor = bytes.uint8(start + 2)
        linkerMinor = bytes.uint8(start + 3)
        entryPoint = bytes.uint32(start + 16)
        imageBase = is64Bit ? bytes.uint64(start + 24) : UInt64(bytes.uint32(start + 28))
        system = .init(major: bytes.uint16(start + 40), minor: bytes.uint16(start + 42))
        subsystemVersion = .init(major: bytes.uint16(start + 48), minor: bytes.uint16(start + 50))
        imageSize = bytes.uint32(start + 56)
        headerSize = bytes.uint32(start + 60)
        checksum = bytes.uint32(start + 64)
        subsystem = bytes.uint16(start + 68)
        protections = .init(rawValue: bytes.uint16(start + 70))
        let count = min(Int(bytes.uint32(start + fixed - 4)), 16, (range.count - fixed) / 8)
        tableSizes = (0..<count).map { bytes.uint32(start + fixed + 8 * $0 + 4) }
    }
}

extension PortableExecutable.Section {
    fileprivate init(_ bytes: Bytes, at start: Int) {
        let text = (0..<8).map { bytes.uint8(start + $0) }.prefix { $0 != 0 }
        // Names are UTF-8. In one that is not, every byte counts as a character.
        name =
            String(bytes: text, encoding: .utf8) ?? String(String.UnicodeScalarView(text.map { UnicodeScalar($0) }))
        virtualSize = bytes.uint32(start + 8)
        virtualAddress = bytes.uint32(start + 12)
        rawSize = bytes.uint32(start + 16)
        rawOffset = bytes.uint32(start + 20)
        characteristics = bytes.uint32(start + 36)
    }
}
