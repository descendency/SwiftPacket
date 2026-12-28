// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftPacket",
    platforms: [
        // macOS 13 (Ventura) is the floor: gives us modern Swift Concurrency
        // and Swift Testing without back-deployment gymnastics.
        .macOS(.v13)
    ],
    products: [
        // Umbrella: everything below, re-exported by `import SwiftPacket`.
        .library(name: "SwiftPacket", targets: ["SwiftPacket"]),
        // Decoding, serialization, checksums, protocols, and pure-Swift
        // pcap/pcapng file I/O. No C dependencies: builds without libpcap.
        .library(name: "SwiftPacketCore", targets: ["SwiftPacketCore"]),
        // Live capture, libpcap-backed file I/O, and BPF. Needs libpcap.
        .library(name: "SwiftPacketCapture", targets: ["SwiftPacketCapture"]),
        // IP defragmentation and TCP/TLS/HTTP/SSH stream reassembly.
        .library(name: "SwiftPacketReassembly", targets: ["SwiftPacketReassembly"]),
        // OUI vendor lookup ships as a separate library so the ~exact MAC
        // registry table isn't forced on packet-decoding users who don't
        // want it.
        .library(name: "SwiftPacketOUI", targets: ["SwiftPacketOUI"]),
        .executable(name: "list-interfaces", targets: ["list-interfaces"]),
        .executable(name: "dump-pcap", targets: ["dump-pcap"]),
        .executable(name: "live-dump", targets: ["live-dump"]),
        .executable(name: "packet-bench", targets: ["packet-bench"]),
    ],
    dependencies: [
        // On Apple platforms the hashing in the TLS/X.509 path uses CryptoKit;
        // on Linux, swift-crypto provides the same API under `import Crypto`.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")
    ],
    targets: [
        // Thin C bridge to the system libpcap. No Swift here — just a module
        // map that exposes <pcap.h> and links -lpcap. macOS ships libpcap in
        // the SDK; on Linux install the development package (see providers).
        .systemLibrary(
            name: "Cpcap",
            path: "Sources/Cpcap",
            providers: [
                .apt(["libpcap-dev"]),
                .yum(["libpcap-devel"]),
                .brew(["libpcap"]),
            ]
        ),
        // Native Linux AF_PACKET capture helpers. The C compiles to an empty
        // translation unit off Linux (everything is `#ifdef __linux__`), so
        // the target is harmless on macOS and the dependency stays
        // unconditional.
        .target(
            name: "CLinuxPacket",
            path: "Sources/CLinuxPacket"
        ),
        // Pure-Swift core: byte readers/writers, addresses, the decoding model,
        // every protocol decoder, serialization and checksums, LinkType, and
        // the pcap/pcapng reader and writer. Must never depend on Cpcap or
        // CLinuxPacket: SwiftPacketCoreTests (CoreIsCFreeTests.swift) fails
        // to compile if either becomes reachable from here. Hashing and QUIC Initial decryption need CryptoKit,
        // a system framework on Apple platforms; on Linux swift-crypto
        // provides the same API.
        .target(
            name: "SwiftPacketCore",
            dependencies: [
                .product(
                    name: "Crypto", package: "swift-crypto",
                    condition: .when(platforms: [.linux])),
            ],
            // Where each protocol lives, for contributors; not a source file.
            exclude: ["Protocols/README.md"]
        ),
        // libpcap and AF_PACKET capture, libpcap file I/O, and BPF.
        .target(
            name: "SwiftPacketCapture",
            dependencies: ["SwiftPacketCore", "Cpcap", "CLinuxPacket"]
        ),
        // Stateful reassembly actors, built only on the core.
        .target(
            name: "SwiftPacketReassembly",
            dependencies: ["SwiftPacketCore"]
        ),
        // Umbrella that re-exports the three modules above, so
        // `import SwiftPacket` keeps giving the whole library.
        .target(
            name: "SwiftPacket",
            dependencies: ["SwiftPacketCore", "SwiftPacketCapture", "SwiftPacketReassembly"]
        ),
        // MAC OUI → vendor lookup, backed by a generated binary table shipped
        // as a resource.
        .target(
            name: "SwiftPacketOUI",
            dependencies: ["SwiftPacketCore"],
            exclude: ["Resources/generate-oui.py"],
            resources: [.copy("Resources/oui.bin")]
        ),
        // Example command-line tools that exercise the public API.
        .executableTarget(
            name: "list-interfaces",
            dependencies: ["SwiftPacket"]
        ),
        .executableTarget(
            name: "dump-pcap",
            dependencies: ["SwiftPacket"]
        ),
        .executableTarget(
            name: "live-dump",
            dependencies: ["SwiftPacket", "SwiftPacketOUI"]
        ),
        .executableTarget(
            name: "packet-bench",
            dependencies: ["SwiftPacket"]
        ),
        .executableTarget(
            name: "stage-bench",
            dependencies: ["SwiftPacket"]
        ),
        // Tests use Swift Testing (@Test / #expect), the idiomatic Swift 6 framework.
        // The test targets mirror the library modules. SwiftPacketCoreTests
        // deliberately depends on nothing that links libpcap, so building it
        // proves the core (and its tests) are C-free.

        // Byte fixtures and packet builders shared across test targets. Not a
        // product; depends on the core only, so the core tests stay C-free.
        .target(
            name: "SwiftPacketTestSupport",
            dependencies: ["SwiftPacketCore"],
            path: "Tests/SwiftPacketTestSupport"
        ),
        .testTarget(
            name: "SwiftPacketCoreTests",
            dependencies: ["SwiftPacketCore", "SwiftPacketOUI", "SwiftPacketTestSupport"]
        ),
        .testTarget(
            name: "SwiftPacketCaptureTests",
            dependencies: [
                "SwiftPacketCapture", "SwiftPacketCore", "Cpcap", "SwiftPacketTestSupport",
            ]
        ),
        .testTarget(
            name: "SwiftPacketReassemblyTests",
            dependencies: ["SwiftPacketReassembly", "SwiftPacketCore", "SwiftPacketTestSupport"]
        ),
        // The umbrella's own API and re-exports, plus tests that exercise
        // several modules together.
        .testTarget(
            name: "SwiftPacketTests",
            dependencies: [
                "SwiftPacket", "SwiftPacketCore", "SwiftPacketCapture",
                "SwiftPacketReassembly", "SwiftPacketOUI", "SwiftPacketTestSupport",
            ]
        ),
    ],
    // Compile the whole package in Swift 6 language mode: complete concurrency
    // checking is on by default, so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
