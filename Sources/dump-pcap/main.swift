import Foundation
import SwiftPacket

// Decodes and prints a summary of each packet in a .pcap or .pcapng file.
//
//   dump-pcap [-x] [--tls] [--flows] <file.pcap|file.pcapng> [bpf filter]
//
// -x       prints a per-layer legend and hex dump of each packet.
// --tls    runs TLSStreamAssembler and prints recovered TLS handshakes & certs.
// --flows  prints a flow-table summary grouped by canonical 5-tuple ConnectionKey.
//
// Example: dump-pcap -x capture.pcapng "udp port 53"

var args = Array(CommandLine.arguments.dropFirst())
var hexMode = false
var tlsMode = false
var flowMode = false

while let first = args.first, first.hasPrefix("-") {
    switch first {
    case "-x": hexMode = true
    case "--tls": tlsMode = true
    case "--flows": flowMode = true
    default:
        FileHandle.standardError.write(Data("Unknown option: \(first)\n".utf8))
        exit(2)
    }
    args.removeFirst()
}

guard !args.isEmpty else {
    FileHandle.standardError.write(
        Data("usage: dump-pcap [-x] [--tls] [--flows] <file.pcap|file.pcapng> [bpf filter]\n".utf8))
    exit(2)
}

let path = args[0]
let filterExpression = args.count >= 2 ? args[1] : nil

func describe(_ packet: Packet, index: Int) -> String {
    var parts = ["#\(index)", packet.summary]

    if let ip = packet.layer(IPv4.self) {
        parts.append("\(ip.sourceAddress) → \(ip.destinationAddress)")
    } else if let ip = packet.layer(IPv6.self) {
        parts.append("\(ip.sourceAddress) → \(ip.destinationAddress)")
    }

    if let tcp = packet.layer(TCP.self) {
        parts.append("tcp \(tcp.sourcePort)→\(tcp.destinationPort)")
    } else if let udp = packet.layer(UDP.self) {
        parts.append("udp \(udp.sourcePort)→\(udp.destinationPort)")
    }

    if let dns = packet.layer(DNS.self), let question = dns.questions.first {
        parts.append("dns \(dns.isResponse ? "response" : "query") \(question.name)")
    }
    if let tls = packet.layer(TLS.self), let sni = tls.serverName {
        parts.append("sni=\(sni)")
    }
    if let quic = packet.layer(QUIC.self), let sni = quic.serverName {
        parts.append("quic-sni=\(sni)")
    }

    return parts.joined(separator: "  ")
}

do {
    let url = URL(fileURLWithPath: path)
    let reader = try CaptureFileReader(contentsOf: url)
    var compiledFilters: [LinkType: BPFProgram] = [:]
    if let filterExpression {
        compiledFilters[reader.linkType] = try BPFProgram(
            filterExpression, linkType: reader.linkType)
        print("Filter: \(filterExpression)")
    }

    // The synchronous engine: this loop is single-threaded, so no actor hop
    // per packet. Timeouts follow each packet's capture timestamp.
    var tlsEngine = tlsMode ? TLSStreamAssembler.Engine() : nil
    var flowCounts: [ConnectionKey: (packets: Int, bytes: Int)] = [:]
    var count = 0

    for try await captured in reader.packets() {
        if let filterExpression {
            let program: BPFProgram
            if let existing = compiledFilters[captured.linkType] {
                program = existing
            } else {
                program = try BPFProgram(filterExpression, linkType: captured.linkType)
                compiledFilters[captured.linkType] = program
            }
            guard program.matches(captured) else { continue }
        }

        count += 1
        let packet = captured.decoded(using: .standard)

        if let key = packet.connectionKey, flowMode {
            let prev = flowCounts[key] ?? (0, 0)
            flowCounts[key] = (prev.packets + 1, prev.bytes + captured.data.count)
        }

        if tlsEngine != nil {
            let events = tlsEngine!.process(packet)
            for event in events {
                switch event.discovery {
                case .clientHello:
                    let sni = event.tls.serverName ?? "-"
                    let ja4 = event.tls.clientHello?.ja4 ?? "-"
                    print("TLS ClientHello  \(event.stream)  sni=\(sni)  ja4=\(ja4)")
                case .serverHello:
                    let ja4s = event.tls.serverHello?.ja4s ?? "-"
                    print("TLS ServerHello  \(event.stream)  ja4s=\(ja4s)")
                case .certificates:
                    let cn = event.tls.certificates.first?.subject.commonName ?? "-"
                    let fp = event.tls.certificates.first?.sha256Fingerprint ?? "-"
                    print("TLS Cert  \(event.stream)  cn=\(cn)  sha256=\(fp)")
                }
            }
        }

        if !tlsMode && !flowMode {
            print(describe(packet, index: count))
            if hexMode {
                print(packet.hexDump())
                print("")
            }
        }
    }

    _ = tlsEngine?.close()

    if flowMode {
        for (key, stats) in flowCounts.sorted(by: { $0.value.bytes > $1.value.bytes }) {
            let cid = key.communityID() ?? "-"
            print("\(key)  packets=\(stats.packets)  bytes=\(stats.bytes)  cid=\(cid)")
        }
    }

    print("\n\(count) packet(s) [\(reader.format)].")
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
