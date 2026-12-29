import Foundation
import SwiftPacket

/// Repeatable random numbers.
struct Random: RandomNumberGenerator {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func int(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &self) }
    mutating func bytes(_ count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8(truncatingIfNeeded: next()) }
    }
    /// Log-uniform: many small values, few large ones.
    mutating func size(_ low: Int, _ high: Int) -> Int {
        Int(exp(Double.random(in: log(Double(low))...log(Double(high)), using: &self)))
    }
}

/// Builds the bytes of frames and messages.
enum Wire {
    /// Concatenation without long chains of `+`, which are slow to type-check.
    static func join(_ parts: [UInt8]...) -> [UInt8] { Array(parts.joined()) }

    static func be16(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 255), UInt8(value & 255)] }
    static func be24(_ value: Int) -> [UInt8] { [UInt8(value >> 16 & 255)] + be16(value) }
    static func be32(_ value: UInt32) -> [UInt8] { be16(Int(value >> 16)) + be16(Int(value & 0xFFFF)) }

    struct Host {
        var isIPv6: Bool
        var address: [UInt8]
        static let client = Host(isIPv6: false, address: [10, 0, 0, 1])
        static let server = Host(isIPv6: false, address: [93, 184, 216, 34])
        static let client6 = Host(isIPv6: true, address: [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        static let server6 = Host(isIPv6: true, address: [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    }

    static func ethernet(_ type: Int) -> [UInt8] { [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2] + be16(type) }

    static func ip(
        _ from: Host, _ to: Host, _ proto: UInt8, _ payload: [UInt8], id: Int = 0, fragment: Int = 0x4000
    ) -> [UInt8] {
        if from.isIPv6 {
            return join(
                ethernet(0x86DD), [0x60, 0, 0, 0], be16(payload.count), [proto, 64], from.address, to.address, payload)
        }
        return join(
            ethernet(0x0800), [0x45, 0], be16(20 + payload.count), be16(id), be16(fragment), [64, proto, 0, 0],
            from.address, to.address, payload)
    }

    /// With the timestamp option, as nearly all real segments have.
    static func tcp(
        _ source: Int, _ destination: Int, seq: UInt32 = 1, ack: UInt32 = 1, flags: UInt8, _ payload: [UInt8] = []
    ) -> [UInt8] {
        join(
            be16(source), be16(destination), be32(seq), be32(ack),
            [0x80, flags, 0xFF, 0xFF, 0, 0, 0, 0, 1, 1, 8, 10], be32(seq), be32(ack), payload)
    }

    static func udp(_ source: Int, _ destination: Int, _ payload: [UInt8]) -> [UInt8] {
        join(be16(source), be16(destination), be16(8 + payload.count), [0, 0], payload)
    }

    // MARK: Messages

    static func record(_ type: UInt8, _ body: [UInt8]) -> [UInt8] { join([type, 3, 3], be16(body.count), body) }
    static func handshake(_ type: UInt8, _ body: [UInt8]) -> [UInt8] { join([type], be24(body.count), body) }

    static func clientHello(_ random: inout Random, _ name: String) -> [UInt8] {
        func ext(_ type: Int, _ body: [UInt8]) -> [UInt8] { join(be16(type), be16(body.count), body) }
        let host = Array(name.utf8)
        let extensions = join(
            ext(0, join(be16(host.count + 3), [0], be16(host.count), host)),
            ext(10, [0, 8, 0x11, 0xEC, 0, 0x1D, 0, 0x17, 0, 0x18]),
            ext(11, [1, 0]),
            ext(16, join([0, 12, 2, 0x68, 0x32, 8], Array("http/1.1".utf8))),
            ext(43, [4, 3, 4, 3, 3]),
            ext(13, [0, 8, 4, 3, 8, 4, 4, 1, 5, 3]),
            ext(5, [1, 0, 0, 0, 0]), ext(23, []), ext(35, []), ext(45, [1, 1]),
            ext(51, join([0, 36, 0, 0x1D, 0, 32], random.bytes(32))))
        let ciphers: [UInt8] = [
            0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30, 0xCC, 0xA9, 0xCC, 0xA8,
            0x00, 0x9C, 0x00, 0x9D, 0x00, 0x2F, 0x00, 0x35,
        ]
        let nonces = join([3, 3], random.bytes(32), [32], random.bytes(32))
        return handshake(
            1, join(nonces, be16(ciphers.count), ciphers, [1, 0], be16(extensions.count), extensions))
    }

    static func serverHello(_ random: inout Random) -> [UInt8] {
        let extensions = join([0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 0x1D, 0, 32], random.bytes(32))
        let nonces = join([3, 3], random.bytes(32), [32], random.bytes(32))
        return handshake(2, join(nonces, [0x13, 0x01, 0], be16(extensions.count), extensions))
    }

    /// A TLS 1.2 server flight: ServerHello and a two-certificate chain.
    static func serverFlight(_ random: inout Random) -> [UInt8] {
        let leaf = [UInt8](leafCertificate)
        let issuer = [UInt8](issuerCertificate)
        let chain = join(be24(leaf.count), leaf, be24(issuer.count), issuer)
        // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, renegotiation_info. Without
        // supported_versions, or the certificates would be encrypted.
        let hello = join([3, 3], random.bytes(32), [32], random.bytes(32), [0xC0, 0x2F, 0], [0, 5, 0xFF, 1, 0, 1, 0])
        return record(22, handshake(2, hello)) + record(22, handshake(11, be24(chain.count) + chain))
    }

    static func dns(_ random: inout Random, _ name: String, answers: Int) -> (query: [UInt8], response: [UInt8]) {
        var question: [UInt8] = []
        for label in name.split(separator: ".") { question += [UInt8(label.utf8.count)] + Array(label.utf8) }
        question += [0, 0, 1, 0, 1]
        let id = random.bytes(2)
        var records: [UInt8] = []
        for _ in 0..<answers { records += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + random.bytes(4) }
        return (
            join(id, [1, 0, 0, 1, 0, 0, 0, 0, 0, 0], question),
            join(id, [0x81, 0x80, 0, 1], be16(answers), [0, 0, 0, 0], question, records)
        )
    }

    static func httpRequest(_ path: String, _ host: String) -> [UInt8] {
        let head = """
            GET \(path) HTTP/1.1
            Host: \(host)
            User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36
            Accept: text/html,application/xhtml+xml
            Accept-Language: en-US,en;q=0.9
            Accept-Encoding: gzip, deflate
            Connection: keep-alive


            """
        return Array(head.replacingOccurrences(of: "\n", with: "\r\n").utf8)
    }

    static func httpResponse(body count: Int) -> [UInt8] {
        let head = """
            HTTP/1.1 200 OK
            Date: Sun, 27 Dec 2026 12:00:00 GMT
            Server: nginx
            Content-Type: text/html; charset=utf-8
            Content-Length: \(count)
            Cache-Control: max-age=600
            ETag: "abc123"


            """
        return Array(head.replacingOccurrences(of: "\n", with: "\r\n").utf8) + [UInt8](repeating: 0x61, count: count)
    }

    static let sshKEXInit: [UInt8] = {
        let lists = [
            "curve25519-sha256,ecdh-sha2-nistp256", "rsa-sha2-512,ssh-ed25519",
            "chacha20-poly1305@openssh.com,aes128-ctr", "chacha20-poly1305@openssh.com,aes128-ctr",
            "umac-64-etm@openssh.com,hmac-sha2-256", "umac-64-etm@openssh.com,hmac-sha2-256",
            "none,zlib@openssh.com", "none,zlib@openssh.com", "", "",
        ]
        var payload: [UInt8] = [20] + [UInt8](repeating: 0xAB, count: 16)
        for list in lists { payload += be32(UInt32(list.utf8.count)) + Array(list.utf8) }
        payload += [0, 0, 0, 0, 0]
        return join(be32(UInt32(payload.count + 5)), [4], payload, [0, 0, 0, 0])
    }()
    static let sshBanner = Array("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n".utf8)

    /// HPACK blocks from RFC 7541 C.4.1 and C.6.1.
    static let hpackRequest = Data([
        0x82, 0x86, 0x84, 0x41, 0x8C, 0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF,
    ])
    static let hpackResponse = Data([
        0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xAE, 0xC3, 0x77, 0x1A, 0x4B, 0x61, 0x96, 0xD0, 0x7A, 0xBE, 0x94, 0x10,
        0x54, 0xD4, 0x44, 0xA8, 0x20, 0x05, 0x95, 0x04, 0x0B, 0x81, 0x66, 0xE0, 0x82, 0xA6, 0x2D, 0x1B, 0xFF, 0x6E,
        0x91, 0x9D, 0x29, 0xAD, 0x17, 0x18, 0x63, 0xC7, 0x8F, 0x0B, 0x97, 0xC8, 0xE9, 0xAE, 0x82, 0xAE, 0x43, 0xD3,
    ])
}

// MARK: - A realistic mix

/// Interleaved sessions of DNS, TLS, QUIC, HTTP, SSH, ARP, ICMP and fragments.
enum Traffic {
    static func frames(count: Int) -> [CapturedPacket] {
        var frames: [CapturedPacket] = []
        frames.reserveCapacity(count)
        emit(count: count) { frames.append($0) }
        return frames
    }

    static func emit(count: Int, _ body: (CapturedPacket) throws -> Void) rethrows {
        var random = Random(state: 42)
        var active: [(frames: [[UInt8]], next: Int)] = []
        var sessions = 0
        var time: Int64 = 1_766_800_000_000_000_000
        for _ in 0..<count {
            while active.count < 400 {
                active.append((session(&random, sessions), 0))
                sessions += 1
            }
            let pick = random.int(0...399)
            let bytes = active[pick].frames[active[pick].next]
            time += Int64(random.int(1_000...19_000))
            try body(
                CapturedPacket(
                    data: Data(bytes),
                    info: CaptureInfo(
                        timestampNanoseconds: time, captureLength: bytes.count, originalLength: bytes.count),
                    linkType: .ethernet))
            active[pick].next += 1
            if active[pick].next == active[pick].frames.count {
                active.swapAt(pick, 399)
                active.removeLast()
            }
        }
    }

    /// Both directions of a TCP connection: handshake, data with delayed
    /// ACKs and about 0.5% of segments out of order, and close.
    private static func connection(
        _ random: inout Random, _ client: Wire.Host, _ server: Wire.Host, port: Int, to service: Int,
        request: [UInt8], response: [UInt8]
    ) -> [[UInt8]] {
        var frames: [[UInt8]] = []
        var clientSeq = UInt32(truncatingIfNeeded: random.next())
        var serverSeq = UInt32(truncatingIfNeeded: random.next())
        func up(_ flags: UInt8, _ payload: [UInt8] = []) {
            let segment = Wire.tcp(port, service, seq: clientSeq, ack: serverSeq, flags: flags, payload)
            frames.append(Wire.ip(client, server, 6, segment))
            clientSeq &+= UInt32(payload.count) + (flags & 3 != 0 ? 1 : 0)
        }
        func down(_ flags: UInt8, _ payload: [UInt8] = []) {
            let segment = Wire.tcp(service, port, seq: serverSeq, ack: clientSeq, flags: flags, payload)
            frames.append(Wire.ip(server, client, 6, segment))
            serverSeq &+= UInt32(payload.count) + (flags & 3 != 0 ? 1 : 0)
        }
        func pieces(_ bytes: [UInt8]) -> [[UInt8]] {
            stride(from: 0, to: bytes.count, by: 1428).map { Array(bytes[$0..<min($0 + 1428, bytes.count)]) }
        }
        up(0x02)
        down(0x12)
        up(0x10)
        for piece in pieces(request) { up(0x18, piece) }
        down(0x10)
        let first = frames.count
        for (index, piece) in pieces(response).enumerated() {
            down(0x10, piece)
            if index % 2 == 1 { up(0x10) }
        }
        for index in first..<max(first, frames.count - 2) where random.int(0...199) == 0 {
            frames.swapAt(index, index + 2)
        }
        up(0x11)
        down(0x11)
        up(0x10)
        return frames
    }

    private static func session(_ random: inout Random, _ index: Int) -> [[UInt8]] {
        let isIPv6 = random.int(0...9) < 3
        let port = random.int(1024...65_000)
        let name = "host\(index % 997).example\(index % 31).com"
        func host(_ first: UInt8) -> Wire.Host {
            isIPv6
                ? Wire.Host(isIPv6: true, address: [0x20, 1, 0xD, 0xB8, first, 0, 0, 0] + random.bytes(8))
                : Wire.Host(isIPv6: false, address: [first] + random.bytes(3))
        }
        let client = host(10)
        let server = host(93)
        switch random.int(0...99) {
        case 0..<42:
            let (query, response) = Wire.dns(&random, name, answers: random.int(1...6))
            return [
                Wire.ip(client, server, 17, Wire.udp(port, 53, query)),
                Wire.ip(server, client, 17, Wire.udp(53, port, response)),
            ]
        case 42..<69:
            var data = index % 3 == 0 ? Wire.serverFlight(&random) : Wire.record(22, Wire.serverHello(&random))
            data += Wire.record(20, [1])
            var left = random.size(2_000, 400_000)
            while left > 0 {
                let count = min(left, 16_384)
                data += Wire.record(23, random.bytes(count))
                left -= count
            }
            let hello = Wire.record(22, Wire.clientHello(&random, name))
            return connection(
                &random, client, server, port: port, to: 443,
                request: hello + Wire.record(23, random.bytes(random.size(100, 1200))), response: data)
        case 69..<70:
            return connection(
                &random, client, server, port: port, to: 22, request: Wire.sshBanner + Wire.sshKEXInit,
                response: Wire.join(Wire.sshBanner, Wire.sshKEXInit, random.bytes(random.size(2_000, 50_000))))
        case 70..<82:
            var frames = [Wire.ip(client, server, 17, Wire.udp(port, 443, [UInt8](Wire.quicInitial)))]
            for index in 0..<random.size(6, 250) {
                frames.append(
                    index % 4 == 3
                        ? Wire.ip(client, server, 17, Wire.udp(port, 443, [0x41] + random.bytes(38)))
                        : Wire.ip(server, client, 17, Wire.udp(443, port, [0x42] + random.bytes(1220))))
            }
            return frames
        case 82..<94:
            return connection(
                &random, client, server, port: port, to: 80,
                request: Wire.httpRequest("/assets/\(index)/index.html", name),
                response: Wire.httpResponse(body: random.size(200, 100_000)))
        case 94..<97:
            let padding = [UInt8](repeating: 0, count: 18)
            return [Wire.join(Wire.ethernet(0x0806), [0, 1, 8, 0, 6, 4, 0, 1], random.bytes(20), padding)]
        case 97..<99:
            let echo: [UInt8] = [isIPv6 ? 128 : 8, 0, 0, 0] + random.bytes(60)
            return [Wire.ip(client, server, isIPv6 ? 58 : 1, echo)]
        default:
            return fragments(of: Wire.udp(port, 9999, random.bytes(4000)), id: index & 0xFFFF)
        }
    }

    /// `datagram` as IPv4 fragments of up to 1480 bytes.
    static func fragments(of datagram: [UInt8], id: Int) -> [[UInt8]] {
        stride(from: 0, to: datagram.count, by: 1480).map { offset in
            let end = min(offset + 1480, datagram.count)
            return Wire.ip(
                .client, .server, 17, Array(datagram[offset..<end]), id: id,
                fragment: (end < datagram.count ? 0x2000 : 0) | offset / 8)
        }
    }
}

// MARK: - Fixed inputs

extension Wire {
    /// A client Initial with valid protection (RFC 9001), holding a ClientHello for www.example.com.
    static let quicInitial = Data(base64Encoded: """
        zQAAAAEI1w0yWeThy2MIHGY89Nc8TAQARJZjgCP72OADoecGEo4D/mYL0wopwrHXaVJiKMD9QDF0sXWLCZPtgd1yHUheiXqIGuDzmJZ33pMN0z\
        YcG3s3wRfP56T41ef+P985WMKDtY6PhMsDevPaYCppMSdZsVXDDJwx17QmUjPDCqMqkAOiwq21OthS7NWIarFHYJ7E9IMKAW9rlWqQwmsa35U3\
        ckKYhEyjyAXESZRv6jiWiCRSiNp1Il6aroSxdSJeco4T6N4EKs+ODpvByuSGiA0Eqr1UVKgeydbUsSXJoKbK7n1HaWAxH6XMn9C/1Wq7ZrlUlz\
        L1e6pkbYDrt+zRoRg6aFNEBmd1Eys16qi/q40fTYC7OrKV6yBa7Sm8xUu5I0GZSkvvjuCxktkxd5aRBFFArT+QF6s4AUAc8R+s9OeVkNpZGeRE\
        d/ffeLtscawgrwm2UVbDBUi07JrsRDohq7fNoo0lsgfAiWXsZqefjf5n/2e5hnho2HpDVZZOT7gA0gPdXAZB1HAGkXzsQ8F/4jPmN9kW3/1YEd\
        bjmk9cAyAGUwJ/VkjMEJBm8d6WE3UmBY8usyXBOiWpWkKUoDpjTDO28rerARByBJN/P74CPOjtDaRaHrrqgp3lqnmrQprX3L81JBz92tDyUOxq\
        cbjW75f3tErr3mQ3ix/aCdARd/3ydpCiqPys13ungST8vX+mIcviTWi1LWmix9jHyvbH1Yq0+fWAt5wq/cHI2FK00i95BGoF1WM+GmRzc6qqWE\
        JbH+kPZJCCXFtq7u2DlGlSL36WVghrSnxgErUoHn/UEqR+0LLVe7rKE3YQO4rXVp04WzGgG+ImcCZo256gZVgR/RhmWD7EoZcTwujGb3DsKScr\
        XDyNWKo/urOqUQHshlY1KmjFNqmAlRnrJoU2FIJ6o7yDPzfvNDM+HGrPbR2dLmp8sxSBormTAiW1D3Ea51iWwItxx+UQJwpaC//jmBmk8rYsb1\
        fNUXkgzvvZG87QWkHwsGmumHdOEYqxP6LMB4bPkxvvuxtXJstPvRghMshswfcAa3wkQPbfece7VeikRJJ2bx/PHaC4p8NBosFrwMTLNMxrFyq/\
        Wqv9qSWVsA0JgIf8cYI5WOcEPOmmnwC4aFmdh8UjbHbBn5upXtnrCSj1h3nihz27rCC5ebPVQGoyKAy/HtuNJPYydJyS+1In6tm6L9JSQ79PsP\
        EavdeKEmaMoiK/VAOHpplgL/Ywaz47cER5xN5cdo3wsmMEoUEvTlfsBSktL+XVFwJY0BugcIH56Txda2SsS0G2XVGZwO72FIhFQaLNwjr12/Vy\
        pcLvja0G9DkYjKHQM3TiNLMirBwGBYhN4pp0ykqA3M7GGDGQMTwicRGLdqF6BiuH8SW55sOwm3EYs5DdVUIA+OQlOCmFeE3jCAvfYxfqOol4Sw\
        o8IMe8GYbcx38F8P4aJKWLwtoARSF8HhB5VXITBAnwgVkCnF+n4Z8ZVlQy2s+3khYIIZQitjU5TTldAo1bRl80iuleInWrOVWkmPpZv09plBTW\
        HK2SbwRGPfFLoQjyAMWzmC+SHmpOObxUhvTzyCuFk8GZkjFlr4gNQ3QlfQ7r
        """)!

    /// A self-made RSA certificate for www.example.com, with the usual extensions.
    static let leafCertificate = Data(base64Encoded: """
        MIIDPjCCAuSgAwIBAgISBKGyw9Tl9gcYKTpLXG1+j5ASMAkGByqGSM49BAEwUDELMAkGA1UEBhMCVVMxHzAdBgNVBAoMFkV4YW1wbGUgVHJ1c3\
        QgU2VydmljZXMxIDAeBgNVBAMMF0V4YW1wbGUgSW50ZXJtZWRpYXRlIFIzMB4XDTI2MTIyODAwMzIxNVoXDTI5MDQwMTAwMzIxNVowbDELMAkG\
        A1UEBhMCVVMxEzARBgNVBAgMCkNhbGlmb3JuaWExFjAUBgNVBAcMDVNhbiBGcmFuY2lzY28xFjAUBgNVBAoMDUV4YW1wbGUsIEluYy4xGDAWBg\
        NVBAMMD3d3dy5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALZN8tCOyX1/a0xXA+DN/dshh6tL6iqXyyCcSIhR\
        ptytMxdoStF1GhplfveRHIHEPA5XW8YxK7abktD880jk6NfQAf8ne7/DE+fa8yFyAu92LDaoSvONXZUh0lJWi9NNsOeaTmgHh2FFIzZAbTFO8l\
        y2DXYDWzYKak5AAt7bZoXmtDe43l2lqFHxNoXRLD3S41swwSEAhOErhYep94B/u8TVWFPDdPRkrZOHThmKbHI06q/gYfFKhkP8LfhvOQYLGEq+\
        ss+gYhpL80ENg2ZpRVo5mcfn+QjO7qPdZxSJAIHW1krJSjlthkEpeO2y0wB9Gs7y0nFVm2m7tBGS7HITZd8CAwEAAaOBtzCBtDAMBgNVHRMBAf\
        8EAjAAMA4GA1UdDwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwSwYDVR0RBEQwQoIPd3d3LmV4YW1wbGUuY29tggtl\
        eGFtcGxlLmNvbYIPYXBpLmV4YW1wbGUuY29tghEqLmNkbi5leGFtcGxlLmNvbTAdBgNVHQ4EFgQUVj7gET7zwCERv6aEene6sWgFSx4wCQYDVR\
        0jBAIwADAJBgcqhkjOPQQBA0kAMEYCIQDwR5VpL7gm+b8MbrQfJg+bxIIDEJoXgc5Wzf5ihln3iQIhAKK8oRfYV/+R9f4J1KrMiT1A/D7o67o5\
        m2zQg1q3H5/C
        """)!

    /// The self-made EC certificate that signed ``leafCertificate``.
    static let issuerCertificate = Data(base64Encoded: """
        MIIChDCCAioCCQDSIhXKrtVRizAKBggqhkjOPQQDAjBQMQswCQYDVQQGEwJVUzEfMB0GA1UECgwWRXhhbXBsZSBUcnVzdCBTZXJ2aWNlczEgMB\
        4GA1UEAwwXRXhhbXBsZSBJbnRlcm1lZGlhdGUgUjMwHhcNMjYxMjI4MDAzMjE1WhcNMzYxMjI1MDAzMjE1WjBQMQswCQYDVQQGEwJVUzEfMB0G\
        A1UECgwWRXhhbXBsZSBUcnVzdCBTZXJ2aWNlczEgMB4GA1UEAwwXRXhhbXBsZSBJbnRlcm1lZGlhdGUgUjMwggFLMIIBAwYHKoZIzj0CATCB9w\
        IBATAsBgcqhkjOPQEBAiEA/////wAAAAEAAAAAAAAAAAAAAAD///////////////8wWwQg/////wAAAAEAAAAAAAAAAAAAAAD/////////////\
        //wEIFrGNdiqOpPns+u9VXaYhrxlHQawzFOw9jvOPD4n0mBLAxUAxJ02CIbnBJNqZnjhE50mt4GffpAEQQRrF9Hy4SxCR/i85uVjpEDydwN9gS\
        3rM6D0oTlF2JjClk/jQuL+Gn+bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1AiEA/////wAAAAD//////////7zm+q2nF56E87nKwvxjJVECAQED\
        QgAE7NnIcUa9BjpVL0zmR3ow1iVDsmmQvHFQST2/U4eufvy1mF8Pwe9snVwcMf1pAg9Noo+fvTY/8h0iUcKEkd8sXzAKBggqhkjOPQQDAgNIAD\
        BFAiEA4vZ5k+1Q/nqPVGbaPIPy4BjroNBXr4Sd0ytqbJKWts8CIGDsyMXr20OCrK8tLKtpm0Jqy3Q0XqUjMJ5Oa2F8yjrN
        """)!

}
