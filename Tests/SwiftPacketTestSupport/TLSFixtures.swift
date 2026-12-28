import Foundation
import SwiftPacketCore

// Shared by several test targets, so it lives here rather than in one suite.

/// TLS record / handshake builders (formerly statics on `TLSTests`).
package enum TLSFixtures {

    // MARK: - Fixture builders

    /// Wraps `fragment` in a TLS record header.
    package static func record(type: UInt8, _ fragment: [UInt8]) -> [UInt8] {
        [type, 0x03, 0x03, UInt8(fragment.count >> 8), UInt8(fragment.count & 0xFF)] + fragment
    }

    /// Wraps a handshake body in its message header.
    package static func handshake(type: UInt8, _ body: [UInt8]) -> [UInt8] {
        [type, UInt8(body.count >> 16), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
            + body
    }

    package static func u16(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }

    package static func ext(_ type: UInt16, _ content: [UInt8]) -> [UInt8] {
        u16(type) + u16(UInt16(content.count)) + content
    }

    /// A ClientHello for `example.com` offering h2/http1.1, with GREASE mixed
    /// into the ciphers and groups. JA3 string:
    /// `771,4865-4866-49199,0-10-11-16-43-13,29-23,0`
    package static func clientHelloBody() -> [UInt8] {
        var body: [UInt8] = []
        body += u16(0x0303)  // legacy version
        body += Array(0..<32)  // random
        body += [0]  // session id: empty

        let ciphers: [UInt16] = [0x1301, 0x1302, 0xC02F, 0x0A0A]  // last is GREASE
        body += u16(UInt16(ciphers.count * 2)) + ciphers.flatMap(u16)
        body += [1, 0]  // compression: null

        var extensions: [UInt8] = []
        let name = Array("example.com".utf8)
        extensions += ext(0, u16(UInt16(name.count + 3)) + [0] + u16(UInt16(name.count)) + name)
        extensions += ext(10, u16(6) + u16(0x001D) + u16(0x0017) + u16(0x1A1A))  // groups + GREASE
        extensions += ext(11, [1, 0])  // point formats: uncompressed
        let alpn: [UInt8] = [2] + Array("h2".utf8) + [8] + Array("http/1.1".utf8)
        extensions += ext(16, u16(UInt16(alpn.count)) + alpn)
        extensions += ext(43, [4] + u16(0x0304) + u16(0x0303))  // supported versions
        extensions += ext(13, u16(4) + u16(0x0403) + u16(0x0804))  // signature algorithms
        body += u16(UInt16(extensions.count)) + extensions
        return body
    }

    /// A minimal one-cipher ClientHello carrying `extensions` (already encoded).
    package static func clientHello(
        version: UInt16 = 0x0303, isDTLS: Bool = false, extensions: [UInt8]
    ) -> Data {
        var body: [UInt8] = u16(version)
        body += [UInt8](repeating: 1, count: 32)
        body += isDTLS ? [0, 0] : [0]  // session id (and DTLS cookie): empty
        body += u16(2) + u16(0x1301)
        body += [1, 0]  // compression: null
        body += u16(UInt16(extensions.count)) + extensions
        return Data(body)
    }

    /// A TLS 1.2 ServerHello selecting ECDHE-RSA-AES128-GCM-SHA256 and h2.
    /// JA3S string: `771,49199,16`
    package static func serverHelloBody() -> [UInt8] {
        var body: [UInt8] = []
        body += u16(0x0303)
        body += Array(repeating: 0xAB, count: 32)
        body += [0]
        body += u16(0xC02F)
        body += [0]
        let alpn: [UInt8] = [2] + Array("h2".utf8)
        body += u16(UInt16(ext(16, u16(UInt16(alpn.count)) + alpn).count))
            + ext(16, u16(UInt16(alpn.count)) + alpn)
        return body
    }

    /// A Certificate handshake message carrying one certificate (the RSA test
    /// certificate by default).
    package static func certificateBody(_ certificate: Data = X509Fixtures.rsaCertificate) -> [UInt8] {
        let der = Array(certificate)
        let entry = [UInt8(der.count >> 16), UInt8((der.count >> 8) & 0xFF), UInt8(der.count & 0xFF)] + der
        let total = [UInt8(entry.count >> 16), UInt8((entry.count >> 8) & 0xFF), UInt8(entry.count & 0xFF)]
        return total + entry
    }
}

/// Certificate fixtures (formerly statics on `X509Tests`).
package enum X509Fixtures {

    /// One DER element with a definite length of up to 65,535 bytes.
    package static func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        if content.count < 128 { return [tag, UInt8(content.count)] + content }
        return [tag, 0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)] + content
    }

    /// An unsigned certificate (subject CN=leaf.test) built from DER parts.
    package static func certificate(
        version: [UInt8] = [2],
        issuerCommonName: [UInt8] = der(0x0C, Array("ca.test".utf8)),
        notBefore: [UInt8] = der(0x17, Array("260101000000Z".utf8)),
        publicKeyInfo: [UInt8]? = nil,
        extensions: [UInt8] = []
    ) -> Data {
        func name(_ value: [UInt8]) -> [UInt8] {
            let attribute = der(0x30, der(0x06, [0x55, 0x04, 0x03]) + value)
            return der(0x30, der(0x31, attribute))
        }
        let sha256RSA = der(0x06, [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])
        let algorithm = der(0x30, sha256RSA)
        let ed25519 = der(0x30, der(0x30, der(0x06, [0x2B, 0x65, 0x70])) + der(0x03, [0, 1, 2]))

        var tbs = der(0xA0, der(0x02, version))
        tbs += der(0x02, [1])
        tbs += algorithm
        tbs += name(issuerCommonName)
        tbs += der(0x30, notBefore + der(0x17, Array("270101000000Z".utf8)))
        tbs += name(der(0x0C, Array("leaf.test".utf8)))
        tbs += publicKeyInfo ?? ed25519
        if !extensions.isEmpty { tbs += der(0xA3, der(0x30, extensions)) }
        return Data(der(0x30, der(0x30, tbs) + algorithm + der(0x03, [0, 0])))
    }

    // A self-signed RSA-2048 certificate generated with OpenSSL:
    //   subject/issuer CN=test.swiftpacket.example, O=SwiftPacket Test, …
    //   SAN: DNS:test.swiftpacket.example, DNS:*.alt.swiftpacket.example, IP:192.0.2.7
    //   basicConstraints: critical, CA:TRUE
    //   validity: 2026-07-08 10:18:51Z … 2027-07-08 10:18:51Z
    //   serial: FA237774616B2A38
    package static let rsaCertificate = Data(base64Encoded: """
        MIID+jCCAuKgAwIBAgIJAPojd3Rhayo4MA0GCSqGSIb3DQEBCwUAMIGOMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZv\
        cm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzEZMBcGA1UECgwQU3dpZnRQYWNrZXQgVGVzdDEUMBIGA1UECwwLRW5naW5l\
        ZXJpbmcxITAfBgNVBAMMGHRlc3Quc3dpZnRwYWNrZXQuZXhhbXBsZTAeFw0yNjA3MDgxMDE4NTFaFw0yNzA3MDgxMDE4NTFa\
        MIGOMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzEZMBcGA1UECgwQ\
        U3dpZnRQYWNrZXQgVGVzdDEUMBIGA1UECwwLRW5naW5lZXJpbmcxITAfBgNVBAMMGHRlc3Quc3dpZnRwYWNrZXQuZXhhbXBs\
        ZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKtReFfu5DQPz1irXdCEvcNtTbSXi2cC6MO4itxEM1lXoN+zZdCG\
        tHEW+Dlczv0iGVL78mWdeuNpdGOxMQvTgKxrE8CTVBwxE9jVmJoVAgqHeJb1aMuJzA8VFQdEhW17OyIVFXDjtbmLMLBams2M\
        +/GRbPVv124jI0mpWFmp8Z0m61UgtiPlLSTPQ88RaWdFpCzs5dw8YVfIjjSWhzxQepB6l0RybP661lmmLX68fJfdbTeVHPex\
        FZJ7YeM8j5UIVHElUIJbujyce0rFjVBl5UdgB2/gYjMsHIMT+rD/S8zCu5grGtOmv+czYcPDoPbJTmlVTtQWaSUpHtFflW15\
        GCkCAwEAAaNZMFcwRAYDVR0RBD0wO4IYdGVzdC5zd2lmdHBhY2tldC5leGFtcGxlghkqLmFsdC5zd2lmdHBhY2tldC5leGFt\
        cGxlhwTAAAIHMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAKhyNqca6YxANwjC1Hg8de3IVFvPkcNVnst/\
        /EcQTvoga9X4h7UT273jJ5yNNQSahB8fnJ53Dl97OY+VI2YDXudsbaeGmoT5S9Q+BJZ4x1KXQt+gP/ha1fbL0zYZuZlLbbfm\
        jvNP+RAuKzuXC8cOSqM1TEO6ShPsnylb2r5bnFIiOa92IYP1Sh+7EUXXNNXqkFXWbC1iGR1PU8ZGbpfgpY0Tt8UWDL+cKiga\
        0oYE/7oQeyx3hx80kDwVrQ67zrwycj2gWVXaS6tOWTPH9wFRvN7E2c03lFsK8swuESM5ZQud4OeNONsav9te6TBSpJIm1M17\
        XNQUoiuZ/zcT0cTrDaU=
        """)!
}
