import Foundation
import Testing
@testable import SwiftPacketCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@Suite("HKDF with labels")
struct HKDFExpansionTests {
    @Test("the same as the crypto library, also over several blocks", arguments: [false, true], [1, 12, 32, 33, 48, 130])
    func matchesLibrary(usesSHA384: Bool, length: Int) {
        let secret = Data(repeating: 0xA5, count: usesSHA384 ? 48 : 32)
        let context = Data([1, 2, 3])
        var info = Data([0, UInt8(length), 9])
        info += Data("tls13 key".utf8)
        info += Data([3, 1, 2, 3])
        let expected = usesSHA384
            ? HKDF<SHA384>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
            : HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        let bytes = expected.withUnsafeBytes { Data($0) }
        let expansion = HKDFExpansion(secret: secret, usesSHA384: usesSHA384)
        #expect(expansion.label("key", context: context, length: length) == bytes)
        // The start of the code must not change with its use.
        #expect(expansion.label("key", context: context, length: length) == bytes)
        #expect(TLS13TrafficKeys.hkdfExpandLabel(
            prk: secret, label: "key", context: context, length: length, useSHA384: usesSHA384) == bytes)
    }
}
