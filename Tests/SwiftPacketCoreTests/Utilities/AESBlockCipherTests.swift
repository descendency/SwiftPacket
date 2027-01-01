import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

@Suite("AES block cipher")
struct AESBlockCipherTests {
    @Test("FIPS 197 appendix C", arguments: [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ])
    func blocks(size: Int, expected: String) throws {
        let cipher = try #require(AESBlockCipher((0..<size).map { UInt8($0) }))
        let plain = [UInt8](hexBytes("00112233445566778899aabbccddeeff"))
        var block = plain
        cipher.encrypt(&block)
        #expect(Data(block) == hexBytes(expected))
        #expect(cipher.decryptCBC(block, initial: [UInt8](repeating: 0, count: 16)) == plain)
    }

    @Test("CBC and CTR of NIST SP 800-38A")
    func modes() throws {
        let cipher = try #require(AESBlockCipher(hexBytes("2b7e151628aed2a6abf7158809cf4f3c")))
        let plain = hexBytes("6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51")
        let cbc = hexBytes("7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2")
        #expect(cipher.decryptCBC(cbc, initial: 0..<16).map { Data($0) } == plain)
        #expect(cipher.decryptCBC(cbc.dropLast(), initial: 0..<16) == nil)
        let ctr = hexBytes("874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff")
        let result = cipher.applyCTR(ctr, counter: hexBytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"))
        #expect(Data(result.bytes) == plain)
        #expect(Data(result.next) == hexBytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdff01"))
    }

    @Test("CMAC of RFC 4493", arguments: [
        ("", "bb1d6929e95937287fa37d129b756746"),
        ("6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"),
        (
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
            "dfa66747de9ae63030ca32611497c827"
        ),
    ])
    func code(message: String, expected: String) throws {
        let cipher = try #require(AESBlockCipher(hexBytes("2b7e151628aed2a6abf7158809cf4f3c")))
        #expect(Data(cipher.authenticationCode(hexBytes(message))) == hexBytes(expected))
    }

    @Test("CCM of RFC 3610, packet vector 1")
    func ccm() throws {
        let cipher = try #require(AESBlockCipher(hexBytes("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")))
        let text = hexBytes("588c979a61c663d2f066d0c2c0f989806d5f6b61dac384")
        let nonce = hexBytes("00000003020100a0a1a2a3a4a5")
        let data = hexBytes("0001020304050607")
        #expect(cipher.openCCM(text, tag: hexBytes("17e8d12cfdf926e0"), nonce: nonce, authenticating: data) == Array(8...0x1e))
        #expect(cipher.openCCM(text, tag: hexBytes("17e8d12cfdf926e1"), nonce: nonce, authenticating: data) == nil)
    }

    @Test("SIV of RFC 5297 appendix A.1")
    func siv() {
        let key = hexBytes("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0 f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        let extra = hexBytes("101112131415161718191a1b1c1d1e1f2021222324252627")
        let sealed = hexBytes("85632d07c6e8f37f950acd320a2ecc93 40c02b9690c4dc04daef7f6afe5c")
        #expect(
            AESBlockCipher.openSIV(sealed, key: key, authenticating: [extra]).map { Data($0) }
                == hexBytes("112233445566778899aabbccddee"))
        #expect(AESBlockCipher.openSIV(sealed, key: key, authenticating: [extra.dropLast()]) == nil)
    }
}
