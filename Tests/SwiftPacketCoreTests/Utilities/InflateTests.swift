import Foundation
import SwiftPacketTestSupport
import Testing

@testable import SwiftPacketCore

/// The compressed bytes come from the zlib of Python.
@Suite("Inflate")
struct InflateTests {
    private let text = Data(String(repeating: "She sells sea shells by the sea shore. ", count: 4).utf8)

    @Test("Fixed codes and stored blocks")
    func simple() {
        #expect(Inflate.expand(hexBytes("0bce4855284ecdc9290692890ac519606652a54209581c24925f94aaa7103c10ca00"), .raw) == text)
        #expect(Inflate.expand(hexBytes("7801019c0063ff5368652073656c6c7320736561207368656c6c7320627920746865207365612073686f72652e205368652073656c6c7320736561207368656c6c7320627920746865207365612073686f72652e205368652073656c6c7320736561207368656c6c7320627920746865207365612073686f72652e205368652073656c6c7320736561207368656c6c7320627920746865207365612073686f72652e20dc1636ad"), .zlib) == text)
    }

    @Test("Dynamic codes")
    func dynamic() throws {
        let packed = hexBytes(
            """
            78da1d50810dc030087aa5af012afe7fc1704993b6040141790684467a1c40589315b0c51e1496005e703eb043085519
            79797041aff685d1269adbada51c28322b8be50cf5f0e6b53dafe317c18162a59364bbaa42c8fbf07530d195013e5583
            636f6b2ee9e5354b104f213fd5845a197dc8e5443b3ee1489efd0c33359550d986c2636228278691e09590f042d1c700
            92abd3898c371d9a12ffd5f0bddb13c8ea91e6a61356fe098dacbac9657bba2e67f07acbc2399e59dae0dfa839351727
            5b074a95eba70f6ac59469
            """)
        let result = try #require(Inflate.expand(packed, .zlib))
        #expect(result.count == 400)
        #expect(Inflate.crc32([UInt8](result)) == 0xce55e721)
        #expect(Inflate.expand(packed, .zlib, maximumLength: 399) == nil)
        for length in 0..<packed.count { #expect(Inflate.expand(packed.prefix(length), .zlib) == nil) }
        var damaged = packed
        damaged[damaged.count - 1] ^= 1
        #expect(Inflate.expand(damaged, .zlib) == nil)
    }

    @Test("A gzip member with a file name, and two members in a row")
    func gzip() {
        let member = hexBytes("1f8b08080000000002ff612e747874000bce4855284ecdc9290692890ac519606652a54209581c24925f94aaa7103c10ca00c3106aaa9c000000")
        #expect(Inflate.expand(member, .gzip) == text)
        #expect(Inflate.expand(member + member, .gzip) == text + text)
    }
}
