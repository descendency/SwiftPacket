import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

enum TestAEAD {
    static func seal(_ text: Data, key: Data, nonce: Data, authenticating: Data) -> Data {
        let box = try! AES.GCM.seal(text, using: SymmetricKey(data: key), nonce: .init(data: nonce), authenticating: authenticating)
        return box.ciphertext + box.tag
    }
}
