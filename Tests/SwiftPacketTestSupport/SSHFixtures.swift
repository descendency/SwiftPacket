import Foundation
import SwiftPacketCore

/// Shared SSH KEXINIT fixture builder (originally in the old `ConsumerUpdateTests`;
/// name kept so call sites are unchanged).
package enum SSHKEXInitTests {
    package static func sampleKEXInit() -> SSHKEXInit {
        let lists = [
            "curve25519-sha256,ecdh-sha2-nistp256",  // kex
            "rsa-sha2-512,ssh-ed25519",  // host key
            "chacha20-poly1305@openssh.com,aes128-ctr",  // enc c2s
            "chacha20-poly1305@openssh.com,aes128-ctr",  // enc s2c
            "umac-64-etm@openssh.com,hmac-sha2-256",  // mac c2s
            "umac-64-etm@openssh.com,hmac-sha2-256",  // mac s2c
            "none,zlib@openssh.com",  // comp c2s
            "none,zlib@openssh.com",  // comp s2c
            "",  // lang c2s
            "",  // lang s2c
        ]
        var payload: [UInt8] = [20]  // SSH_MSG_KEXINIT
        payload += [UInt8](repeating: 0xAB, count: 16)  // cookie
        for list in lists {
            let bytes = Array(list.utf8)
            payload += [UInt8(bytes.count >> 24), UInt8((bytes.count >> 16) & 0xFF),
                        UInt8((bytes.count >> 8) & 0xFF), UInt8(bytes.count & 0xFF)]
            payload += bytes
        }
        payload += [0]  // first_kex_packet_follows
        payload += [0, 0, 0, 0]  // reserved

        // Wrap in the SSH binary packet framing.
        let paddingLength = 4
        let packetLength = payload.count + paddingLength + 1
        var packet: [UInt8] = [
            UInt8(packetLength >> 24), UInt8((packetLength >> 16) & 0xFF),
            UInt8((packetLength >> 8) & 0xFF), UInt8(packetLength & 0xFF), UInt8(paddingLength),
        ]
        packet += payload + [UInt8](repeating: 0, count: paddingLength)
        return SSHKEXInit.parse(Data(packet))!
    }
}
