import Foundation

/// Messages and connections that other programs made. The messages are base64.
enum MailFixture {
    // Signed by dkimpy 1.1 with the two ways to simplify a message.
    static let relaxedMail = """
        REtJTS1TaWduYXR1cmU6IHY9MTsgYT1yc2Etc2hhMjU2OyBjPXJlbGF4ZWQvcmVsYXhlZDsgZD1leGFtcGxlLmNvbTsNCiBpPUBleGFtcGxlLm
        NvbTsgcT1kbnMvdHh0OyBzPXNlbDsgdD0xNzk4NzU2MTYwOyBoPWZyb20gOiB0byA6IHN1YmplY3QNCiA6IGZyb207IGJoPXB0eVZJbk9NYlc0
        UzhGNGNMcGdNYnJsNGdwTVZDVS82M3NvNGVqUDJpTFE9Ow0KIGI9Z3R1SWpMZDRKaUpCTjlsM0ZtelZNWFJCanNQK0lLbXQ1NUNLME5ORE1oT2
        xrWkNYd2pmbHNnU2NIaTdpcFpIWldmdmFZDQogR1J2NUM5cFR3M21ET2t3SG9tL2FNTmpFS0NxR2x5SGRIR0RXTjF4QWQvQ0ladFUvN1ZzTk01
        SkFpOER2KzlGWG1hOEJXek4NCiBSMXV2QUJMZXZmVytkek1PRWlLdjlraWt5eFN1bWRBPQ0KRnJvbTogYUBleGFtcGxlLmNvbQ0KVG86IGJAZX
        hhbXBsZS5vcmcNClN1YmplY3Q6ICBUd28gICB3b3Jkcw0KDQpMaW5lICB3aXRoIAkgYmxhbmtzIA0KDQpsYXN0DQoNCg0K
        """
    static let simpleMail = """
        REtJTS1TaWduYXR1cmU6IHY9MTsgYT1yc2Etc2hhMjU2OyBjPXNpbXBsZS9zaW1wbGU7IGQ9ZXhhbXBsZS5jb207DQogaT1AZXhhbXBsZS5jb2
        07IHE9ZG5zL3R4dDsgcz1zZWw7IHQ9MTc5ODc1NjE2MDsgaD1mcm9tIDogdG8gOiBzdWJqZWN0DQogOiBmcm9tOyBiaD1TOUZxLzRxQXplbXFs
        R1c0V0F5RHN6Ym9HRGZzNk54TG5XNGpjQWwwdlE4PTsNCiBiPWpvUjYxbDJPeWtkbXgra3d0NW11bk0zbi9JQ3RKRDNrbUtmbmFXZExkU1R3VU
        F2Zncwa0YrN0tvUTN0RWcrcUZTOGM5dg0KIDJIRVVWaHJMYk9MMDRjUWtBWDdCUHBIWndva0dQRjU3VDAzY3ZRQ2tjdldrTFFwRm05a0tKYU5z
        dnptYmNuTE9NbCtzRVpBDQogMEE4STlFemJieXVOOGsxWE1uK2ZkNjBEOUJ5NnJHdz0NCkZyb206IGFAZXhhbXBsZS5jb20NClRvOiBiQGV4YW
        1wbGUub3JnDQpTdWJqZWN0OiAgVHdvICAgd29yZHMNCg0KTGluZSAgd2l0aCAJIGJsYW5rcyANCg0KbGFzdA0KDQoNCg==
        """
    // Built by the email package of Python: parts in parts, and a message in a message.
    static let nestedMail = """
        RnJvbTogYUBleGFtcGxlLmNvbQ0KU3ViamVjdDogPT91dGYtOD9iPzVwZWw1cHlzNktxZUlPT0JxQT09Pz0gRW5nbGlzaA0KTUlNRS1WZXJzaW
        9uOiAxLjANCkNvbnRlbnQtVHlwZTogbXVsdGlwYXJ0L21peGVkOyBib3VuZGFyeT0iT1VUIg0KDQotLU9VVA0KQ29udGVudC1UeXBlOiBtdWx0
        aXBhcnQvYWx0ZXJuYXRpdmU7IGJvdW5kYXJ5PSJBTFQiDQoNCi0tQUxUDQpDb250ZW50LVR5cGU6IHRleHQvcGxhaW47IGNoYXJzZXQ9InV0Zi
        04Ig0KQ29udGVudC1UcmFuc2Zlci1FbmNvZGluZzogcXVvdGVkLXByaW50YWJsZQ0KDQpwbGFpbiA9M0QNCmxvbmcgbG9uZyBsb25nIGxvbmcg
        bG9uZyBsb25nIGxvbmcgbG9uZyBsb25nIGxvbmcgbG9uZyBsb25nIGxvbmcgbG9uZyBsb25nIGxvPQ0KbmcgbG9uZyBsb25nIGxvbmcgbG9uZy
        Bsb25nIGxvbmcgbG9uZyBsb25nIGxvbmcgbG9uZyBsb25nIGxvbmcgbG9uZyBsb25nID1DMz0NCj1CNg0KDQotLUFMVA0KTUlNRS1WZXJzaW9u
        OiAxLjANCkNvbnRlbnQtVHlwZTogbXVsdGlwYXJ0L3JlbGF0ZWQ7IGJvdW5kYXJ5PSJSRUwiDQoNCi0tUkVMDQpDb250ZW50LVR5cGU6IHRleH
        QvaHRtbDsgY2hhcnNldD0idXRmLTgiDQpDb250ZW50LVRyYW5zZmVyLUVuY29kaW5nOiA3Yml0DQoNCjxiPng8L2I+DQoNCi0tUkVMDQpDb250
        ZW50LVR5cGU6IGltYWdlL3BuZw0KQ29udGVudC1UcmFuc2Zlci1FbmNvZGluZzogYmFzZTY0DQpDb250ZW50LUlEOiA8aUB4Pg0KTUlNRS1WZX
        JzaW9uOiAxLjANCkNvbnRlbnQtRGlzcG9zaXRpb246IGlubGluZQ0KDQppVkJPUnc9PQ0KDQotLVJFTC0tDQoNCi0tQUxULS0NCg0KLS1PVVQN
        CkNvbnRlbnQtVHlwZTogbWVzc2FnZS9yZmM4MjINCkNvbnRlbnQtVHJhbnNmZXItRW5jb2Rpbmc6IDhiaXQNCk1JTUUtVmVyc2lvbjogMS4wDQ
        pDb250ZW50LURpc3Bvc2l0aW9uOiBhdHRhY2htZW50DQoNCkZyb206IGNAZXhhbXBsZS5uZXQNClN1YmplY3Q6IElubmVyDQpDb250ZW50LVR5
        cGU6IHRleHQvcGxhaW47IGNoYXJzZXQ9Imlzby04ODU5LTEiDQpDb250ZW50LVRyYW5zZmVyLUVuY29kaW5nOiBiYXNlNjQNCk1JTUUtVmVyc2
        lvbjogMS4wDQoNClkyRm02UTBLDQoNCi0tT1VULS0NCg==
        """

    // Python's smtplib and ftplib with the servers aiosmtpd and pyftpdlib, taken by a proxy.
    static let smtp: [(fromServer: Bool, bytes: String)] = [
        (true, "220 mail.example test\r\n"),
        (false, "ehlo client.example\r\n"),
        (true, "250-mail.example\r\n250-SIZE 33554432\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-AUTH LOGIN PLAIN\r\n250 HELP\r\n"),
        (false, "AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
        (true, "235 2.7.0 Authentication successful\r\n"),
        (false, "mail FROM:<zoe@example.com> size=779\r\n"),
        (true, "250 OK\r\n"),
        (false, "rcpt TO:<john@example.org>\r\n"),
        (true, "250 2.1.5 Ok\r\n"),
        (false, "rcpt TO:<nobody@example.org>\r\n"),
        (true, "550 5.1.1 No such user\r\n"),
        (false, "data\r\n"),
        (true, "354 End data with <CR><LF>.<CR><LF>\r\n"),
        (false, "From: =?utf-8?q?Zo=C3=AB?= <zoe@example.com>\r\nTo: \"Doe, John\" <john@example.org>, nobody@example.org\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe_aus_Z=C3=BCrich=2C_mit_einem_langen_Betre?=\r\n =?utf-8?q?ff_=C3=BCber_mehrere_Zeilen_=F0=9F=8E=89?=\r\nMessage-ID: <1@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"==1759870304285967633==\"\r\n\r\n--==1759870304285967633==\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\nHello\r\n..dot\r\n...two\r\nüber\r\n\r\n--==1759870304285967633==\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename*=utf-8''gr%C3%B6%C3%9Fe.bin\r\nMIME-Version: 1.0\r\n\r\nAAECZGF0YQ==\r\n\r\n--==1759870304285967633==--\r\n.\r\n"),
        (true, "250 2.0.0 Queued\r\n"),
        (false, "mail FROM:<a@example.com> size=1\r\n"),
        (true, "250 OK\r\n"),
        (false, "rcpt TO:<nobody@example.org>\r\n"),
        (true, "550 5.1.1 No such user\r\n"),
        (false, "rset\r\n"),
        (true, "250 OK\r\n"),
        (false, "quit\r\n"),
        (true, "221 Bye\r\n"),
    ]
    static let ftp: [(fromServer: Bool, bytes: String)] = [
        (true, "220 ready\r\n"),
        (false, "USER alice\r\n"),
        (true, "331 Username ok, send password.\r\n"),
        (false, "PASS secret\r\n"),
        (true, "230 Login successful.\r\n"),
        (false, "FEAT\r\n"),
        (true, "211-Features supported:\r\n EPRT\r\n EPSV\r\n MDTM\r\n MFMT\r\n MLST type*;perm*;size*;modify*;unique*;unix.mode;unix.uid;unix.gid;\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End FEAT.\r\n"),
        (false, "TYPE I\r\n"),
        (true, "200 Type set to: Binary.\r\n"),
        (false, "PASV\r\n"),
        (true, "227 Entering passive mode (127,0,0,1,227,96).\r\n"),
        (false, "REST 6\r\n"),
        (true, "350 Restarting at position 6.\r\n"),
        (false, "RETR a.txt\r\n"),
        (true, "125 Data connection already open. Transfer starting.\r\n226 Transfer complete.\r\n"),
        (false, "TYPE A\r\n"),
        (true, "200 Type set to: ASCII.\r\n"),
        (false, "PASV\r\n"),
        (true, "227 Entering passive mode (127,0,0,1,227,98).\r\n"),
        (false, "MLSD\r\n"),
        (true, "125 Data connection already open. Transfer starting.\r\n226 Transfer complete.\r\n"),
        (false, "TYPE A\r\n"),
        (true, "200 Type set to: ASCII.\r\n"),
        (false, "PASV\r\n"),
        (true, "227 Entering passive mode (127,0,0,1,227,100).\r\n"),
        (false, "LIST\r\n"),
        (true, "125 Data connection already open. Transfer starting.\r\n226 Transfer complete.\r\n"),
        (false, "TYPE I\r\n"),
        (true, "200 Type set to: Binary.\r\n"),
        (false, "PORT 127,0,0,1,227,102\r\n"),
        (true, "200 Active data connection established.\r\n"),
        (false, "STOR b.txt\r\n"),
        (true, "125 Data connection already open. Transfer starting.\r\n226 Transfer complete.\r\n"),
        (false, "MLST b.txt\r\n"),
        (true, "250-Listing \"/b.txt\":\r\n modify=20261231222646;perm=radfwMT;size=1;type=file;unique=1000010ga391555; /b.txt\r\n250 End MLST.\r\n"),
        (false, "QUIT\r\n"),
        (true, "221 Goodbye.\r\n"),
    ]

    // Built by Scapy.
    static let netflow9 = """
        00090003000003e86553f1000000000500000009000000240100000700080004000c000400070002000400010001000400380006005200
        0801000040c0000201c633640201bb06000004d20011223344556574683000000000c0000203c633640400351100000063001122334456
        65746831000000000000
        """
    static let netflow9Options = """
        00090001000003e86553f1000000000500000009000100180101000400080001000400220004002300010000
        """

    static func data(_ base64: String) -> Data { Data(base64Encoded: base64, options: .ignoreUnknownCharacters)! }
}
