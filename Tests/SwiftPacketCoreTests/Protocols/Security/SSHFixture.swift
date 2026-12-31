/// A login with one command between two asyncssh 2.21 peers: AES-256 in GCM after Curve25519.
enum SSHGCMFixture {
    static let keyLog = """
        a6dd5333c05ef16ac927c8bb22db3fe7 SHARED_SECRET 00d6b9c168fa375be2f5eee34634939d4108082c58249fc8828603dba8d95bd436
        """
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            U1NILTIuMC1maXh0dXJlX2MNCg==
            """),
        (true, """
            U1NILTIuMC1maXh0dXJlXzEuMA0KAAAChAsUFBPWYfE1N54HJeXcTGtIQwAAADljdXJ2ZTI1NTE5LXNoYTI1NixleHQtaW5mby1zLGtl
            eC1zdHJpY3Qtcy12MDBAb3BlbnNzaC5jb20AAAALc3NoLWVkMjU1MTkAAAAWYWVzMjU2LWdjbUBvcGVuc3NoLmNvbQAAABZhZXMyNTYt
            Z2NtQG9wZW5zc2guY29tAAAA4WhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi01MTItZXRtQG9wZW5zc2guY29t
            LGhtYWMtc2hhMS1ldG1Ab3BlbnNzaC5jb20saG1hYy1zaGEyLTI1NixobWFjLXNoYTItNTEyLGhtYWMtc2hhMSxobWFjLXNoYTI1Ni0y
            QHNzaC5jb20saG1hYy1zaGEyMjRAc3NoLmNvbSxobWFjLXNoYTI1NkBzc2guY29tLGhtYWMtc2hhMzg0QHNzaC5jb20saG1hYy1zaGE1
            MTJAc3NoLmNvbQAAAOFobWFjLXNoYTItMjU2LWV0bUBvcGVuc3NoLmNvbSxobWFjLXNoYTItNTEyLWV0bUBvcGVuc3NoLmNvbSxobWFj
            LXNoYTEtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi0yNTYsaG1hYy1zaGEyLTUxMixobWFjLXNoYTEsaG1hYy1zaGEyNTYtMkBzc2gu
            Y29tLGhtYWMtc2hhMjI0QHNzaC5jb20saG1hYy1zaGEyNTZAc3NoLmNvbSxobWFjLXNoYTM4NEBzc2guY29tLGhtYWMtc2hhNTEyQHNz
            aC5jb20AAAAEbm9uZQAAAARub25lAAAAAAAAAAAAAAAAAA28ZZcUlyslCCWV
            """),
        (false, """
            AAAFXAQUpt1TM8Be8WrJJ8i7Its/5wAAADljdXJ2ZTI1NTE5LXNoYTI1NixleHQtaW5mby1jLGtleC1zdHJpY3QtYy12MDBAb3BlbnNz
            aC5jb20AAALqcnNhLXNoYTItMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLHJzYS1zaGEyLTUxMi1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxz
            c2gtcnNhLWNlcnQtdjAxQG9wZW5zc2guY29tLHNrLXNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tLHNrLWVjZHNhLXNoYTIt
            bmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20sc3NoLWVkMjU1MTktY2VydC12MDFAb3BlbnNzaC5jb20sc3NoLWVkNDQ4LWNlcnQt
            djAxQG9wZW5zc2guY29tLGVjZHNhLXNoYTItbmlzdHA1MjEtY2VydC12MDFAb3BlbnNzaC5jb20sZWNkc2Etc2hhMi1uaXN0cDM4NC1j
            ZXJ0LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLW5pc3RwMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLGVjZHNhLXNoYTItMS4zLjEz
            Mi4wLjEwLWNlcnQtdjAxQG9wZW5zc2guY29tLHJzYS1zaGEyLTI1Nixyc2Etc2hhMi01MTIsc3NoLXJzYS1zaGEyMjRAc3NoLmNvbSxz
            c2gtcnNhLXNoYTI1NkBzc2guY29tLHNzaC1yc2Etc2hhMzg0QHNzaC5jb20sc3NoLXJzYS1zaGE1MTJAc3NoLmNvbSxzc2gtcnNhLHNr
            LXNzaC1lZDI1NTE5QG9wZW5zc2guY29tLHNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20sd2ViYXV0aG4tc2stZWNkc2Et
            c2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbSxzc2gtZWQyNTUxOSxzc2gtZWQ0NDgsZWNkc2Etc2hhMi1uaXN0cDUyMSxlY2RzYS1zaGEy
            LW5pc3RwMzg0LGVjZHNhLXNoYTItbmlzdHAyNTYsZWNkc2Etc2hhMi0xLjMuMTMyLjAuMTAAAAAWYWVzMjU2LWdjbUBvcGVuc3NoLmNv
            bQAAABZhZXMyNTYtZ2NtQG9wZW5zc2guY29tAAAA4WhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi01MTItZXRt
            QG9wZW5zc2guY29tLGhtYWMtc2hhMS1ldG1Ab3BlbnNzaC5jb20saG1hYy1zaGEyLTI1NixobWFjLXNoYTItNTEyLGhtYWMtc2hhMSxo
            bWFjLXNoYTI1Ni0yQHNzaC5jb20saG1hYy1zaGEyMjRAc3NoLmNvbSxobWFjLXNoYTI1NkBzc2guY29tLGhtYWMtc2hhMzg0QHNzaC5j
            b20saG1hYy1zaGE1MTJAc3NoLmNvbQAAAOFobWFjLXNoYTItMjU2LWV0bUBvcGVuc3NoLmNvbSxobWFjLXNoYTItNTEyLWV0bUBvcGVu
            c3NoLmNvbSxobWFjLXNoYTEtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi0yNTYsaG1hYy1zaGEyLTUxMixobWFjLXNoYTEsaG1hYy1z
            aGEyNTYtMkBzc2guY29tLGhtYWMtc2hhMjI0QHNzaC5jb20saG1hYy1zaGEyNTZAc3NoLmNvbSxobWFjLXNoYTM4NEBzc2guY29tLGht
            YWMtc2hhNTEyQHNzaC5jb20AAAAEbm9uZQAAAARub25lAAAAAAAAAAAAAAAAAIhgVroAAAAsBh4AAAAgYgaF3tuY6zs9CIG+a1ol8Jdi
            EUA5e8UqmS0TY7J93Hvv4V3+6hE=
            """),
        (true, """
            AAAAvAgfAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBAFADIpZH3OovCESj4VLfrl9PVQadCnTZBGjtTowvXfwAAACCv9jK1QkMGlTB80JTW
            Zew1+C9sVdrB26kujlvrCoAsbAAAAFMAAAALc3NoLWVkMjU1MTkAAABAFFAurVPvmlnnIY3RETKTtNcSGHLNS8rbRAl2JZEqeY1pdMU/
            frrV9QVWf62GHspzg2kxEu8IqTZDpNddXM/7AN+671U8+TjlAAAADAoVDfg3jClfrA1P1wAAA7C5tJqo6tHYwB0wsLoFjLEW6Y8Vk8ug
            izU5Mz6/azi1NtZBaNYhtHV/u3vm2lN5DCd/JUlg308Xf071yQWVeFYYyedPVsXHGC3cLVsJOQC0NeKCrrPFZCDlh1gLD9lAypUCUjhq
            XmUkXIjcOEB+CPKwgdlUm89n5NysfH0UW+TesrVWraVgqiHFK/650seceWyWMBnNmgBgmOv0jHmXHaufCjUeiSHu/7QU0bHlQT0x8lky
            HygYOimO0lORuXE8d/NyCB9kaYq8HBmUvVh3pL09WzfVWvvQjINTAAgpQ02JzwyrpIrB1SMi5xadWPWsj0uwBTqus/a76xoiDEg/cbMB
            VadQUhGUvyy/dfmCAS2BrbWR4mKCdPQ6ERhA1YWTxLkBvNyPOlgs6/yd2xSrukMpvEJqVglxkacGJWj9Zn39oZAC36y3LeENE7Lmqbj6
            OzMYiUJWyTAfPXzn5ItAe3PnWOpWAg6p5I/BHFJSHITVYUdxUdYFqxELyDRJKMrIGaJ6NkOdzjz8Zu3MWpIIRvGvlHiwvLoK0QBhv1m2
            Ele0txE0yf5YsyluqcKp00tjz1jnTGg8HXJKZhn/bGjGo3z1tRL5OIsJVLQxwywKFwIeJYlGd/l5NrzcRAPtiRm0SH1YXb9ovT1MZa7q
            yk2v+Xqa0a0Nn5rnDhZ2ODGgEmMtpD+QWb4cShw7Vt+4v8+LUw6wtyn0ti/P5YcswxYrLvn7npks9ECGKsvVLq5V3pS21BHdVn7US8uf
            l8B/YJ1iTsmaMo9JCMfOv1OdDkF64I7lPqAGHzrbq4fLZs+kcm4Vd832oDvN3/Q8tLJMvt1nf98mEWq0eYiU7mCeN7mtgdnjjJvCb5oG
            XfwMFJcojarLQvoaQTq5i1A8aqx1dpGTrqdZp70NqhYNAC7HQp6RbHDBbkWwbVplN32vo6NGDlJx/MWHVPATgL+7ihdUjA7ONJ2hcdkG
            vhX/ZiA4e128mWKJww2ufx9VfQLCPpF2qXQ2hczjWJgPFrNd/ORS7Zgd9ODGY1ckzweOJQY3hUdhxMzqFt95Pdi3+uHvb97DzRwPXhid
            5JCJ7csXX29sPFpwDAQMxDrI04JHqTNjE6ilxSmhxl4rbYdwc3iFqHrQBwJAiyQoii1mslQ1juheoMSKb4llqA0h/LG6QNOwkm4U9xXE
            HCK7jnv0yv5m9tzQvUN64EQBXcf5X8bnjWOlCmZhh5cigC6UauCt7gxZyxX2/xcSYGoAX7TflEZBDRRVFVsbwWqkJAxi6DYzj9W//y8y
            JAs=
            """),
        (false, """
            AAAADAoVfWA7UxZwW603YgAAADDkSzDD9+YT9G4Pp3WHYhEyNyqBMxcDCwfukeheDMHHiTyLLscLeF7HcnjR2jK+iOE7S4JvWBI2ZpvE
            nZAaWqdgAAAAIDip6aTpgKeRkDaZjkMLxyLs81aqElIJnchVMKIllNlWW8zogeW/i8GBJ7cSJlujGw==
            """),
        (true, """
            AAAAIDI31V6OR7QGEJRqZusHq2ZrbSNNfDknAES0tBYVNB9FRiJMnWrhPblYo0zuEjMNaw==
            """),
        (false, """
            AAAAEDEeOkWFyQjymY1uUQuuwX8fnAvcpNlRZw4CG3z++2XgAAAAMFFvfIsRbpA7zuacM8rRYCAlqlj0dSxb4/TOc0hc13TIMfqZOCtf
            cZplYpf/jQ65Ko/JybEi4J9Ffsrq3CgxGQI=
            """),
        (true, """
            AAAAEMWh9kHH8tZ1m1+JPXZIAo4xpbo5SrQOfSbwVayklQc5AAAAMAKvohS6qWNURJW2/klYWBRf9le8JLbfPFjMBbHKkHr4HixBC6z9
            KIwcPt0F2y3+BTKeSWmBB26bN6As5co1ues=
            """),
        (false, """
            AAAAEAuMc/Q/jtlTifUYt0li3RuzKscP6jF0KOs6+Q1Y7QT3AAAAQO4PlmE5yicL+p1cjP8ZOqWLG3xYFxKsbVqWRs5UtBiMgGuyg5kC
            ZPBDe2AzLuitiqgyrw64I53BuzzwWuEmb0gqSuOoVo8hF5dK5+dmvmxu
            """),
        (true, """
            AAAAEOHfilQ6qLjLkeH+OMQKvYvYwdbThPbh63cW49sj9XBWAAAAEDMNJPgDa7+oaAQNP1u38UZk/BA/DWkbVOJjT4nUFCq/
            """),
        (false, """
            AAAAEHDn/7p6vHN6iOQT3HTrIb8S8fKq6dLoCAyQEYXECsvCAAAAILVDYtXkR8oiryoU7U+XnCjP8WpHipbhqqJ9708ZI941RKFS5Osz
            glgsiO8+GcgmdQ==
            """),
        (true, """
            AAAAEG975mUndDLLbl6YWXOVCX1hnC2XOUhb+6nZGixlnf5rAAAAID0oFkhQr2ojWGxKyFGRb0A2oo1s+XTcfSGgfOdfLLXOLxcGwto+
            1I4VdBkIXLrtEg==
            """),
        (false, """
            AAAAEBebyyEb97CeKATKcUmLELNY7ofyZEBGYDU94r1ghiNvAAAAIMiFfVaxeH4jLmEWgWBbtuq6L/qqYLlV7oVZWMaf/vmk8NnfA8Td
            cxyl0kh+i0lRzQ==
            """),
        (true, """
            AAAAEPaN1PQtKg/mDdm67TxqYiNv31OVgj5ck8/Y60Hz8QbaAAAAEE22H71mEAPlA4CLy9AsCBNAyXBnceEeBr6CiqwSzgMzAAAAEGXU
            beqGy64+wPNb3ZFGuaeTH9UT7OkOef4yPTCQ8NhRAAAAIJGR2ap1o0Yn/dcxuO9aDYvxG18zHZTWlTtRm78HJkdqF+7pFeFvVkFoYjt9
            RVtvWQAAABAk4jIX0UqRpUJnqPEsje2KJ6Oi+SEgKmcQx34Ho4dCwgAAACDqOz6ACF3pSFa8q7sl7QWix/Dv4s/fiCjlzNY7O4Ozi2yM
            b5W1nWrg5fgTEQ+Be7cAAAAQzWhQuwS2dCMqVAgGF0b9J/uL8OjYHk0ytB3hAau/URoAAAAggienrItGVouZm4K32jy1KOjzpkFuC11n
            3NOxn8Ryv7GcLpGJgPN3QgN5pjeXfVX3AAAAEAQmwlhMmYn2aRYi9CzntBdmoVBIus8F56c6UEJ9ss7XAAAAEOFHCj3/TnnSfwdnVykc
            wEIIPDBqT4pTRRHwFaK/Cn8n
            """),
        (false, """
            AAAAEDqNeuXm4lrTXB8iAlp5V2XHcPT2wFROxy4xeokk8OeKAAAAEDu5K3yRAgBnmapC+RbZfu7nUO0tjRoEuTrzFFgeqpLkAAAAQIXK
            1Zo5wwfqpdZlejzl6FhbuzTGxxbWwPy9dX6q7p8oe7QH1POx4YPeZ308b8amtVgsfi6GVdjD2FAaStkr3+WdWF/ngcCbOBSMsxxbwYp9
            """),
    ]
}

/// A login with one command between two asyncssh 2.21 peers: ChaCha20 after P-384.
enum SSHChaChaFixture {
    static let keyLog = """
        3fa9f4907535eb4a7bc09e6669ba78e5 SHARED_SECRET 00ebcd16bbb18d21add60d0aec1684abacabf229a0b1ef6fd2aa6034f5c0a249b7700ad57365de84c5b6eece57555a6f92
        """
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            U1NILTIuMC1maXh0dXJlX2MNCg==
            """),
        (true, """
            U1NILTIuMC1maXh0dXJlXzEuMA0KAAACjAQU9rEQfaAoWRhBi3uJJaYdxQAAADplY2RoLXNoYTItbmlzdHAzODQsZXh0LWluZm8tcyxr
            ZXgtc3RyaWN0LXMtdjAwQG9wZW5zc2guY29tAAAAC3NzaC1lZDI1NTE5AAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAA
            HWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAA4WhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi01MTIt
            ZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMS1ldG1Ab3BlbnNzaC5jb20saG1hYy1zaGEyLTI1NixobWFjLXNoYTItNTEyLGhtYWMtc2hh
            MSxobWFjLXNoYTI1Ni0yQHNzaC5jb20saG1hYy1zaGEyMjRAc3NoLmNvbSxobWFjLXNoYTI1NkBzc2guY29tLGhtYWMtc2hhMzg0QHNz
            aC5jb20saG1hYy1zaGE1MTJAc3NoLmNvbQAAAOFobWFjLXNoYTItMjU2LWV0bUBvcGVuc3NoLmNvbSxobWFjLXNoYTItNTEyLWV0bUBv
            cGVuc3NoLmNvbSxobWFjLXNoYTEtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi0yNTYsaG1hYy1zaGEyLTUxMixobWFjLXNoYTEsaG1h
            Yy1zaGEyNTYtMkBzc2guY29tLGhtYWMtc2hhMjI0QHNzaC5jb20saG1hYy1zaGEyNTZAc3NoLmNvbSxobWFjLXNoYTM4NEBzc2guY29t
            LGhtYWMtc2hhNTEyQHNzaC5jb20AAAAEbm9uZQAAAARub25lAAAAAAAAAAAAAAAAAFvdJeQ=
            """),
        (false, """
            AAAFbAUUP6n0kHU160p7wJ5mabp45QAAADplY2RoLXNoYTItbmlzdHAzODQsZXh0LWluZm8tYyxrZXgtc3RyaWN0LWMtdjAwQG9wZW5z
            c2guY29tAAAC6nJzYS1zaGEyLTI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi01MTItY2VydC12MDFAb3BlbnNzaC5jb20s
            c3NoLXJzYS1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxzay1zc2gtZWQyNTUxOS1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxzay1lY2RzYS1zaGEy
            LW5pc3RwMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tLHNzaC1lZDQ0OC1jZXJ0
            LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLW5pc3RwNTIxLWNlcnQtdjAxQG9wZW5zc2guY29tLGVjZHNhLXNoYTItbmlzdHAzODQt
            Y2VydC12MDFAb3BlbnNzaC5jb20sZWNkc2Etc2hhMi1uaXN0cDI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLTEuMy4x
            MzIuMC4xMC1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi0yNTYscnNhLXNoYTItNTEyLHNzaC1yc2Etc2hhMjI0QHNzaC5jb20s
            c3NoLXJzYS1zaGEyNTZAc3NoLmNvbSxzc2gtcnNhLXNoYTM4NEBzc2guY29tLHNzaC1yc2Etc2hhNTEyQHNzaC5jb20sc3NoLXJzYSxz
            ay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbSxzay1lY2RzYS1zaGEyLW5pc3RwMjU2QG9wZW5zc2guY29tLHdlYmF1dGhuLXNrLWVjZHNh
            LXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20sc3NoLWVkMjU1MTksc3NoLWVkNDQ4LGVjZHNhLXNoYTItbmlzdHA1MjEsZWNkc2Etc2hh
            Mi1uaXN0cDM4NCxlY2RzYS1zaGEyLW5pc3RwMjU2LGVjZHNhLXNoYTItMS4zLjEzMi4wLjEwAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9w
            ZW5zc2guY29tAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAA4WhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tLGht
            YWMtc2hhMi01MTItZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMS1ldG1Ab3BlbnNzaC5jb20saG1hYy1zaGEyLTI1NixobWFjLXNoYTIt
            NTEyLGhtYWMtc2hhMSxobWFjLXNoYTI1Ni0yQHNzaC5jb20saG1hYy1zaGEyMjRAc3NoLmNvbSxobWFjLXNoYTI1NkBzc2guY29tLGht
            YWMtc2hhMzg0QHNzaC5jb20saG1hYy1zaGE1MTJAc3NoLmNvbQAAAOFobWFjLXNoYTItMjU2LWV0bUBvcGVuc3NoLmNvbSxobWFjLXNo
            YTItNTEyLWV0bUBvcGVuc3NoLmNvbSxobWFjLXNoYTEtZXRtQG9wZW5zc2guY29tLGhtYWMtc2hhMi0yNTYsaG1hYy1zaGEyLTUxMixo
            bWFjLXNoYTEsaG1hYy1zaGEyNTYtMkBzc2guY29tLGhtYWMtc2hhMjI0QHNzaC5jb20saG1hYy1zaGEyNTZAc3NoLmNvbSxobWFjLXNo
            YTM4NEBzc2guY29tLGhtYWMtc2hhNTEyQHNzaC5jb20AAAAEbm9uZQAAAARub25lAAAAAAAAAAAAAAAAADDc9fC9AAAAbAUeAAAAYQSp
            v+nJMIe5cQ04ekZ0B1DbEWe0eLxbc+OAvjPbnh7LztoUoh1gIgF0v8S//oE2PHCoYfzagpOp4294ijAFPbTHtAB4EKUJnninFpSaKukc
            oU6rwwkRITVEN5ZMYpKcT51+sageYw==
            """),
        (true, """
            AAAA/AcfAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBAFADIpZH3OovCESj4VLfrl9PVQadCnTZBGjtTowvXfwAAAGEEIg4L+ZhuL9g7JT4Z
            HGq9DF4OKAOdEgxm3zxRlgRUNa8awJoR3FOVgG9aFQYi+eGUPaslTCy79ARNPPkYHbp40uf1WjupiOYXgrvLt3xvHeHJPicK9HWHgcme
            Bo2j1kc5AAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBlQFIClBxyZ7A0H32L0x5PCKm4PVoM72t8XRkYwC0exJ0pB6FdWF+rFVGiQHjFx4jf
            DJjTMuvTkEDpmJWbJk4CpdWG7TDAyAAAAAwKFbk2GvzLOWsnFBvMUgWwQ/fpY2tyJDCwih1P3w1qAFQm6B9J4xk8qIpjf2wvTXwhQQ2E
            4cwWVPk/3o9KBDv53IowYh66mJCZW95haOxMbjOpFDNtZVsw/UmqjCds7r/jXfo9hL5mL2nTO4SpxH768r8EEkxOJQv0ION+mT1WrEyi
            nq5RBfBL9AviWVbhpyFxLgnO+mgLeKNM5j2YbmP+khIjv/Fec2nWetTDsmrde6I5FyZp6aYplSfKTHGXSmTl+qG4HkUByTDNS77Xxj1Y
            XBkkyrDbj0vzzBVawSKPwszmrgFb7mgWjTNqEjDS1I1FTszst8bISaxgzbfT03UMowTOtD+8Ea5ghdhADQFrBoMz9xsM07q/vq0UJe9b
            ell1qqZhXy5k8IwqMm0BMYgSfk3jPxO+o1JU+pDkysQRxi3jcPDYG4bfkE7cvEgiQ8Xi6skTfoN8l5VFkAoJu4cpITXeLqp+QW3r6ilH
            CS4qfoLdh8JJxs3RMfguTnDW+reJoYmvc5MBfvBYGp7Oga+34CQnw6LLaDDxAWBH5Adc8ENQn4FE2Lo3joNH2kIXES8mzZOATwdsrboK
            N/12dlhf1mf2uy3nZmB8VmhbKYjYQ87pSP/VfhWi4qERb/44K3MwsSe07NZdlFaBfkqYBDsLqF8P3APxfuwtJxsuhEXMaf4bV4CRCPYh
            Q+HpYpIfXSt1En9K/44WsjHUUgVnSwlQhNHXk0cXkvl1GgxJVeCptDcwHuSegR+cug+N5GgNhQ6KSy5qGRaeAXuAdchoZtN2lg+ZS7Yz
            lGodqSoDpEvf0STMe4rV1oHhJHOBTz4yTEhZIw9aNyveMceEeSolV+pqdu81TiCUleDZ2t2FIczMPIsOdrk/mQlf3TOmqjOJxNOGEMs5
            pTY/evpmRtd0r0bDanQSOdZUkjAUNfh7nO7k4YJ2YaInFT6VVqAQmK/zE4MEDc6uP2IyWWKilAU29o7N/K7+ijKV555CAPow3FzK+BGS
            1u8LyoffXyKreQmBZJjcWq4xsfNye/cZ+x44omtuP8160d/SkOUpfJa3E+B2W5oFlIgztJ75g1KS1COvUSqVwFzASfAb1PIbB4IUcVLb
            Syg1maU3tHUbdgyp3ag+cUk4XcHpamAfx0IAgvhckOy8VF1FSSzJ3h90UIr0ChBeSBfVy1K7Bb9a6CjF92xdKHX1eNxAioSN+INGeyux
            xKWETdJiloE1MfqxHms41YFAbnegdnOr/hE5l4c2i5rH0fcViIVpuV0848z6UL7x7Syvnx3Ht1iFtx6p0qjf23dx
            """),
        (false, """
            AAAADAoVH81Q7qodMgbu+DbrtITp2JRHmlZjxZDZXJUXTH6qd2PZDEZ+1mcqsUEn3PpV8P7qeD3Sf5xtrCiURKQQof8NP38bwxlVAcWG
            0uCYj/gFUt4jq4ytzQ+SthZB/MrAAbbDmSDJvtwCfsG/LmVrBNFyEHLK
            """),
        (true, """
            i6/EvlIMsC7q2Zh6MwOa86QN0YG5/AkahmbEQNqPlkJJOkfUw/dZdkbVchI=
            """),
        (false, """
            jio8gR9BeKmFZnGQ5mTN2sIpeW+0kzV3akVr/ckPbopTTDU3gyb1GLaNZeWCxyYB+DMgmiq9N0/ynfn0VwzmBjFSCqk7IBKk8+foqNUG
            FlCvmYF2dETopv4oq8WkL8v/1ZJFMz5m7/A=
            """),
        (true, """
            aptJK1WRr2nXJV6R+MwwDq8BhLmTV1WI2jBLswjTn9A2+7p8nVWdAY9aziqACTdtqrfptceGEvLxnvs5yDZRKXfZlQDSz4agAgJfbJme
            g+BuQnZiNQFYb8D6NcNLSOJv
            """),
        (false, """
            JlQbI/PIU1K3uaA7xQaTbn9LAreHNFuI/zSuaa9/xCyGxmZXb1roYYNwxGc/rn9whnFmjmUYtdKvwcFxvj5VQCv6Y2maSe16ZmRgaqJM
            tMViTjXdZfyQIoMjcvQgIEOmo+UEq6BeH6vOGdYv6oBbjA==
            """),
        (true, """
            /QZeoUCaq1lw/HEBM3CedUeJk11nlZEd0DDp7tj4lWvKaM2AtjNY67vkDQxyT26lKsxwmefB3aeIuxZJczfhkg==
            """),
        (false, """
            ZwoWUeJ1k46vrheaA/R33aeHwm2ETipezd/KNi2nZGJHDVW5TpEz8E6uONNe/uCvz0u6JFwEpRhk9kaWFlV3BFNhoOvJblx00BrGpHwa
            VjhIllV87KG6rw==
            """),
        (true, """
            bCa/3DzXK5e9AFOI/b5T4SZi4WecpYiwxhU6eXFtmHYySgZFVLnhztWByYbCiOIvox7xNTJH2/ftzjeukz08jivrOKJYDQte1dT3mK24
            QDE=
            """),
        (false, """
            2duw5B1Ce3HgJkCsRdtnJ9Imi1kGizY5TgfvUt69KDONsIdNaIx9MMdhDCun/IojgULOFs7pD8TS06K4HxqG2V2eYkeqij0RUoz4/cSo
            dkVqbKJOZf6YUQ==
            """),
        (true, """
            omaEwscRFWmetsPFpZFfIHq3wKbSrvzgwPwm6ysB29vAgNkE+htQAlMzzN7ZvnnqNU/zyDeNxbTeFrMaJvYGgPz25P2Zk6C1oT6fqctT
            HxcWgFcOhqSCtRG9xBeXmk2hqxTkvSpfVpgc+3F/DBeDbc3zWvjFeERZJVpzjBmStAq85KqzRVbpAoLuz9wRCCye/mE8Yv0yRrwZ519m
            oOOfJtxtWGhiJgaCpZG4LtT1/qqA0kglaFTjp8OvgDz4w3tNa2gB4lyd1hRmF2W7t3jmp6BfZG6MnkCUhy9wcHtabJxevnk2k5TmuD+Y
            CUqs3DNZvSAAqmHFMIro171DqSKnlLgNUremmT/Wc+cRWk9DnIqZbTuPP9Mv+1iRrhzDzjOklk6qqpYMQXk5jknuoXUJKubGRWqK8dIq
            VNoa3NSJxih1nLDakUDuF3qg63GeJV4vdg1YDLNPhtqlnz5NW886jJLSUxQqM/HaJFMg7DsOclfebOj4p4mkObYh9cIdaN6WGEIioA2c
            HZY=
            """),
        (false, """
            /sxz+vlwabhqrblyDDO9+7R6j6p8kY/lIeImEmEsjZNLgr++gkNfJkOoh7djLh4lC14dXySLVxRAUzL7Gbq/lkA4xMChUJX1QMKZYIF3
            LeGsfCqjDdGv6WBrnylCKtWRFUCQwwImC6OC4FQyD8XSvjpIm30D7wQvE55TvV//hNwaF4JbiYr9vteBhouH9034CH7Pxg==
            """),
    ]
}

/// A login with one command between two asyncssh 2.21 peers: AES-128 in CTR mode, with new keys along the way.
enum SSHCTRFixture {
    static let keyLog = """
        3cd202de1091d99af2e3122529cc5446 SHARED_SECRET 63b54d1e19171134b799c23c88d5d9d39d39ea0d3bcb825449aff89d956c2d5d40d11c1d71622721412b9de4c3587917390d180e215117b380ef5f17d65e3b3da919da310dac733dffe6540d541b1130c062c574fbc1ee15747c288c8198a12d12fdf62bf8c97f5150000024a2adb59c4069800cc57f3cdbdb560dd86f086ef1fd479b6c619e8eebd26f25ff80a8e2affbd130ffccd55798b19c17a8c50d87bcb5fc68ba09548ceb6f06ad226eb0f0ed91076b7934c3de4ecc980c1c998e7105786297addb2fbdbff5e6b5d925161979e362d8c627d57913de0c2a0c27b7e999437230e1ae3896cdd1f993c40156f0ada8d24cefcd57555e96c28ff49a98e032
        5e8f0c19d1b70b3f2e29912f4358af7c SHARED_SECRET 00ea11e44b4e7254f4f076b8f39c69dd97d328fcfe6a7a0a234fb84e5afb3b90819bb1d71a1bf8e18dcbba5fbe5e4a3c86ad1ef305dfe1a51021510e035371a915ec38c3ab8d65af51b4b1c2d3d2c6c9323f53e81c8bc183a22f0422de415380872c8a70a18a00364e9d59352e70aed62ae20632655d6f6f9d18629007160895ef9e6f47466f0fb3cebe3f4e20169a2329847e72394a8677e984a2e6e51fa89c392ca0ac7a1773a57da0015f8d5269a9c671d6e8013f1d1ba9efdc499a656c30a194ccea5c6ed2f79e0573055655a5cf097b712832641aa72c0848b62c5bb9a0e2b8c774747595751c4147b2988208120d40e9c4de9a5ee1f783407224df87f8e1
        35a4c66edc54e961d8c9a3f16f6fda64 SHARED_SECRET 00d61dd6b8ba04491f91db6ed6a90451bcc67b240deaa21f5905952529bed9bb8ee1c3cdf9ade93d601e23778f040a6f164df23fbf784d87fda28491ffc7331fd9eb36fca8ce4bcdd7e49861e8149d514533b9d606fb2b7b15c735144325bbc135e8f6e5eb18a3b76551df183fd614d3291d46140fb34d2f07f65cda53847c03d49be27c570a5dfa55dd11a03bd1a64b009ce13743a7492472269d7fd95af3cf72356b78fb66a80a1a7c3c070cefb5e4da0e147bba9dec89716ee18a08ead1adbe6e5573fd8eedc3a7979f5bddf169770b719901f07e43afbb3c0d399c9585487211ef6970582768388293b33063ecc5e783b3b76178ce5d0497ec063ae149389a
        """
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            U1NILTIuMC1maXh0dXJlX2MNCg==
            """),
        (true, """
            U1NILTIuMC1maXh0dXJlXzEuMA0KAAAA7AcUIsdsyTsEeD9CzYHHdlLH1AAAAEVkaWZmaWUtaGVsbG1hbi1ncm91cDE0LXNoYTI1Nixl
            eHQtaW5mby1zLGtleC1zdHJpY3Qtcy12MDBAb3BlbnNzaC5jb20AAAALc3NoLWVkMjU1MTkAAAAKYWVzMTI4LWN0cgAAAAphZXMxMjgt
            Y3RyAAAAHWhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tAAAAHWhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tAAAABG5vbmUA
            AAAEbm9uZQAAAAAAAAAAAAAAAAC+rqekn8lT
            """),
        (false, """
            AAADzAgUPNIC3hCR2Zry4xIlKcxURgAAAEVkaWZmaWUtaGVsbG1hbi1ncm91cDE0LXNoYTI1NixleHQtaW5mby1jLGtleC1zdHJpY3Qt
            Yy12MDBAb3BlbnNzaC5jb20AAALqcnNhLXNoYTItMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLHJzYS1zaGEyLTUxMi1jZXJ0LXYwMUBv
            cGVuc3NoLmNvbSxzc2gtcnNhLWNlcnQtdjAxQG9wZW5zc2guY29tLHNrLXNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tLHNr
            LWVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20sc3NoLWVkMjU1MTktY2VydC12MDFAb3BlbnNzaC5jb20sc3No
            LWVkNDQ4LWNlcnQtdjAxQG9wZW5zc2guY29tLGVjZHNhLXNoYTItbmlzdHA1MjEtY2VydC12MDFAb3BlbnNzaC5jb20sZWNkc2Etc2hh
            Mi1uaXN0cDM4NC1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLW5pc3RwMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLGVjZHNh
            LXNoYTItMS4zLjEzMi4wLjEwLWNlcnQtdjAxQG9wZW5zc2guY29tLHJzYS1zaGEyLTI1Nixyc2Etc2hhMi01MTIsc3NoLXJzYS1zaGEy
            MjRAc3NoLmNvbSxzc2gtcnNhLXNoYTI1NkBzc2guY29tLHNzaC1yc2Etc2hhMzg0QHNzaC5jb20sc3NoLXJzYS1zaGE1MTJAc3NoLmNv
            bSxzc2gtcnNhLHNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tLHNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20sd2ViYXV0
            aG4tc2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbSxzc2gtZWQyNTUxOSxzc2gtZWQ0NDgsZWNkc2Etc2hhMi1uaXN0cDUy
            MSxlY2RzYS1zaGEyLW5pc3RwMzg0LGVjZHNhLXNoYTItbmlzdHAyNTYsZWNkc2Etc2hhMi0xLjMuMTMyLjAuMTAAAAAKYWVzMTI4LWN0
            cgAAAAphZXMxMjgtY3RyAAAAHWhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2guY29tAAAAHWhtYWMtc2hhMi0yNTYtZXRtQG9wZW5zc2gu
            Y29tAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAAAAAAAAAepv/65lrpYwAAAQwGHgAAAQBwyqbSOY/tG/u0kOre2B497a0+HPAbb9vHnaLU
            iswxPQx9PFFcaVa2MTCom419sVVcr98IKQakzg5ZcndwZOOh5oSg0RdtPMFZz62ILb1O8h/+6CW3hFYAqF4x46MyO+zT0z3DRzZ0sHi3
            sHDUzw61W4mf8t8Bnrn0sRyAQOiWhgrTrUrHlcuHSyaGwhz1otuaGCDr2ekgQLeVJm5ZMdVjSCIUazKY4xRgBE9vD5aD6YzOqIi5wkCN
            Oc42yO6Mk+cJ3GfJpt43t+e5dZ77FfD3U/AT97xBURroXIxRp6AmtLq/yyBfNW5Zl+DL9da6hUTyde+/gREkAmUR1vfJJYamQeu+p3UJ
            """),
        (true, """
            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
            6dqwK+33H2Y=
            """),
        (false, """
            AAAADAoVLAPACdJWXKyCAwAAADAWLyIvVlvG5gRd5hy6jisra53WAo5A6/25CaSRJZHs93OnAdP2rrDgU7WyB6MlCZOegaEtWfpk6Yao
            T0Sbc1ykFQseaFGg1eZ3pyBrHcslyQAAACAb1IWWzz9ALD0eVUNREEcF3hQli/vmxT/nRQSXHE5aosL1u+fsskJBjiJSnikc2T2SOfOA
            1Af9Q6qxXFD1yjoD
            """),
        (true, """
            AAAAII6n4xrhDMqWFju9kjNnd6K3fzE/vU+IIc/lwkDWX4mGOW3sjHzVviUfF2yAJ6PaFbyY7iF2xCkR1tWy3CFzGso=
            """),
        (false, """
            AAAAED2+ToLErkFTFcbyxfR3wr48Zc+CCH5xIFjYvpzDO3plYA0yuvC/d4E7Lr+nu2FLQgAAADD08tyEaWK2ylAMF/seYvnHuFqB2nPG
            ae1ZCzZp41W5E9RyUTEOfc2MrqOeWbOVnl6Balt/o808pWs2yh+wTxyGAXgVmoMdiGbnGiypkIa+xw==
            """),
        (true, """
            AAAAEBUbXrxi5FLxGIzW8/8MmqoRAFyJ4d4OvnOKWCIOD9eFErrqlhMLPknNQ1BGKGJPuwAAADA10DiEZ7u+UEW48bst5EVvxBH9/JKd
            HJC1hHsEUv2JVNFFQBnQCVnfop0VjEJs3+HN5zH7jw5c6J17eesKgvhCDGia59OP9GsF6eavrkU6Sg==
            """),
        (false, """
            AAAAEGZUt1CqVBvoG6fiY9+r/AJNmfskoZNhyPrw/IzFeVwcoIPBFOjAaDW9+PsjgrrFowAAAECtiYa0A+UWIbA799sXe6jtdmvkkNkH
            14dqXsRov3IIVl0HyfhVnUS690d/kDlcrQ4eV3fovHJHQxHZySmtw+v/kbubYkwxYakGr2OPDhQVOY5pbfXhgYfn7aWkbLE13fk=
            """),
        (true, """
            AAAAEPM/cdQ+kKlyLdrz8cx7RQnbaJR4ZmnNuBoxbns1z2hzqgDXG/2GXB56bIrhtP6fJwAAABD0xfUAz8NTu1NAMWd9FGHPOw0lOtLd
            PJXWvaJiB4c93j30VmaioM08SnzrI8d4R+g=
            """),
        (false, """
            AAAD0BwUokRYtR6VmR3GNqySGkNPrVqF0bKQ+2yc+v/eP47yScFkSK5SdfpPN+T1QK1KuitKTrG1J0lPVR4zIvOW3Rp88s7bKbMlhw+C
            OPF0EirCVvPw1Dbadt9hkMRIKY2D2fPITczz6Fsj5r/9K/RMtt25vv8j6Ndgc+N8ocHkE5w8kwVzPBOVHv4o/Z5FMOZKd7SYzVbshYZC
            mJrCu3mvBnAaQqUIw/rO0kccmKkKMu3hZij2LE4CQdKbbcyooG8MSraNB0hro+BEz8UaPipf0SZjhvABnjKm3RwAaguxFGUWldyauXrI
            /CW+MH0w18qXxl/BFQwLkIlOmDnYGrmXGpHxOoYS7NVJaVMBHoZj6gqUeVioikJl1YWyq0+NPlw2Fo0v4J3UjLGFGn8y65R8hkLAdeaI
            UKNfw193ZaeyetUL+xBk8qs+Ca2yFfwqK7CcbCiW0emZRSwCyRVi2Ojl6V1zPm3tkn171GJlInz9DjZlrXwo2F8UHokDpYBgiGab2f3T
            yrwgYlSbph2Fn+pg/DRhOulfOjlxl97gxXjbnJ5jQI2iyaY0hlAcJkPWE8eJQQy61anhuJeORFw8pLR/TqWwZabrknT9FQj7OPRfQjk5
            V22jSQxqCBN06KTsCiDfuHN3jCSm+fiWMPNxnKDvcdzSAhkjx4ivCtG6kyCtTAx09BTC1CpdEvjl5ghE4lp9VCzAUpdRl6tb+70qpBOz
            9Qo3+MF+IfjRDlMJ9HXqXc+CpWJ+AA8mi5h621Gsr+S48pR8/86R1zzS+DEdeUH50FiXKeejtSycNJka7AdMyKF8l2xv/xN8wNqQTWYy
            X7GLLowov4y9isiEwkSt7I3pAIks07Ok2IN5wcrWO5IWS8maS2fN8eMZg/bsfFhMgPFwY3zHAoQcRQiI/hsg1KHgpoAvrHgzrWQFkQ4W
            aM4c2VX7VuBHNTjk3hNjG1Jud4Fvk1YFvnZRO9ktTV8exuesld6xlwz4ERxwbu1carW9DT6bm/vpgqGYwHZCD4JH9XCjtKTe/eiryD0E
            9LoXbVivA54nISk2Hvc5TwolAazCSoYS8CY8V5HXxtmRYwjq82MGeUYPOJYbDFSOwf0gDBDe9cC9aJ4wIi3gPAR3LfstQcB929q7Q2Hy
            BMnKpTmw5T4AdBpvq96QGowJtVJRXRZHygKAmS7RXuLNn8PF54Am8+wlWZKdDRMxj+jb34VGghbxuFHU1ROTPwfcZWyAd3RGTk/ytZ9k
            BrANVJavyT2ttw9f/DykSs6i45j2PGiyjSx+vcDL1NQT0hYx3am5vUdo3uGAMVYMudrY8GGmL0skMJ8JFeKJgigwJC0+GVnng+Y9Aw==
            """),
        (true, """
            AAAA8Ipakknt1FdS+2RPMIwjyCmsRnjgyzNqPuqTRCrTjRcx8P56ilrhhZR/CXN5sqgu2NHrSOOm5nkLrHhJed6eauo6b3suiTytGVq9
            jJkltjAMyzEIuboy1n14Ojqe7dtR5ybzoXvLKb3+4CeWpnAZDYDz+fQ4rKrJJH0VVbUjv+x3JzxgHlLavvJuwrLtVAOlWmY/hjqGYWe7
            D6bqhkLU0uDfURfTNx6dHmDtKyluPG0JT8qqrL0KMAImXgYG/t86jHjF1L5Gn2i+uqqf3+0YgX1yDcdp1laXjoQGpQICeRiq/ao28u5T
            7lRx72aZ69q6RmI3i9Ukf4Vi5f6yyZMmQTDBanCvdmW5niw62zRQjOpm
            """),
        (false, """
            AAABEGFiREPF4SABVyXKYc7bacS6yuspqnNxmsvGsrEbOd+i/BHGLkPILcVawW+yFsHcYyU1lwEgLH06JnWuNiIE5So8n1SUkDIpvGGl
            D0xvh2x6zYV6T3mo6ua/6fjVDDOlTcDxBl0jQ6L9trX+J5602fu73xOFEIGoJoEuLj6INq6hDh6bKOOV9/jrdvGXHAqFqZomzmIkeKgc
            t7TV4tGVizFj+WhbGutDUPewpgJb+O6gNtYiIuxlRKixBIAk0BQMedfbY6wxRWBDSEpL3JJP0Z1WPb5953jNteuK9Zw+o/FIBw8urRGt
            eJl0WQp8nxX2k7eHiQ5zH2S/finaqlQuS4G/9b8/yHdwnaMcFvlvTIowOg+d7/J5jX8XxLMlXw5LUBWFdR3KdyLB3ol5nZ2Zcws=
            """),
        (true, """
            AAABoJveGq6Xi85TSw82Wm8PWGk4AZVmpsMMx3nqGNXym5fu1b29SWq+j4xRFHPxDCcJauqvwE+oXpQ3my+jDvi0JF9ue22kEbcwgaps
            p9mGaj2OXLkPZwl9gVLLEAiXCSoGHecIPzMlW7F51lS7yhWv/TMsfIAKGNftngPW3WstPRG9hDHnN3CY8/nqBIXXmSvvkRNjB6wkd2GS
            7aeoBepTcZYZaw6eJmoJhEzHpEcbJNDVP8q6X6lZOjVNTPnH9RERq2/aFSmJsH2rb7psPSALVM7xtyeBD7Jh27Y9LggTXSnMVK53ZPd+
            EHQ6bN0tBdzXlIGIhf6k7iwIB3BZ7Zd8IX5oYnQj0T8c3CTjxgz9bkmHUDqgqCJDPZgclH3NuOPfBBdMptA0aMFMDd+PR14dObZRZ/5/
            /bSIvQF7UE5ljf105tUBXIeqy1bw3AFBK5X1hXA9D1DojrxwGhd1U1De3XoSkfjoTFrU5r14CBQS2bn2WVwZPVcRnNG7xWeJMdnhznFa
            gzILt0x2BgeVZEOnh9PjiJRArpZQG62uNNyXiZ8AiyHnUNaZVD4s0/GGvB0BYZ1eA8o3ok3qjscH3ADNgHoAAAAQu9uT8lMx4k2xifAl
            Y9uHJzpvZKsqOeD0esAwcACaQv53iyQM7TR8Z2pacLLiCOwj
            """),
        (false, """
            AAAAEKRYmQbACs5Fl/cYFSVPGFaZtZ1i4TamsDsLzc3RGBYC3TNyHdBjCqin75qsNyvxCwAAABDgDiIa3h8ciClC5rUhnlgjWBUh8v5E
            dudImhAKlLe8muUixSpTvt9Y1c8d1XNWdaoAAAAgOVgA0LFstQqu4mQWKwvfLWNTTJ6HS0yMSFq0AZmBXSC3vPFHy/bqd815KvD9+qUr
            ZZgxR8BNOXo/Op+MkRjxIw==
            """),
        (true, """
            AAAAEA1zqS70Rm0ifVwI7Z9kiRq7S6QwvqNChi/g+36PEoyzy7DDAcIdilvf/d5ORqZnBgAAACAOhx0DXGBH/4h538hnCNvqdoX5EYo7
            NxT189kzK+DLEDXNyrWBEmfYMf885ol0CKBJXjpNEk9+nICKiXIqukzg
            """),
        (false, """
            AAAAEPl2gbNIVX+MikcVdEZlT1QML/cJrxFfcIm8HWtmoLcv/ssL92oBTkWslwmgnfyxNAAAACBw6PceBbdmHyyOcb2nhAgHOEA4jkkO
            OeCUCZ8r2PDgssyWiLotwnuzy+ddfyAPtPyrHqc9XMPNSK7HPSQeKFOx
            """),
        (true, """
            AAAAEPHV5QXHpNeR397scCZB7q1I5Bz6W1kTCqENb0x5FL0jF1CF/9Wd8zRamtxNUMvJhgAAABATIk6mvnyKglQ35jD6SN3eQijfCFn6
            T7QXdwA9hNXcrudqvc4CD5Oq4OvSvbManFsAAAAQ/GTBqiXtOtEXfHWFZGu0ZWETMLyHcWMKqLInSMvmTbR3F3twkIJQ+6sAoIc9EW5b
            AAAAIJHWBPgkImjZ2XJ/dJhGogwWsS2ObyJili8JdTzP6AcsCL91e8csrgw/V0w5Pz0U3LlCnaveiIZr6TMcjQxyZC0AAAAQx6g6W85S
            AVzBwPf7/AXey2cXJrXlxQ2E+n45DYBobJ3Zoxc3Dg07KkuvpZSlxmysAAAAIMXNSHThcqfCJK7p36XcmtSDaS/j9zgL5r4pQYaRz2Qr
            XudpCI7MXiyo7sJiN6AR1IgCPrZyCl4iNWS8ljwhfaoAAAAQEd25EA8Ke1ysevROlKPe6xroyucR4qG8Rq2H7XJ9Knf0w8beo0R7fEzj
            Y0KEQciXAAAAIOKnamd4b6tr8OCsBstkcxfhOj6U2IPCAV+12rsXsjtz96WEan+zxuVvHBbQzCawllhxi+QbDLAgs4BFmBP7QXgAAAAQ
            gwetoBJ2THxmtsgB470muLuZEiyzQhSIXyLDoebdP84ZBCtRxgvArW+oIGSMdJV0AAAAELMW+Kk0C3sQ1ZCxOgE+rqTckT3xlyUb8/X/
            rYjkIv35eZLp/o9Fko9X8ld82/sN5g==
            """),
        (false, """
            AAAAEKYOCbx2oq6tMWg5HsrBC3jA3oimPfolMyl+AACLHLycoHraBDIfZ/CVgMyc7QVExAAAABB/RaTQ3B6F4ferzI8E3VpsiwrVsSxw
            uia8Ga8WLRqAhc5z3GDkD0sUluq6i2r4CeoAAAPQJN5YIrCr4SbZo61qs1+In6twS0xl5Oi8UHId48QJ+eMFw70BaaCep3iE0m6j+9bA
            4DGcGaIm9jqt2LsoH0UirmH9ZdRIaqkmsjHVDynmv95MFmDTznu3eG2bRrLoa2SoIjEyFlaFTAQgAfgwzMBrF8W4wEVzZPQDO+jQCJSl
            38HhZcHom5stKxl58dnTh+zvS3dHl+75lQc6SymsmC9FWEk093ZXIJicPXCnafrSB005BWSJ/SKsQWjxvDFtCvgDxq4du0GCKLqoPZRD
            3pwlnxVX6OVV7dAlc8l55lhjMcxL5zsNisRGEsWK0sjFAkjD0Ajl7eSfGc9yb9T5TTfpmWJtAsm1VOYXjJXQGIIbjVpOBq4NYcRoMhFF
            PoV3innlwdNeTNFXZ1bqCcMEsEZv+R0XYYA9oli4LlU48FRvCAZ3ZWtCDPVHCPy9WpDQ+/hIZlDD6OwhhJR0xJ6Gi5vvcEdaXTc2DRVc
            wT1Sa3PbVx1Qo1CgxhveZA4cmpirMa8lTUklYhsFwJlhrl2H7aah6RMEjljkSaHoZCm+mOIBZDdgMVEl+s5kV4VqJ6fzMs4HgOU6r0Jv
            qxqp2LDaC06te823wizL3meK2B2Q+UHOvKaqZsHYVbS6X0IQxBg59+AJB5+/JyLIFLmVik7dX8gbOoRcm1zIsBEOf7UBpuBDTBsp5h4Z
            G+8PuO3fqhqyF5/+R+5vfQwH48+O+xA4CUF+IYrXvalLxgQarK7ulrwFuPEzXckvxPslQ3xoifzDu2+4no0f5l9d1+jYBy/TQNJQnp5/
            MXlmUgPD1Hza8aaVFgc+QH25M5UW+W8rXioR5gB8Cplt2+Tk/InFbQQpH+RDBAt8RXN+JU8LgGjyvqKWqNOTQsSjNzkshCFK1anNnFrk
            OvGbMOqFK2cE7EKCTpd49iNMXp1A4wDwtDZK6LtYgJXPs2IE1IFj8jIGDD2bkvKsbZORouJfNp6DbiYCgj/Lp2Fjx7N01xqHjESyqyRY
            nIq54oeX2M2t6WC+9hHTuaRw8+dV8m0KMNfzFHdhvhlNYcHQTUClcJm20yW2tch7q38PEuyGWIJTynUVD66Mzp0QFEXy4aMfYVtacEly
            1SPuXh5Bp8qfeZALSc9lOgkrL8nhAMtZ0/t4SnilxGnefUJ5FFS/hZOR+TyW5swtlSopDzpYS3q3FUq0d+4IGR90ZWvqpWOre19HKqfk
            znTcZAblFEgP8aRrkzIxQBGchgg6urSO+4XuqBlrOP02tUDcRh45Nanj2qbRRqd/ptTsD+DUkFUAcot004aro6zsKDIEg6NzP+WA5Qcg
            aqroAtmWd/1p9oxqLIZEe61fBFpwevXr
            """),
        (true, """
            AAAA8IdzWkjDxUJ9uB0j6c7eMrRelqW3Nrmv8H3qzF5/oaOO3oz1jOBZAXPXmNjEcjl3Wrs7rJaSNYgYwW+aeEfWArApDcf9Yfdehk71
            2YBFl7uFyiG5lOPmEuMQSFaucx/ROd2yiXW421t79nXXyLFguPlACGR0CVPrTvcuWhvERvubwhvZMYXp8gD+G/VnVGd0gyl2nYTTXVGP
            Xt4SlWNu/yBYZQ/dWzJmdq+GUnj18H0wpZwO/BdK3Lz3ILZLlkRBlfqviQKTCVFwrlKSVIPYpVW96OUxFgKxB24I7YxAnJM9XUwJdT1i
            5KCY/UmEKEBHY0LrCyfnWTMB3KEy+oxGnGztAURZju16osLpeLegpmFv
            """),
        (false, """
            AAABEJGydOKo6Y2VT10bZy/krvKmE1qR/b+3R8ZVCVq2vEfgEns5fhUWpsyg7hOsPI1cfHr68FplYVW+SrdqoTBMEzWFTdOSURTaaQgZ
            OSzhhWBMgFnyFDwf2p1hVrW3iquZL88HXSyTUTtfhMzJq/nIO3tpwXxy6kf2TaBuvks0VhUZqwBF5g1aZuRaJs6/mL8vZ096QXocv+xP
            MowWfX8pDmRhB8Xz18I4R/pHFyomkErqQ2s9hLkVHrrB8Z9hgOUGxmIlMjEHzNfrZgg4SjpepYfbG1pAgkINxjnVBKya6gnrqcHSwpvk
            TwFJR2WX68YC2gI69cDgjoYiWJIK0lBh008xt8oFMp4M53kzb4sdB6eeNHebi/8GZetikxlD0nhg97c5jDa4RHgAzmdfZ5Lye+w=
            """),
        (true, """
            AAABoE44vSNRrMQPCHZ9Vv3JdFBICn8rTroGh3YOg2N9Rgq9cx0rFDvXY3/uDsgEWZveTDLDOnnRkbD44ERzr4FRNAGJZyTuacAMSOk9
            saQ8Mqr5/Hy1x+Z67eIU8wwgOg8fvvnisQHE11Gi3/6lN2bFLx5yV/RYbzS0uIfx1o4mRJVPN2o9JO8oSTsT3hDCzoEJEPcG2L4lzRs5
            s5s2HqemkH9MY/1/XbqOI8hPBRs8zhfr6sr1piN+2+ZcQda6lyHd8hN1PL3mayjuP6PHKnnEuQFeyaRFrZOO5dA3doWY2EtJT8feU60D
            FNz/2gDygqlLszTevx3xOLa3hRvINYaJSUZPVFaqTFuZAw2ZHWagjAQV2GcgRWcYpHvYleU1+ABAkNSm/PAYvuYKEfOSGZ9lWjqUtZ9H
            HEM/PBkCPywjCwF9gOHD2wnpEv8dncfakrOMV5DKZVKPhfL1+KdEzm42phDB7LKtqgd17PUtqCQfxJ7LkiT+T9vEbQYf7n0jFJUqDrG9
            QArY7LIXX9qlwum4T/NfpLYdjmu0Nn27XxR0iI+J3s06gPnzSeXHM2H6pEKopbu1T1aKVfcg7xUhhDC6cP8AAAAQVJferWePLOxHXmsV
            JLYAQIimh7Y/pFiS5VoYJg0tsLOIKPf0BRoPgrs7gA70fskY
            """),
        (false, """
            AAAAEC/51cFDlIGAQuMtiy5fn9UiWHiM+FZdot3LWPQUCJcFLluCA1f0xWf1wD4dM43kTgAAABDbnzkbenuAX61TFPP4rENjxd0B/zjb
            k97dFek4wY7ETYcdpdY8snnyomPFjsHn0fQAAAAgfX17k5y2xtKIbnAW6bluGlB1R8CP2j5h2YoIpWhAzPNzZvfWTyGgwXcVjK1nWl95
            fEgES7bqBIEQkYV32ueDuw==
            """),
        (true, """
            AAAAEKWLQNO3Pt8Pb/70P9rBPOEODoXeRImG4fCD6RaFPaDApAx+9rqbfEnuROLzZDgyAwAAACBWGrts0tRq4/FFl43Cg6CVI1HmK69O
            Tr9jhl/ZzlH/rgu2PAQsQvrGYNftYNq/ekxGqY2DWy5TTgN22kgcb89w
            """),
        (false, """
            AAAAEDP/UT+Rc+t7ueKzmC6/2AL9wSsGVwqzuy5cXg5L2JP46yqFaGPpDhIxsnK7hWHPmgAAACAdKiurCGm+Mxoremho9RwWxqmNwwvZ
            5gopkYLm94hvAyqCTwKhJ6hJPp1F0+/it7XTqm2WBSiLxXfMippK7OfL
            """),
        (true, """
            AAAAECHkhxJ5JsJwiCAtcctqVoHkIv0r6stUEmi+TUT9uvwvqq6CY6ntmCV195feqSy7KQAAABAD7pbMRFwTjYj7wkCJQBS9ccWua0xE
            3EbgHmeMDxsn2A6xgGrQiHGUqIyn/LwEkUkAAAAQs1LlMPnIm//uMtxRbW3L4Z0F8LDs+9F/Y4XviuHb9lGqpydxHDbU7oX4ElmbS8CQ
            AAAAIMBjsThN4YkAfn+WufZznMazAret+916SnGJZTSf7hicpFPe0mYk2RSF621R7peB7iarI1MAZKe92Xe1yWdVxjgAAAAQB9E7bjhY
            3R7OUULwgAi9hffvaAQAEsbmTPORfgsxhkaRZ8zCc9eMf6K7kUr7n0pbAAAAIN+S67BIghkLzDDdmjHUMLlRYpWJ1S3ni/WFSmr9W7wx
            U+7UuyJ157W5QUoBet7HkBudy+rRXAjlYY/ahPybFucAAAAQ8O6Q0dnqtASEUSKJcKroS2zMMmFM7ukQSo6VqcpeF9cRYTHj+Z9V6BJu
            TmhANMGkAAAAIDETHeJf9IwObrIAUIuSYOCvzqHat7qaIUCE7U0zX3jDhlgUj8SS5HWnv0IX6KJT9o0446GFgF34QhBWrNx7L2sAAAAQ
            96AJbbdQ8U5Zmg9/i7gdVRVu/cDWmvymd4UbNOyrRmarsEXonupO197bf1zqx4IYAAAAEFwj3nL+ru67TK10u6D03FTflsv4GYspvAlj
            dXbLNCnumPtOuf2nOvl92UD2hy9N8A==
            """),
        (false, """
            AAAAEL3PLiQwn/ZuazWHDFMCWizznANGl+SZruY1BzgP8rl6my3McaqBo0EVolsKNn+40gAAABBPXMmi4mFPiIYPOjPW/XK9+1DTCg7T
            e57xbxm9iwqphdroiZXqKu8c+3J8FZ4sXxgAAAPQe1ulK7aRJbZQgmNt8JPuO/Z4Xuw6IdC4eFUM8fUiWRGe+2GJav4qDR965vyX+zMm
            yNsTyqXuPM5wUKIgh0QeRGvsOPw4wagoT8CAmt0FbyF/yWdTOY4Zg6gvIUO37PTKcq8YEWonGRW1KLzFotkEbYwDKCw4pxQ52aEbJEvZ
            uKbUAosCnMc+53cKZox9LRmwD7tc8MeaxZC4hzidN+iOqIWdhZsIwQ8RlCVKH/PbSSgBzK3yJFnJdENh4gJn/QrctIv2Srjnqqdb4sPE
            CAvyl7pim2dG0XaRpP6YYxWo/rMqQyfwPGmPeXziK/iU/fr7cVgUzFqFDuN0atnKd5HyQEkfBk7GYJOOV5R37OX0z0IanEqq12J/slp8
            5zB+p+lJhH5NGN2vph7/lwdpbxf4kxp3q78C93+gjI1QCawHelq70QKk5280Ie6C2nVy4lMe4ZIveyLpTc3eXR3rzCFb+3vJX2R0RYb7
            mZdQNMDDhlYoEec1gePMBdcOInaCpMTnNPWuhKWHFnzG90lLEoZcfisaG6B/0t4YphFkN0c2QWkL6oOn3R9iWyo4bWXcUa7xUWevbzJr
            8FrdahFGs3Tw89IuifHULiIPXvKHjWVRJyIaN66o1QixIZUEo0tcY8ibtsufo+jUC3isghHFfH6f+4zWjPWe/2ivmM1P4c+QXzvXjLuL
            gGi6ACTw9e8+tEJamfDUPpF1DjVsVPmK4GonRPYfxvRMb9ajCYs8hD55bLKmJ36J4CxC8M/+AYFly9e4O60MZi/MWcdjWJylLaa79kbf
            9qZMNDKngkW7tpQ7OfclE2yJ0wrs/NNhzL/sV2/06/te091D+h1OZVppZGXti/q3q/4gHUjFoY2CLmYpDVDhuu9lfmtRmBEr5IEwe4ax
            TpgzMdwuCMcmLzg6+Zt+i92v/BWV610TYV17ViHX3tw1Cc4/4ZM2IymITgyN23XxgmJIGCV33PkVyRJ3gMb8mj7upu3oaAe3JQtTpu+9
            AF+bZLs2ObwxLj6ZVJx5Kt+1Cj/6WyQU2BZ+FpdOoAdpQTQ/DFMo9+bRSnYQYE3uNYbiNw4DMwZtaUgeUVao+ZbVjaXo/839DH3VzHs9
            LvNrqDLUU5pRLnxjUbyn+xNK4dKkMKAAWGNW6oVtB6dE0nzuizajxGKbLb83r7uTOSxvf7Jv711lR9ciakOj/Aa3GnwUuoYrp/URl175
            f2VVru+CYmCxRAH6iSJBkgjSIfDMlLQ3IAN2WFgZ51vbXtH8yoS6AGe2do1ggnlFUAk5DF+y3oB98nNNiG384lUOdDDJvz2a1c0Hflz8
            5fvTxAp/Kie2n5PpK/wdSbgd2DMPn6TlAAAAQBUH1cIQYFvoOsKj5ksBq1tLqIb1LUhFFzWtnV+Vbv+MQhoOd08rlPdoRPy0l+ts9Ezt
            vYgM9CGeSFch4/QJsr7weQHfl4atrdRHwOlwznufGm8T3yB3l3ALC51nySZALA==
            """),
    ]
}

/// A login with one command between two asyncssh 2.21 peers: AES-192 in CTR mode with the code inside, after a group exchange.
enum SSHCTRMacFixture {
    static let keyLog = """
        8dc20063bd6edd7ca665dd26d433fad8 SHARED_SECRET 00989f30d4b73f347f12de9afa7bd6408cc7958086b35c44cbcd27ee5b3e2541f42f2dfe4996209487a2f483d2636cf2257088d67b494eafce1d1497dbb4afaadacb8deaa961453211302368f96d0b1509c52129ccf75e361216312203a8b167bd043d6c210d237c8b231378931bd48b6a7d32ac8f2391d4799beea6a890fd42d15bb3004daa4a0ae8e2324315147e4ff39a7f1f99482786e2ec13c76bc39d8996838822a101cc9f0cd8fe231015b8cd4f885af1d13a37da36d8a9725f96f74361b8ffab4849550be19e44a59e91a0918288cb11eaa977c4a0fc8929df3262c817139e84918da543fe67379940b24705372b845f5ca45bbda89717eadfee27088b
        """
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            U1NILTIuMC1maXh0dXJlX2MNCg==
            """),
        (true, """
            U1NILTIuMC1maXh0dXJlXzEuMA0KAAAA1AgUMm2R4GOLE+WSM63c9D/iFwAAAExkaWZmaWUtaGVsbG1hbi1ncm91cC1leGNoYW5nZS1z
            aGEyNTYsZXh0LWluZm8tcyxrZXgtc3RyaWN0LXMtdjAwQG9wZW5zc2guY29tAAAAC3NzaC1lZDI1NTE5AAAACmFlczE5Mi1jdHIAAAAK
            YWVzMTkyLWN0cgAAAA1obWFjLXNoYTItNTEyAAAADWhtYWMtc2hhMi01MTIAAAAEbm9uZQAAAARub25lAAAAAAAAAAAAAAAAAGJgj1g9
            8s1/
            """),
        (false, """
            AAADtAkUjcIAY71u3XymZd0m1DP62AAAAExkaWZmaWUtaGVsbG1hbi1ncm91cC1leGNoYW5nZS1zaGEyNTYsZXh0LWluZm8tYyxrZXgt
            c3RyaWN0LWMtdjAwQG9wZW5zc2guY29tAAAC6nJzYS1zaGEyLTI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi01MTItY2Vy
            dC12MDFAb3BlbnNzaC5jb20sc3NoLXJzYS1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxzay1zc2gtZWQyNTUxOS1jZXJ0LXYwMUBvcGVuc3No
            LmNvbSxzay1lY2RzYS1zaGEyLW5pc3RwMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2gu
            Y29tLHNzaC1lZDQ0OC1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLW5pc3RwNTIxLWNlcnQtdjAxQG9wZW5zc2guY29tLGVj
            ZHNhLXNoYTItbmlzdHAzODQtY2VydC12MDFAb3BlbnNzaC5jb20sZWNkc2Etc2hhMi1uaXN0cDI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNv
            bSxlY2RzYS1zaGEyLTEuMy4xMzIuMC4xMC1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi0yNTYscnNhLXNoYTItNTEyLHNzaC1y
            c2Etc2hhMjI0QHNzaC5jb20sc3NoLXJzYS1zaGEyNTZAc3NoLmNvbSxzc2gtcnNhLXNoYTM4NEBzc2guY29tLHNzaC1yc2Etc2hhNTEy
            QHNzaC5jb20sc3NoLXJzYSxzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbSxzay1lY2RzYS1zaGEyLW5pc3RwMjU2QG9wZW5zc2guY29t
            LHdlYmF1dGhuLXNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20sc3NoLWVkMjU1MTksc3NoLWVkNDQ4LGVjZHNhLXNoYTIt
            bmlzdHA1MjEsZWNkc2Etc2hhMi1uaXN0cDM4NCxlY2RzYS1zaGEyLW5pc3RwMjU2LGVjZHNhLXNoYTItMS4zLjEzMi4wLjEwAAAACmFl
            czE5Mi1jdHIAAAAKYWVzMTkyLWN0cgAAAA1obWFjLXNoYTItNTEyAAAADWhtYWMtc2hhMi01MTIAAAAEbm9uZQAAAARub25lAAAAAAAA
            AAAAAAAAAGfo6vGHns3dGAAAABQGIgAABAAAAAgAAAAgAEJRboO9TQ==
            """),
        (true, """
            AAABFAgfAAABAQD//////////8kP2qIhaMI0xMZii4DcHNEpAk4IimfMdAILvqY7E5siUUoIeY40BN3vlRmzzTpDGzArCm3yXxQ3T+E1
            bW1RwkXkhbV2Yl5+xvRMQummN+1rC/9ctvQGt+3uOGv7Womfpa6fJBF8Sx/mSShmUezkWz3CAHy4oWO/BZjaSDYcVdOaaRY/qP0kz1+D
            ZV0j3KOtlhxi81YghVK7ntUpB3CWlm1nDDVOSryYBPF0bAjKGCF8MpBeRi42zjvjnncsGA6GA5sng6LsB6KPtcVd8G9MUsneK8v2lVgX
            GDmVSXzqlWrlFdImGJj6BRAVco5aiqyqaP//////////AAAAAQLdAght+FVDug==
            """),
        (false, """
            AAABDAUgAAABAQCO+nJfoTOPh8HQGQXPv/dOFi8pm70ZPeeGsX0k/WyNiOS8o4UhB5RcVGpw14ITKyHj0m6B9FO0MDiN6F+IaZBjYN78
            bLhl3DCM4IKu/MH1gmB3BJOssMKzPCoMHwxzayEIU/wnHLafjAR8imwlF5Zrchfnmk7pEzUAYWj6rra/WsjBbg/IbEuOmmeDbH7+uFgv
            zIi7DSCyxKeGNIkUcnNxaq3ctc30dfoQBf5Y23Pj8AXtMNTqKgC408XkWBaYMpJPYw5CNueBxzFBgE7NQzj944l3SgcqlGgs7Q6jLZgu
            7z+iy8xwNrZzHOqzMLb9nrK7++YgSZRTDHANpN2vtrUVlfy3GH8=
            """),
        (true, """
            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
            """),
        (false, """
            AAAADAoV9UYkguF6eC++xMhRMcQKW0lpmMXzDXRr50d7KCKuOmXsTUPChp5XwqD2oN690CkQgd3cZZ6RdHSMqMfxZCfWJnmuz23d7Tfh
            ydfdEtyTkai5hkJkI8uf5/yjxRGWnK1HP8lCUPFtl3w0DQdu+6Dp7bDOg9JGFum1281nfk6ZIBPnsmn2qL2/5RTNI5nq0/1zL4pVheSd
            6pfGl4DM8ZxzMoyZlbdhosRVNK5f8n7rEMwRK+y7LVQUYc9/0I2bmiX+rqGkioxb3ynMqpXaqnKLsOQGtfBnuaU4yHQ=
            """),
        (true, """
            NbGHHTQPWAEnXiWSjhCil1Ax+zoZSrQGWoNMYc/wCZkQ/VyL6f4M2gzYuSxk6j2izFDdGNr+yJRHNvcREyNZZOVgCxw1fZp9lKucCJUs
            X34I1N3UAcpv7+aPlBKpjWTD
            """),
        (false, """
            LOFGPfz7WLpCVBajh1PTrKnie0Ehh15u2VS0aacwHjncslWM6pj0YW+WNFlQa1I7fZiQLby/bCggqV47wNNh/WRN6FLmtODr1KWZtRQk
            ZjBDVpb1Gv0Bhl1A1yCLkvF7D0ikZzlTumCYnhwskicmRtdoG9U19Eu5LoNDTD3yqvlbcKxKxsPpEfzbTpFKwco5r0580iDK8qzJd22X
            9meGBvqGaUpvPNp+0zVq5RedaNhHA1IUSrQ/a9iYatYg4P/u
            """),
        (true, """
            galj2EcH+9t2heaQYLF2MHW9iKTKHQmZT0gS+ERRmYfgZLL97rT8GbxhQcPgpw0pdPdKnYEQJQwIjWzmf9yugt31AZe1FJG4srjWv6PO
            c6/6rxbLyy6++tjJcUp2Q06GCLveSaGgzzqQ2zDyyoSLjA+4LTTqLNjXX638uBUP1UnRn6hHOuzilPIkVQBf12QMmfVgdlo0u50q+PDQ
            f8LaosDrvIoZ2bqpEan/VlP2Vmd/Cs92ou4IcRcqINS9A8mA
            """),
        (false, """
            dpG2lLxF/iMCVmFQ38xFs7cOuklthvsIwdwZNkHFzem7vb2RByUh13KWgCCJSLV1U3xU9p7sDoXbOotNjnqGYVRdoW6s/S+yNBNladfo
            UFwwOIXN0LMMLRUQWkDMEXRRDOq1vsrWhlf6XOQ1E2cueOI0yOsuSC6AXALPY1wOsJ1ZRhS4Tz4TeebTop+GcrNR7wZZkmq7JldbgcFo
            2ujxJPhWcig6fw2I++fr7gS0Jcw5o7tBKp3LoM4LALpOMcqtWdEH8PzfI/ZLBR3fRnhubg==
            """),
        (true, """
            rwXm3B+Q/OLAc9MT9SApzK4eoCl6VMeFjOrsTya99gNps3eNn7w05/4yjUzF41BDGZfZ0kIGe9mEw5R1AaNac8EkY6E77WNCmrtf8zqt
            QRuKKx9W4w39lv0lchB8iSHyHOjuzHz7TUo1GRs1x6tiOs7fPsKSACbWNHtxspFx0SM1ftV28PF9dOhGkZGZSRwLlEC/6oon+3qN7OTr
            QAQOkA==
            """),
        (false, """
            MJsDlxh6eFVRaiqZ5sxPnckMpYWSkuJhoqAxpNkkQzJD+19F896rFDbzO+EIo6SdjK+drRADrDsd0xIu3dNRC5Xd8/lzDEtC4K33l0ab
            YIk3s994NDSNiON4JFyTCwwX7BtLRst1we5qvGQJMW7N2PrZPQtRVgf3FS3iRrSeDrt4wCYGpAJuMYrsB4yyUF86kpXf9UlMnZNIzAzl
            ePJ9zVbXA8tuVYvteUCt008il3EG4mqZeNHMQo9vRKLB7NVE
            """),
        (true, """
            wP2i2ZIa3SAQhKXZetSr4oEDiRJvWa2KJhA0TR+9jkp5dagTwjmPdVxOVe5TrwpVpFho3q43xhSMN3I0WzMST18h2u6RU3Cxk69pnPih
            HgdJIBKgtGCCIZyovYlZHQg1NnRES/uRdsGyTAC4jtZNtCarVF3QXhfSMuFMH85MceaPyXwuMckGx6Lgvb/xpCxdvg4J/ewE7DUPIB6l
            Xf+jfQaDDYovr6ZAWLFHyXNvn8A=
            """),
        (false, """
            1+AWW8CfKgQoHDnzj4uxv2kNYB0ltk8VjmaHuvME4G+srBycxkNJ5i3+5f5t++6aeRNC30V0+99+7FYXx/OygIkywctNIIBeuKB4fZX8
            htPNI3tit3UBK1XExXzrJj4ao9TPr4cPW8VfeUxVCBx3GGLsVnUb19roijhLp82nTF7eTUmW5WgWUcm9y50LZi7JlTBKBXu5IevHKwbG
            +sWozfH5T+bEmdOq0sGahp8/G3asgQ+We07mrLCWdJCg4wIP
            """),
        (true, """
            TMbIn8bzpcVHkJf78hHNnB79EBwwSstDaAgoF4J2nrXnpS43KsYr/CVr01EHzD4ANPM+eu8Ni7SO3J4Joep8ZRs1zPooCXXyWqwaYNsc
            9t/xZudGDi/1l7KMQl8WICP4MfNNhJnx841XkLvi7IM/aK232JLk40dKL9s+gAuea2qHvR3yMsVWd4DAGBzOlnz9Z1Y0nZ4KUq4/LAzN
            g6vDJZXO4HDYbn+7Udnqx0ugb2s8ecKWnw8CDUENp0UhX+/67pnfPB+4gsS9x3lGSZYqcHEOFIgd6Fl3rl4c7o/hg7TETCblSAYBNqoC
            6YY5YzxUd7axlUrPQ0pDmJ5R31oJxjZVy2gFY8xU4RAvkIIzL8c48OJXazP1MAFy5e11Gm03NSITDpqNutXKxJtzqRxcZyfkulujuLh6
            Kg1bQ2+YgJKaN6HQF9IGyOrZmmMjmLN8KjQoPQqAt9vfenpvgPtZHAlGOQ+vTRyQiZ0bJeXGnYIQemB5B8sIUpopSu25fncpCyPBgYvH
            Gg3LcsEO0o8E/+XHnbZwJ927QUcYWLhDtzp2HLMN/p86KzbjjPsIkMlQMgJk+S4O6uDyfgziMR/QYEwSqExyPcY+jwx+Mvc+yhfs1mTX
            tSg6GUD0UqC0vISpIyokUuD6zGmfAdOg3sl9A8xauVAtxMz91u/HHhH9gl0tKMbLkEyRQjvR4icAS+bokHxcdpx89uwBCuBZCf+9Visa
            Rg+7aYW//ujrZp/jhf7RNPFL4tDsI/Cd7Rccn9/YAEMIs1EWEGc3ryCrzMzqpQ2VteOk5ABmZtNNrfmdxkILCos3mkZtHoxo6MfHhKW0
            KT8rFFTnzJHycVrY/aInM/PL9qMLNiHQuu0jHLDR+T60mP9w45dS0x6YXswW5HFEfy5BrblHWW5NEGu5NtejmfUNqVK/Rp3viH8KEP6p
            0emzjA1bIf5SU7KWSwjVt8L8jx4530epNPfSF8zf81ZY/yQhgD7xta9R2HFufMzh6iPjYqVqd/01JLpDmGusAGlNjxrRvcWR0vJkPgPT
            Eg2LndHQAYeUsQV/2U2B3djnOyqWUI3FcsjRgvIEd2omYnsZAk5nIib48+2NEpiHD7/6VI4CpzZu3cYB6VOdCkO+oGooxq2iBj26/c/c
            IQJPTFDM
            """),
        (false, """
            Myb56GcbROxuxzAdbynmCxxMTWHagt7M0aEP1q+Rm0/ZG6GLcoQjZYtm4W0ux8hc/mXigJWRkDht9qBWwu1PVGdgP0KGxQ1ToxmAxsm0
            2DKkigdhFi1p3lfIRtOSZA1kakiaubxsfUvu81BQcKUDVe/bhCtYSqo2DKWx+RzgRXgjXbw+glyofmJrb59y8cSpxc6QV7xRFuoi3NDQ
            1vsZy7aKB6jOD59L4F9rqe9cadBmVzg712YO4iHGue7EM+uJqHlAt5QiW0DoIV0qPc0c8UezdwSV02QKNMdHzfPzNu7OQacUQebLIJ0z
            2wd3JTE4SZt2WrcfjPCd17ul7NxNJLlJIPUDRwvjIXEw70xNo5QoWrLeElZMVnhNf1uHe+Cf
            """),
    ]
}

/// A login with one command between two asyncssh 2.21 peers: AES-256 in CBC mode after P-521.
enum SSHCBCFixture {
    static let keyLog = """
        9c5d757bc59bb582e48f649dd1b3f887 SHARED_SECRET 5cdfad73b52e3dd1ee92b37dd1680fe99377bbee95dd6474498459bbdc7cd54b47904c82d39e059c4c86f5ca9e293a9473492db50ff9da50aec9803858ceb0057f
        """
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            U1NILTIuMC1maXh0dXJlX2MNCg==
            """),
        (true, """
            U1NILTIuMC1maXh0dXJlXzEuMA0KAAAAvAoUhL7JPPTJ+skwJoLpUX7SOQAAADplY2RoLXNoYTItbmlzdHA1MjEsZXh0LWluZm8tcyxr
            ZXgtc3RyaWN0LXMtdjAwQG9wZW5zc2guY29tAAAAC3NzaC1lZDI1NTE5AAAACmFlczI1Ni1jYmMAAAAKYWVzMjU2LWNiYwAAAAlobWFj
            LXNoYTEAAAAJaG1hYy1zaGExAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAAAAAAAACWNhGW7BHN3yGS
            """),
        (false, """
            AAADnAsUnF11e8WbtYLkj2Sd0bP4hwAAADplY2RoLXNoYTItbmlzdHA1MjEsZXh0LWluZm8tYyxrZXgtc3RyaWN0LWMtdjAwQG9wZW5z
            c2guY29tAAAC6nJzYS1zaGEyLTI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi01MTItY2VydC12MDFAb3BlbnNzaC5jb20s
            c3NoLXJzYS1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxzay1zc2gtZWQyNTUxOS1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxzay1lY2RzYS1zaGEy
            LW5pc3RwMjU2LWNlcnQtdjAxQG9wZW5zc2guY29tLHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tLHNzaC1lZDQ0OC1jZXJ0
            LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLW5pc3RwNTIxLWNlcnQtdjAxQG9wZW5zc2guY29tLGVjZHNhLXNoYTItbmlzdHAzODQt
            Y2VydC12MDFAb3BlbnNzaC5jb20sZWNkc2Etc2hhMi1uaXN0cDI1Ni1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxlY2RzYS1zaGEyLTEuMy4x
            MzIuMC4xMC1jZXJ0LXYwMUBvcGVuc3NoLmNvbSxyc2Etc2hhMi0yNTYscnNhLXNoYTItNTEyLHNzaC1yc2Etc2hhMjI0QHNzaC5jb20s
            c3NoLXJzYS1zaGEyNTZAc3NoLmNvbSxzc2gtcnNhLXNoYTM4NEBzc2guY29tLHNzaC1yc2Etc2hhNTEyQHNzaC5jb20sc3NoLXJzYSxz
            ay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbSxzay1lY2RzYS1zaGEyLW5pc3RwMjU2QG9wZW5zc2guY29tLHdlYmF1dGhuLXNrLWVjZHNh
            LXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20sc3NoLWVkMjU1MTksc3NoLWVkNDQ4LGVjZHNhLXNoYTItbmlzdHA1MjEsZWNkc2Etc2hh
            Mi1uaXN0cDM4NCxlY2RzYS1zaGEyLW5pc3RwMjU2LGVjZHNhLXNoYTItMS4zLjEzMi4wLjEwAAAACmFlczI1Ni1jYmMAAAAKYWVzMjU2
            LWNiYwAAAAlobWFjLXNoYTEAAAAJaG1hYy1zaGExAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAAAAAAAADVGysKgbu8mIiDGAAAAJQJHgAA
            AIUEAPTQuQ2hFPlO0bCKmnOb92ltry3sOos0UqCLFgc+n6L1tM6e95JpdvXhMTQcbErwsHZ+saHaVV3/AAIKWyCJp2CVAIZvpcu5SoYX
            6XfrkDvn7JYa3Fe0s5AMlGpl3SUZxbYshLYazDOLzi40fMq+15Ldhga4mzGi8baOLvKvAIct7Bb85/peOG3rpyur
            """),
        (true, """
            AAABJAsfAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBAFADIpZH3OovCESj4VLfrl9PVQadCnTZBGjtTowvXfwAAAIUEAARwQ+04JMB3WT1q
            XhCRi14wPc9lgvReF6mBTDldko4g6vAdT0eqICQRf1ddu3asSAJSBQ0mOMSKNJesxhxZ7INNAdzoqgstetCc1DAWw4MzwMRAw2G+ORuP
            cU/kJe8E75SmsOx0JpQ/DK4z4XrgTLe2GRQj8TKw/Igdkbkvqn7XzOl6AAAAUwAAAAtzc2gtZWQyNTUxOQAAAEC/97ff/Tgd8TXo6Grf
            GsWy0qgy9K5DjbwPv3KhoIjeLmmhidRSKHufCiK0zjNIJhHmICWwsJck9cKn4hMarSYDHWrjGQy3neywmVIAAAAMChVNUb1TtIhzRHP2
            lPfzocltXX2FQ0zH8TPMbD2mtP9YkDGb6hGD3FmJc1WiD89Z/gCxlHStkupPtcLD8lLhdOdmbeNXCQjibHg+BjTNhACFbEPOdA1QxaSe
            ucQc1QZ7XgkEbQ+CNtWQLUIH1UOc/2NG40Zim2Bq2ArHww9GoAOX+xrf5Ui/e2k6Xj0VRrrCxT0WCuFSqrCcC9X7MpSIU3x+h2rhf8w2
            dZUVNRahOd8U9otHvssTgJlFRptfnpXJDPNLBud86Tg23XLuHliju8c2ycxAtWmlwPImDH+Bu+YFQiMOWEePztjIKIYb0vQHJ55CSQ94
            eZaJH5Ie58LQ4s5yapQVHIa8ktF+rxYNjDKpCkJ6upLt2NxWljjp1oMs7Ej+DLHH7Oh+OlCvntDj/1ie4ku/y5jh7NfgAcsY5d4R7XIT
            ZyFtD0laY3TUAxsFO6Pc8C9HYv2OI7xLonXvK8LStR70SnhorBlBAQl/wlMx0NmojWUESyEdKjskwImiChlkpL8Pi0nkGAl48eSMEaLu
            GlPXbYekLkeCBx5j9ESQWWXq+EdE96AgpWcYc2vMe5oI49grWw67a2peKjE5/4gLRTxo/qst8OAdIFfr4PVJvSi61rEFE5+XMzd1jM+7
            KXUpJSlij9EFU+VJLs2O/L7LW4Mpb8cB0ToJbfGq9yF1CuzlJfXf/AQjGCdou942kEY15qvlq8nIyKQHVj7sqvDc7BQ9EyKRCvJYfbrl
            87/F/P9DqSVuqB6z/i3ONmE3SSmGZpeBhIB/4Bny89mMagTFwiXZ3QUSK1SBC63rw4dvcQsKxLuD/bhXUV1TwtU/94Zgyxo89LGyi5oe
            sM/Dl3l18KP+Q5Bihhi040+UidX8b5gN1pX+8cLRNYUltvHTU5NxxJe3Ju0Tg98hUoXXDlZCWpK0KV4IBp8vqVnE7SK+L9sald7mUPoo
            0D/CNxjmYm9XNbq+kawmO6jQ9EBH0OPg6mKTHbYED9AqiCPUWK8uw5TyxQNgAMSEYwm1FGBPAMaxi8kdbOzzg29jNW/OA6rbOnFuMi05
            k0rIm7xn7HPR1yfkmpNMdTVsXDdYYQDCjlBUuMMU4hX6ou3pQjsiZaU/593VKyqGoYzQYs0vv98MI5filIZokrBDUfDaVSezz2f2atqg
            MuXbT4MMulwxZwb06XkfRqGbC+0/5kln2AodUA34gEf2ClmGnBFxcRwYRCxP7v7lTMAtK5aVY9gdFUgjCskuWdlTNdSCq3d0QWTN68ZZ
            Ftu/0NYgJSwWO02siCa1l8BoHVHQRlnGX5oZ6Kg/rThcjN+E9gOZjLRKW78=
            """),
        (false, """
            AAAADAoVNN11CPi2SUCBQOeS7Rk4uJPVqWDgtPl8hasTFdu6QpEhn7JmFUpRj/ty5d44THncSA9ZvDhkoqzRPU18MrOpFIT0W93HX2R+
            +vXFa4cN3KaleBk4PfYzOqaChgaTCuQOrzMuV+2CFbcia+B4+KWZcE0DRVBYOwYqQxA2YDf3d7wVAw==
            """),
        (true, """
            iaDhCi3xWXUw7ZEbvWPxvqE0DSBmUZqCm4HgIDavjZL4ShlvTsX5melhY+c1DL6QdhhWZQ==
            """),
        (false, """
            klAjUWgWjGjgXMAOUAgh2Voh7qp6GuVc8Bku6hQlhMtEN4jNHxLfOdaWlMe62Z/GjJoqcXJNR1B+iB1mjYCDEJSIgBso3dxHT7s3e+w+
            NrCKxDwzapUckukLNyq65Rbl2z6CnkV93UU=
            """),
        (true, """
            OTJs3G4DM7lx/Du9NFyKMzKrYrkGRD2QrMYUjJKzjZfx+LXhhRZAIFDDtTX/3X668RCzu7FmEkKJzcX2Kb9HxYyLrvsW0I4CIH5RbFuW
            JtQ6xpFMtaqU/VORaQ7fzCC09pMs1Py2gD8=
            """),
        (false, """
            gb5hLHjbDJNSWUfB5J20YHvFM1HvpvctwRMlo0TY7IkXKX+Y6GLRWsn8DhDr5Ss6u8aYF4hKukBa9VUbMqJlSPjbimii8JHSZ4N1pZXw
            xFola1SyQPTggAsTVaQYzOtN0xXtw0lL6O/6vBUqbQOhbfWaO/K/s7x8
            """),
        (true, """
            FqhG8SMTZsFQXICqSB8U3OU7U1eLJX4cAm6tdQ8QuSvbQSXg+wDiJfUw9VIm7rGVwvzwx7DxWV/btz9cFCsKvqgkoxEp5yMx
            """),
        (false, """
            6z6/ni3dOxTThU2LNq39fAhYEQc2ViPpGOfAMMuDB3FmHfODIfDyJOEmrbeEKnP+37T+d0OSwe2n/BfL2Gut4Tc9hjpkOVSsP5FBa6y0
            6bZuxzOeJoO2My83pcgWM5A3HyLLsQkzkrk=
            """),
        (true, """
            0wJ/vvmoKxY0bPw/gMTwJF+JjAr2RNLOGsOlY8oVRm7jSU/35iI3dVlmOYDl3Ks62btg3JVmZfJ5To6r6ETDObRkyWo1YWqx7An7IG8e
            PIKcBb3h6X3XyA==
            """),
        (false, """
            YqZLLeSyTv7IgWSllG7jnMxU54NXhjC4NzcsNC2b1OCejaUwgB1Xarj8xR+LTlRx5rH0Vc9yKu5oGHSw6pzM37SbpTapL7yja9xbO1p/
            c7kiEvKANOgW6GyjQuSxyU2DSI/MwIwsqs0=
            """),
        (true, """
            P2mASj/rc2pDFcI1lNdtVo46ik5rRneDwKw1E+kx3JHeQoxoV22NxOZ5uw0Rpgx28xvUHrH3nmQwGKOY80cReuOYy7d417AYm9cYdlMs
            7Iyi2wlz/9G6vg6W7y/8+T453JB0+dKyMqHpXkPJLlVM2HiIFgsxg6QknaBwTiypxrSHAUq4Se3mcCkW8AwOoBFSWwROCo0mGg9wKqZg
            ztPcsxYRt0HOyM3/7Lo0lqVReOrsrZ0YyZFHAaFAz1kCmDdW4vJ7EyZi8nsh1A2trKlwoAcP2pHx173tAni9TIuM62GlO3ltVuuf/L6T
            Lm4lHODIRc5kmuqfxsSsrwoVesYhPuQEQOYqGctHA+Ki6o8nABljc9+C3KXJvFUc9FCKBBpmRfvzWJOVQRXvH9/xCPMj9pyWYwQCZMUC
            W8sHZi5csauW2GRLkgq5pF5mhNAzDBxUevHUhbAoGeEukxvdRdC8ZYP/fp92fimH8EEBQjGR+pZIpDludo6j+l181/CLogsmcKtWEI6b
            ZPVEWyFbV8bhza8Q/XVeZhk5dS+ne8FfQK4f74x6tIC34w==
            """),
        (false, """
            cOOoJwO/nvMXhazDA7+bidEKOCHVT1PibyX1f7CciUG7V/ZV/7CA3lifWmUX2wnOv8Xoo9nmLbxbnoY/1oexk7omFK+ywyU9raJduxyN
            x19uaMJZoZkFVWMzgSvzNK7gsjDKSXBIxoSbW1WuwhDw+aD43EYuhqw6aQyFGKkfwoTmugtIT/y9TSIkocjfe54hg57eWFZJxLXGgQ13
            """),
    ]
}
