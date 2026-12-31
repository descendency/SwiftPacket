/// A connection between two peers of hyper-h2 4.3.
enum HTTP2Fixture {
    static let parts: [(fromServer: Bool, base64: String)] = [
        (false, """
            UFJJICogSFRUUC8yLjANCg0KU00NCg0KAAAqBAAAAAAAAAEAABAAAAIAAAABAAQAAP//AAUAAEAAAAgAAAAAAAMAAABkAAYAAQAA
            """),
        (true, """
            AAAqBAAAAAAAAAEAABAAAAIAAAAAAAQAAP//AAUAAEAAAAgAAAAAAAMAAABkAAYAAQAAAAAABAEAAAAA
            """),
        (false, """
            AAAABAEAAAAAAAAeASUAAAABgAAAAMeCh0GJL5HTXQVdJUJ/RINg9RcfCIRBSWFT
            """),
        (true, """
            AAAYBQQAAAABAAAAAoKHQYkvkdNdBV0lQn9EhWK7UTlkAAAFAQQAAAABiHaCnF8AAAoACQAAAAEFYm9keQAAAAAA
            """),
        (false, """
            AAAEAwAAAAACAAAACA==
            """),
        (true, """
            AAAmCgAAAAAAABRodHRwczovL2V4YW1wbGUudGVzdGgzPSI6NDQzIjsgbWE9NjAAAAgGAAAAAAAxMjM0NTY3OA==
            """),
        (false, """
            AAAIBgEAAAAAMTIzNDU2NzgAAAwEAAAAAAAAAQAAAIAABQAATiAAAAQIAAAAAAAAAAPo
            """),
        (true, """
            AAAABAEAAAAA
            """),
        (false, """
            AAAIAQQAAAADgoe/RINhPg8AAAgAAQAAAAMAAAAAA2FiYw==
            """),
        (true, """
            AAAQAQQAAAADP2GIX4sdddBiDSY9TE1lZAAABwAAAAAAAwEAAAACenoAABsBBQAAAANAiJrKyLISNNqPgW9AiZrKyLUlQgcxf4Oo9RcA
            AAwHAAAAAAAAAAADAAAAC2NhbG0=
            """),
    ]
}
