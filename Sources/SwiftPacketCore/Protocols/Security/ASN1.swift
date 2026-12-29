import Foundation

// A deliberately small DER reader: just enough structure to walk X.509
// certificates, Kerberos and LDAP messages. Like every decoder in this library
// it is fully bounds-checked: malformed input throws ``DecodingError``, never
// traps. Indefinite lengths (BER, forbidden in DER) are rejected.
//
// Elements come in two forms with the same accessors. ``ASN1Element`` owns its
// bytes. ``BorrowedASN1Element`` only points at them, so that walking a
// certificate, some hundred elements deep, allocates and retains nothing.

/// What the two forms of a parsed element share: the identifier, and the
/// values that can be read from the content.
protocol ASN1Value {
    var elementClass: ASN1Class { get }
    var isConstructed: Bool { get }
    var tagNumber: UInt64 { get }
    /// Calls `body` with the content octets (the V of the TLV).
    func withContent<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R
}

enum ASN1Class: UInt8, Sendable {
    case universal = 0
    case application = 1
    case contextSpecific = 2
    case privateClass = 3
}

/// A parsed ASN.1 DER element that owns its bytes.
struct ASN1Element: ASN1Value, Sendable {
    let elementClass: ASN1Class
    let isConstructed: Bool
    let tagNumber: UInt64
    let content: Data
    /// The complete element as encoded, identifier and length octets included.
    let raw: Data

    func withContent<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try content.withUnsafeBytes(body)
    }

    // Universal tag numbers used by X.509, Kerberos, and LDAP.
    static let tagBoolean: UInt64 = 1
    static let tagInteger: UInt64 = 2
    static let tagBitString: UInt64 = 3
    static let tagOctetString: UInt64 = 4
    static let tagNull: UInt64 = 5
    static let tagObjectIdentifier: UInt64 = 6
    static let tagEnumerated: UInt64 = 10
    static let tagUTF8String: UInt64 = 12
    static let tagSequence: UInt64 = 16
    static let tagSet: UInt64 = 17
    static let tagNumericString: UInt64 = 18
    static let tagPrintableString: UInt64 = 19
    static let tagTeletexString: UInt64 = 20
    static let tagIA5String: UInt64 = 22
    static let tagUTCTime: UInt64 = 23
    static let tagGeneralizedTime: UInt64 = 24
    static let tagVisibleString: UInt64 = 26
    static let tagGeneralString: UInt64 = 27
    static let tagUniversalString: UInt64 = 28
    static let tagBMPString: UInt64 = 30
}

/// A parsed ASN.1 DER element, valid only as long as the bytes it was read from.
struct BorrowedASN1Element: ASN1Value {
    let elementClass: ASN1Class
    let isConstructed: Bool
    let tagNumber: UInt64
    let content: UnsafeRawBufferPointer
    /// The complete element as encoded, identifier and length octets included.
    let raw: UnsafeRawBufferPointer

    @inline(__always)
    func withContent<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(content)
    }
}

// MARK: - Parsing

extension BorrowedASN1Element {
    /// Parses the single element at the start of `bytes`. Trailing bytes after
    /// the element are ignored.
    init(parsing bytes: UnsafeRawBufferPointer) throws {
        var reader = RawByteReader(bytes: bytes)
        let identifier = try reader.readUInt8()
        elementClass = ASN1Class(rawValue: identifier >> 6)!
        isConstructed = identifier & 0x20 != 0

        // Low tag numbers live in the identifier octet; 0x1F marks the
        // base-128 high-tag-number form.
        var tagNumber = UInt64(identifier & 0x1F)
        if tagNumber == 0x1F {
            tagNumber = 0
            var terminated = false
            for _ in 0..<9 {
                let byte = try reader.readUInt8()
                tagNumber = tagNumber << 7 | UInt64(byte & 0x7F)
                if byte & 0x80 == 0 {
                    terminated = true
                    break
                }
            }
            guard terminated else {
                throw DecodingError.malformed("ASN.1 high-tag number exceeds 9 octets")
            }
        }
        self.tagNumber = tagNumber

        // Length octets: short form, or long form with a byte count.
        let first = try reader.readUInt8()
        var length = Int(first)
        if first == 0x80 {
            throw DecodingError.malformed("ASN.1 indefinite length is not DER")
        }
        if first & 0x80 != 0 {
            let count = Int(first & 0x7F)
            guard count <= 8 else {
                throw DecodingError.malformed("ASN.1 length of \(count) octets")
            }
            var value: UInt64 = 0
            for _ in 0..<count { value = value << 8 | UInt64(try reader.readUInt8()) }
            guard value <= UInt64(Int.max) else {
                throw DecodingError.invalidLength(Int.max)
            }
            length = Int(value)
        }

        let start = reader.bytesRead
        try reader.skip(length)
        content = UnsafeRawBufferPointer(rebasing: bytes[start..<(start + length)])
        raw = UnsafeRawBufferPointer(rebasing: bytes[..<(start + length)])
    }

    /// The child elements of a constructed element, which must fill the
    /// content exactly.
    func children() throws -> BorrowedASN1List { try BorrowedASN1List(content) }

    /// The octets of a BIT STRING, without the count of unused bits.
    var bitStringValue: UnsafeRawBufferPointer? {
        guard isUniversal(ASN1Element.tagBitString), !content.isEmpty else { return nil }
        return UnsafeRawBufferPointer(rebasing: content.dropFirst())
    }
}

/// The elements of a constructed one, in order.
struct BorrowedASN1List: Sequence, IteratorProtocol {
    /// How many elements there were at first.
    let count: Int
    private var rest: UnsafeRawBufferPointer

    /// Checks all of the elements, so that ``next()`` cannot fail.
    init(_ content: UnsafeRawBufferPointer) throws {
        rest = content
        var count = 0
        var unchecked = content
        while !unchecked.isEmpty {
            let element = try BorrowedASN1Element(parsing: unchecked)
            unchecked = UnsafeRawBufferPointer(rebasing: unchecked[element.raw.count...])
            count += 1
        }
        self.count = count
    }

    mutating func next() -> BorrowedASN1Element? {
        guard !rest.isEmpty, let element = try? BorrowedASN1Element(parsing: rest) else { return nil }
        rest = UnsafeRawBufferPointer(rebasing: rest[element.raw.count...])
        return element
    }

    /// The first of the elements not yet taken.
    var first: BorrowedASN1Element? {
        var copy = self
        return copy.next()
    }
}

extension ASN1Element {
    /// Parses the single element at the start of `data`. Trailing bytes after
    /// the element are ignored.
    static func parse(_ data: Data) throws -> ASN1Element {
        try data.withUnsafeBytes {
            ASN1Element(try BorrowedASN1Element(parsing: $0), at: data.startIndex, of: data)
        }
    }

    /// Parses the content of a constructed element as a list of child elements,
    /// requiring the children to fill the content exactly.
    func children() throws -> [ASN1Element] {
        try content.withUnsafeBytes {
            let list = try BorrowedASN1List($0)
            var elements: [ASN1Element] = []
            elements.reserveCapacity(list.count)
            var start = content.startIndex
            for element in list {
                elements.append(ASN1Element(element, at: start, of: content))
                start += element.raw.count
            }
            return elements
        }
    }

    /// `element`, which starts at index `start` of `data`.
    private init(_ element: BorrowedASN1Element, at start: Int, of data: Data) {
        elementClass = element.elementClass
        isConstructed = element.isConstructed
        tagNumber = element.tagNumber
        let end = start + element.raw.count
        content = data[(end - element.content.count)..<end]
        raw = data[start..<end]
    }
}

// MARK: - Value decoding

extension ASN1Value {
    /// Whether this is a universal-class element with the given tag.
    func isUniversal(_ tag: UInt64) -> Bool {
        elementClass == .universal && tagNumber == tag
    }

    /// Whether this is an application-class element with the given tag.
    func isApplication(_ tag: UInt64) -> Bool {
        elementClass == .application && tagNumber == tag
    }

    /// Whether this is a context-specific element with the given tag ([n]).
    func isContextSpecific(_ tag: UInt64) -> Bool {
        elementClass == .contextSpecific && tagNumber == tag
    }

    /// The value of an INTEGER small enough for `UInt64`, ignoring sign.
    var integerValue: UInt64? {
        guard isUniversal(ASN1Element.tagInteger) else { return nil }
        return withContent { content in
            var value: UInt64 = 0
            for byte in content {
                guard value >> 56 == 0 else { return nil }
                value = value << 8 | UInt64(byte)
            }
            return value
        }
    }

    /// The value of a BOOLEAN.
    var booleanValue: Bool? {
        guard isUniversal(ASN1Element.tagBoolean) else { return nil }
        return withContent { $0.count == 1 ? $0[0] != 0 : nil }
    }

    /// Signed two's-complement value of an INTEGER or ENUMERATED element.
    var signedIntValue: Int64? {
        guard isUniversal(ASN1Element.tagInteger) || isUniversal(ASN1Element.tagEnumerated) else { return nil }
        return withContent { content in
            guard (1...8).contains(content.count) else { return nil }
            var value: Int64 = content[0] & 0x80 != 0 ? -1 : 0
            for byte in content { value = value << 8 | Int64(byte) }
            return value
        }
    }

    /// An OBJECT IDENTIFIER as its dotted-decimal string, e.g. `"2.5.4.3"`.
    var oidValue: String? {
        guard isUniversal(ASN1Element.tagObjectIdentifier) else { return nil }
        return withContent { content in
            guard let last = content.last, last & 0x80 == 0 else { return nil }  // empty, or cut off
            // Common certificate identifiers exceed Swift's short-string
            // storage. Match only their complete canonical encodings.
            switch content.count {
            case 7 where content.elementsEqual([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01]):
                return "1.2.840.10045.4.1"
            case 7 where content.elementsEqual([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]):
                return "1.2.840.10045.2.1"
            case 8 where content.elementsEqual([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]):
                return "1.2.840.10045.4.3.2"
            case 8 where content.elementsEqual([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]):
                return "1.3.6.1.5.5.7.3.1"
            case 8 where content.elementsEqual([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]):
                return "1.3.6.1.5.5.7.3.2"
            case 9 where content.elementsEqual([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]):
                return "1.2.840.113549.1.1.1"
            default: break
            }
            // An octet holds seven bits, for which three digits and a dot are
            // plenty; the first one makes two components.
            return withUnsafeTemporaryAllocation(byteCount: 4 * content.count + 4, alignment: 1) { text in
                var length = 0
                var start = 0
                while start < content.count {
                    var value: UInt64 = 0
                    var end = start
                    var isLarge = false
                    while true {
                        let octet = content[end]
                        if value >= UInt64.max >> 7 { isLarge = true }
                        value = value << 7 | UInt64(octet & 0x7F)
                        end += 1
                        if octet & 0x80 == 0 { break }
                    }
                    if start == 0 {
                        // The first two components are packed into one value.
                        guard !isLarge else { return nil }
                        let first = min(value / 40, 2)
                        length = text.writeDecimal(first, at: 0)
                        value -= first * 40
                    }
                    text[length] = UInt8(ascii: ".")
                    length += 1
                    if isLarge {
                        guard let large = Self.largeOIDComponent(content[start..<end]) else { return nil }
                        for digit in large.utf8 {
                            text[length] = digit
                            length += 1
                        }
                    } else {
                        length += text.writeDecimal(value, at: length)
                    }
                    start = end
                }
                return String(decoding: UnsafeRawBufferPointer(rebasing: text[..<length]), as: UTF8.self)
            }
        }
    }

    /// An OID component too large for `UInt64`, in decimal. UUID-based OIDs
    /// (`2.25.…`, X.667) have one of 128 bits; `nil` beyond that size.
    private static func largeOIDComponent(_ octets: Slice<UnsafeRawBufferPointer>) -> String? {
        guard octets.count <= 19 else { return nil }
        let base: UInt64 = 1_000_000_000
        var digits: [UInt64] = [0]  // base 10^9, least significant first
        for octet in octets {
            var carry = UInt64(octet & 0x7F)
            for index in digits.indices {
                let value = digits[index] * 128 + carry
                digits[index] = value % base
                carry = value / base
            }
            if carry > 0 { digits.append(carry) }
        }
        var text = String(digits.removeLast())
        for group in digits.reversed() {
            let groupText = String(group)
            text += String(repeating: "0", count: 9 - groupText.count) + groupText
        }
        return text
    }

    /// The value of any of the string types, or `nil` for another type.
    var stringValue: String? {
        guard elementClass == .universal else { return nil }
        return withContent { content in
            switch tagNumber {
            case ASN1Element.tagUTF8String, ASN1Element.tagIA5String, ASN1Element.tagPrintableString,
                ASN1Element.tagGeneralString, ASN1Element.tagNumericString, ASN1Element.tagVisibleString:
                return String(decoding: content, as: UTF8.self)
            case ASN1Element.tagTeletexString:
                // Approximated as Latin-1, which covers practically all real use.
                return String(String.UnicodeScalarView(content.lazy.map { UnicodeScalar($0) }))
            case ASN1Element.tagBMPString:
                return Self.text(content, unitSize: 2)
            case ASN1Element.tagUniversalString:
                return Self.text(content, unitSize: 4)
            default:
                return nil
            }
        }
    }

    /// Text of one big-endian unit of `unitSize` bytes per character.
    private static func text(_ content: UnsafeRawBufferPointer, unitSize: Int) -> String? {
        guard content.count % unitSize == 0 else { return nil }
        var scalars = String.UnicodeScalarView()
        for start in stride(from: 0, to: content.count, by: unitSize) {
            let unit = content[start..<(start + unitSize)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            guard let scalar = UnicodeScalar(unit) else { return nil }
            scalars.append(scalar)
        }
        return String(scalars)
    }

    /// A UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSS[.f…]Z`)
    /// as a `Date`. X.509 mandates the `Z` (UTC) forms; offsets are rejected.
    var timeValue: Date? {
        guard elementClass == .universal else { return nil }
        return withContent { content in
            guard content.last == UInt8(ascii: "Z") else { return nil }
            func isDigit(_ byte: UInt8) -> Bool { (0x30...0x39).contains(byte) }
            let digits = content.prefix(while: isDigit)
            let fraction = content[digits.endIndex..<(content.count - 1)]
            /// The two digits at `offset`, or `nil` past the last one.
            func pair(_ offset: Int) -> Int? {
                guard offset + 2 <= digits.count else { return nil }
                return Int(digits[offset] - 0x30) * 10 + Int(digits[offset + 1] - 0x30)
            }

            let year: Int
            let rest: Int
            switch tagNumber {
            case ASN1Element.tagUTCTime:
                guard fraction.isEmpty, digits.count == 12 || digits.count == 10, let yy = pair(0) else { return nil }
                year = yy < 50 ? 2000 + yy : 1900 + yy  // RFC 5280 §4.1.2.5.1
                rest = 2
            case ASN1Element.tagGeneralizedTime:
                if !fraction.isEmpty {
                    guard fraction.first == UInt8(ascii: "."), fraction.count > 1,
                        fraction.dropFirst().allSatisfy(isDigit)
                    else { return nil }
                }
                guard digits.count == 14 || digits.count == 12 || digits.count == 10,
                    let century = pair(0), let yy = pair(2)
                else { return nil }
                year = century * 100 + yy
                rest = 4
            default:
                return nil
            }

            guard let month = pair(rest), let day = pair(rest + 2), let hour = pair(rest + 4),
                let minute = pair(rest + 6)
            else { return nil }
            let second = pair(rest + 8) ?? 0
            guard (1...12).contains(month), (1...Self.days(inMonth: month, year: year)).contains(day),
                (0...23).contains(hour), (0...59).contains(minute), (0...60).contains(second)
            else { return nil }

            let days = Self.daysSince1970(year: year, month: month, day: day)
            let timeOfDay = hour * 3600 + minute * 60 + min(second, 59)  // clamp leap second
            return Date(timeIntervalSince1970: Double(days * 86_400 + timeOfDay))
        }
    }

    // Integer arithmetic in the proleptic Gregorian calendar of ISO 8601.
    // Foundation's Gregorian calendar turns Julian before October 1582.

    private static func days(inMonth month: Int, year: Int) -> Int {
        switch month {
        case 2:
            let isLeapYear = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
            return isLeapYear ? 29 : 28
        case 4, 6, 9, 11: return 30
        default: return 31
        }
    }

    private static func daysSince1970(year: Int, month: Int, day: Int) -> Int {
        // Years counted from March, so that the leap day comes last, and from
        // 400 years (146,097 days) early, so that the divisions never see a
        // negative number.
        let shiftedYear = (month > 2 ? year : year - 1) + 400
        let shiftedMonth = month > 2 ? month - 3 : month + 9
        let leapDays = shiftedYear / 4 - shiftedYear / 100 + shiftedYear / 400
        let dayOfYear = (153 * shiftedMonth + 2) / 5 + day - 1
        let daysBefore1970 = 719_468 + 146_097
        return shiftedYear * 365 + leapDays + dayOfYear - daysBefore1970
    }
}
