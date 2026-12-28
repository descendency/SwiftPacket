import Foundation

/// The bytes written as hex digits in `text`; white space is ignored.
package func hexBytes(_ text: String) -> Data {
    let digits = text.filter { !$0.isWhitespace }
    var data = Data()
    var index = digits.startIndex
    while index < digits.endIndex {
        let next = digits.index(index, offsetBy: 2)
        data.append(UInt8(digits[index..<next], radix: 16)!)
        index = next
    }
    return data
}
