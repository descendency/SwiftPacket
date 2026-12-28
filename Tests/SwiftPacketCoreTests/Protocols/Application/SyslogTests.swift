import Foundation
import Testing
@testable import SwiftPacketCore
import SwiftPacketTestSupport

@Suite("Syslog")
struct SyslogTests {
    @Test("priorities stop at 191 (RFC 5424 §6.2.1)")
    func priorityRange() throws {
        let highest = try #require(try SyslogDecoder().decode(Data("<191>x".utf8)).layer as? Syslog)
        #expect(highest.facility == 23 && highest.severity == 7)
        #expect(highest.message == "x")
        let invalid = try #require(try SyslogDecoder().decode(Data("<192>x".utf8)).layer as? Syslog)
        #expect(invalid.priority == nil)
        #expect(invalid.message == "<192>x")
    }
}
