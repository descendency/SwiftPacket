import Foundation
import Testing

@testable import SwiftPacketCore

/// Writes the forms of XDR (RFC 4506).
private struct XDR {
    var data = Data()
    init(_ parts: Any...) { for part in parts { add(part) } }
    private mutating func add(_ part: Any) {
        switch part {
        case let value as Int: for shift in [24, 16, 8, 0] { data.append(UInt8(truncatingIfNeeded: value >> shift)) }
        case let value as UInt64: for shift in stride(from: 56, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: value >> UInt64(shift))) }
        case let text as String: add(opaque: Data(text.utf8))
        case let fixed as [UInt8]: data.append(contentsOf: fixed)
        case let bytes as Data: add(opaque: bytes)
        case let other as XDR: data.append(other.data)
        default: fatalError("no XDR for \(part)")
        }
    }
    private mutating func add(opaque bytes: Data) {
        add(bytes.count)
        data.append(bytes)
        data.append(Data(count: (4 - bytes.count % 4) % 4))
    }
}

/// Reads every shorter form of some bytes, which must not trap.
private func truncate(_ data: Data, _ read: (Data) -> Void) {
    for count in 0...data.count { read(data.prefix(count)) }
}

@Suite("ONC RPC, port mapper, MOUNT and NFS")
struct RemoteProcedureTests {
    private let handle = Data([1, 2, 3, 4, 5])
    private let attributes = XDR(
        1, 0o644, 1, 1000, 100, UInt64(5000), UInt64(8192), 0, 0, UInt64(7), UInt64(42), 100, 1, 200, 2, 300, 3)
    private var change: XDR { XDR(1, UInt64(4000), 10, 0, 20, 0, 1, attributes) }

    @Test("A call says who asks, and for what")
    func call() throws {
        let system = XDR(99, "host1", 1000, 100, 2, 4, 24).data
        let bytes = XDR(0x1234, 0, 2, 100_003, 3, 1, 1, system, 0, Data(), Data([9])).data
        let call = try #require(RPCMessage.parse(bytes)?.call)
        #expect(call.programName == "nfs")
        #expect((call.version, call.procedure) == (3, 1))
        #expect(call.credential.flavorName == "AUTH_SYS")
        #expect(call.credential.system?.machineName == "host1")
        #expect(call.credential.system?.otherGroups == [4, 24])
        #expect(call.verifier.flavor == 0)
        #expect(call.arguments == XDR(Data([9])).data)
        #expect(RPCMessage.looksLikeCall(bytes))
        #expect(!RPCMessage.looksLikeCall(bytes.prefix(31)))
        #expect(!RPCMessage.looksLikeCall(XDR(1, 1, 0, 0, 0, 0, 0, 0).data))
        truncate(bytes) { _ = RPCMessage.parse($0)?.call?.credential.system }
        #expect(RPCMessage.parse(XDR(1, 0, 3, 100_003, 3, 1, 0, 0, 0, 0).data) == nil)
        #expect(RPCMessage.parse(XDR(1, 2).data) == nil)
        // A credential can have at most 400 bytes.
        #expect(RPCMessage.parse(XDR(1, 0, 2, 100_003, 3, 1, 1, Data(count: 404), 0, 0).data) == nil)
    }

    @Test("A security context")
    func security() throws {
        let content = XDR(1, 0, 7, 3, handle).data
        let call = try #require(RPCMessage.parse(XDR(5, 0, 2, 100_003, 4, 1, 6, content, 6, handle).data)?.call)
        #expect(call.credential.security == .init(procedure: 0, sequence: 7, service: 3, handle: handle))
        #expect(call.credential.system == nil)
    }

    @Test("Every form of reply")
    func replies() {
        func reply(_ parts: XDR) -> RPCReply? { RPCMessage.parse(XDR(7, 1, parts).data)?.reply }
        #expect(reply(XDR(0, 0, 0, 0, 55)) == .success(results: XDR(55).data))
        #expect(reply(XDR(0, 0, 0, 2, 2, 4)) == .programMismatch(low: 2, high: 4))
        #expect(reply(XDR(0, 0, 0, 1))?.errorName == "PROG_UNAVAIL")
        #expect(reply(XDR(0, 0, 0, 3))?.errorName == "PROC_UNAVAIL")
        #expect(reply(XDR(1, 0, 2, 2)) == .versionMismatch(low: 2, high: 2))
        #expect(reply(XDR(1, 1, 5))?.errorName == "AUTH_TOOWEAK")
        #expect(reply(XDR(0, 0, 0, 9)) == nil)
        #expect(reply(XDR(1, 2)) == nil)
        #expect(reply(XDR(2)) == nil)
    }

    @Test("The record mark of TCP")
    func recordMark() {
        #expect(RPCRecordMark(Data([0x80, 0, 1, 0])) == RPCRecordMark(Data([0x80, 0, 1, 0, 9])))
        #expect(RPCRecordMark(Data([0x80, 0, 1, 0]))?.length == 256)
        #expect(RPCRecordMark(Data([0x80, 0, 1, 0]))?.isLast == true)
        #expect(RPCRecordMark(Data([0x7F, 0xFF, 0xFF, 0xFF]))?.isLast == false)
        #expect(RPCRecordMark(Data([0x80, 0, 1])) == nil)
    }

    @Test("The port mapper, versions 2 to 4")
    func portMapper() throws {
        let request = try PortMapperCall(version: 2, procedure: 3, XDR(100_003, 3, 6, 0).data)
        #expect(request == .lookup(RPCBinding(program: 100_003, version: 3, network: "tcp", port: 0)))
        #expect(try PortMapperReply(version: 2, procedure: 3, XDR(2049).data) == .port(2049))
        let listed = XDR(1, 100_000, 2, 17, 111, 1, 100_005, 3, 6, 20048, 0).data
        guard case .bindings(let bindings) = try PortMapperReply(version: 2, procedure: 4, listed) else {
            Issue.record("no list")
            return
        }
        #expect(bindings.map(\.port) == [111, 20048])
        #expect(bindings.map(\.network) == ["udp", "tcp"])
        for count in 0..<listed.count {
            #expect(throws: DecodingError.self) { try PortMapperReply(version: 2, procedure: 4, listed.prefix(count)) }
        }

        let later = XDR(100_003, 4, "tcp6", "2001:db8::1.8.1", "superuser")
        guard case .set(let binding) = try PortMapperCall(version: 4, procedure: 1, later.data) else {
            Issue.record("no binding")
            return
        }
        #expect((binding.address, binding.port, binding.owner) == ("2001:db8::1", 2049, "superuser"))
        #expect(try PortMapperReply(version: 3, procedure: 3, XDR("10.0.0.1.8.1").data) == .address("10.0.0.1.8.1"))
        #expect(try PortMapperReply(version: 4, procedure: 1, XDR(1).data) == .done(true))
        #expect(try PortMapperReply(version: 4, procedure: 6, XDR(1_700_000_000).data) == .time(1_700_000_000))
        #expect(
            try PortMapperCall(version: 2, procedure: 5, XDR(100_005, 1, 1, handle).data)
                == .indirect(program: 100_005, version: 1, procedure: 1, arguments: handle))
        #expect(
            try PortMapperReply(version: 2, procedure: 5, XDR(635, handle).data)
                == .indirect(port: 635, address: nil, results: handle))
        #expect(
            try PortMapperReply(version: 4, procedure: 5, XDR("10.0.0.1.2.123", handle).data)
                == .indirect(port: 635, address: "10.0.0.1.2.123", results: handle))
        #expect(PortMapperCall.name(version: 2, procedure: 3) == "GETPORT")
        #expect(PortMapperCall.name(version: 3, procedure: 5) == "CALLIT")
        #expect(PortMapperCall.name(version: 4, procedure: 11) == "GETADDRLIST")
        #expect(PortMapperCall.name(version: 2, procedure: 6) == nil)
        #expect(RPCBinding.split("/run/rpcbind.sock") == nil)
        #expect(RPCBinding.split("1.2.3.4.256.1") == nil)
    }

    @Test("MOUNT, versions 1 and 3")
    func mount() throws {
        #expect(try NFSMountCall(procedure: 1, XDR("/export/home").data) == .mount(path: "/export/home"))
        #expect(try NFSMountCall(procedure: 3, XDR("/export/home").data) == .unmount(path: "/export/home"))
        #expect(throws: DecodingError.self) { try NFSMountCall(procedure: 1, XDR(5000).data) }
        #expect(
            try NFSMountReply(version: 3, procedure: 1, XDR(0, handle, 2, 1, 390_003).data)
                == .mounted(NFSFileHandle(handle), flavors: [1, 390_003]))
        #expect(throws: DecodingError.self) { try NFSMountReply(version: 3, procedure: 1, XDR(0, handle, 0xFFFF_FFFF, 1).data) }
        let fixed = [UInt8](repeating: 8, count: 32)
        #expect(
            try NFSMountReply(version: 1, procedure: 1, XDR(0, fixed).data)
                == .mounted(NFSFileHandle(Data(fixed)), flavors: []))
        guard case .failed(let status) = try NFSMountReply(version: 3, procedure: 1, XDR(13).data) else {
            Issue.record("no failure")
            return
        }
        #expect(status.name(mountVersion: 3) == "MNT3ERR_ACCES")
        #expect(status.name(mountVersion: 1) == "EACCES")
        #expect(
            try NFSMountReply(version: 3, procedure: 2, XDR(1, "client", "/home", 0).data)
                == .mounts([.init(host: "client", path: "/home")]))
        #expect(
            try NFSMountReply(version: 3, procedure: 5, XDR(1, "/home", 1, "10.0.0.0/8", 1, "trusted", 0, 1, "/pub", 0, 0).data)
                == .exports([.init(path: "/home", groups: ["10.0.0.0/8", "trusted"]), .init(path: "/pub", groups: [])]))
    }

    /// The arguments and results of all 22 procedures, from RFC 1813 §3.3.
    private var procedures: [(call: XDR, reply: XDR)] {
        let place = XDR(handle, "notes.txt")
        let new = XDR(1, 0o600, 0, 0, 1, UInt64(0), 1, 2, 77, 0)
        let verifier = [UInt8](repeating: 6, count: 8)
        let (present, sizes) = (XDR(1, attributes), (1...6).map { UInt64($0) * 1000 })
        return [
            (XDR(), XDR()),
            (XDR(handle), XDR(0, attributes)),
            (XDR(handle, new, 1, 300, 3), XDR(0, change)),
            (place, XDR(0, handle, present, 0)),
            (XDR(handle, 0x3F), XDR(0, present, 0x1F)),
            (XDR(handle), XDR(0, present, "target")),
            (XDR(handle, UInt64(4096), 5), XDR(0, present, 5, 1, Data("hello".utf8))),
            (XDR(handle, UInt64(4096), 5, 2, Data("hello".utf8)), XDR(0, change, 5, 2, verifier)),
            (XDR(place, 2, verifier), XDR(0, 1, handle, present, change)),
            (XDR(place, new), XDR(0, 1, handle, present, change)),
            (XDR(place, new, "target"), XDR(0, 0, 0, change)),
            (XDR(place, 3, new, 8, 1), XDR(0, 0, 0, change)),
            (place, XDR(0, change)),
            (place, XDR(0, change)),
            (XDR(place, handle, "new.txt"), XDR(0, change, change)),
            (XDR(handle, place), XDR(0, present, change)),
            (XDR(handle, UInt64(0), verifier, 4096), XDR(0, present, verifier, 1, UInt64(9), ".", UInt64(1), 0, 1)),
            (
                XDR(handle, UInt64(0), verifier, 1024, 8192),
                XDR(0, present, verifier, 1, UInt64(9), "a", UInt64(1), present, 1, handle, 1, UInt64(8), "b", UInt64(2), 0, 0, 0, 1)
            ),
            (XDR(handle), XDR(0, present, sizes[0], sizes[1], sizes[2], sizes[3], sizes[4], sizes[5], 60)),
            (XDR(handle), XDR(0, present, 65536, 65536, 512, 65536, 65536, 512, 4096, UInt64(1) << 40, 0, 1, 0x1B)),
            (XDR(handle), XDR(0, present, 32000, 255, 1, 1, 0, 1)),
            (XDR(handle, UInt64(0), 0), XDR(0, change, verifier)),
        ]
    }

    @Test("All procedures of NFS 3, whole and cut off")
    func version3() throws {
        for (number, bytes) in procedures.enumerated() {
            let procedure = UInt32(number)
            let call = try NFS3.Call(procedure: procedure, bytes.call.data)
            let reply = try NFS3.Reply(procedure: procedure, bytes.reply.data)
            #expect(NFS3.name(procedure: procedure) != nil)
            #expect(number == 0 || call.handle == NFSFileHandle(handle), "\(number)")
            #expect(reply.result != nil)
            if case .other = reply.result { Issue.record("no result of \(number)") }
            truncate(bytes.call.data) { _ = try? NFS3.Call(procedure: procedure, $0) }
            truncate(bytes.reply.data) { _ = try? NFS3.Reply(procedure: procedure, $0) }
            if ![0, 16, 17].contains(number) {
                #expect(throws: DecodingError.self) { try NFS3.Reply(procedure: procedure, bytes.reply.data.prefix(7)) }
            }
            let failed = try NFS3.Reply(procedure: procedure, XDR(70, 0).data)
            #expect(number == 0 || failed.status.name(version: 3) == "NFS3ERR_STALE")
        }
        #expect(NFS3.name(procedure: 22) == nil)
    }

    @Test("What the procedures of NFS 3 say")
    func version3Values() throws {
        func call(_ number: Int) throws -> NFS3.Call { try NFS3.Call(procedure: UInt32(number), procedures[number].call.data) }
        func reply(_ number: Int) throws -> NFS3.Result? {
            try NFS3.Reply(procedure: UInt32(number), procedures[number].reply.data).result
        }
        let file = NFSFileHandle(handle)
        guard case .setAttributes(_, let new, let guardTime) = try call(2), case .attributes(let values) = try reply(1),
            case .changed(let change) = try reply(2), case .entries(_, _, let entries, true, true) = try reply(17)
        else {
            Issue.record("wrong kind")
            return
        }
        #expect((new.mode, new.userID, new.size) == (0o600, nil, 0))
        #expect((new.accessed, new.modified) == (.now, .set(.init(seconds: 77, nanoseconds: 0))))
        #expect(guardTime == .init(seconds: 300, nanoseconds: 3))
        #expect((values.type.description, values.size, values.fileID) == ("file", 5000, 42))
        #expect((change.before?.size, change.after?.size) == (4000, 5000))
        #expect(entries.map(\.name) == ["a", "b"])
        #expect(entries.map(\.handle) == [file, nil])
        #expect(try call(6) == .read(file, offset: 4096, count: 5))
        #expect(try call(7) == .write(file, offset: 4096, count: 5, .file, bytes: Data("hello".utf8)))
        #expect(
            try call(11)
                == .makeNode(
                    .init(directory: file, name: "notes.txt"), .init(rawValue: 3), new.mode.map { _ in new },
                    .init(major: 8, minor: 1)))
        #expect(try call(14).name == "notes.txt")
        guard case .contents(_, 5, true, let bytes) = try reply(6) else {
            Issue.record("no contents")
            return
        }
        #expect(bytes == Data("hello".utf8))
        // A capture that keeps only the start of each packet.
        let cut = procedures[7].call.data.dropLast(6)
        #expect(try NFS3.Call(procedure: 7, cut) == .write(file, offset: 4096, count: 5, .file, bytes: Data("he".utf8)))
    }

    @Test("The names and results of NFS 2")
    func version2() {
        let fixed = [UInt8](repeating: 3, count: 32)
        #expect(NFS2.names(procedure: 4, XDR(fixed, "a.txt").data) == ["a.txt"])
        #expect(NFS2.names(procedure: 11, XDR(fixed, "a.txt", fixed, "b.txt").data) == ["a.txt", "b.txt"])
        #expect(NFS2.names(procedure: 12, XDR(fixed, fixed, "b.txt").data) == ["b.txt"])
        #expect(NFS2.names(procedure: 4, XDR(fixed, 300).data) == [])
        #expect(NFS2.names(procedure: 1, XDR(fixed).data) == [])
        #expect(NFS2.name(procedure: 8) == "WRITE")
        #expect(NFS2.status(procedure: 4, XDR(2).data)?.name(version: 2) == "NFSERR_NOENT")
        #expect(NFS2.status(procedure: 0, Data()) == nil)
    }

    @Test("A list of operations of NFS 4")
    func version4() throws {
        let state = [UInt8](repeating: 1, count: 16)
        let open = XDR(18, 5, 1, 0, UInt64(77), "owner", 1, 0, 1, 2, XDR(0, 1).data, 0, "new.txt")
        let arguments = XDR(
            "open", 1, 8, 53, state, 1, 0, 0, 0, 22, handle, 15, "dir", open, 10, 9, 2, 1, 2, 25, state, UInt64(4096), 100, 38,
            state, UInt64(8192), 2, Data("hello".utf8)
        ).data
        let compound = try NFS4Compound(call: arguments)
        #expect((compound.tag, compound.minorVersion, compound.count, compound.isComplete) == ("open", 1, 8, true))
        #expect(compound.operations.map(\.name) == ["SEQUENCE", "PUTFH", "LOOKUP", "OPEN", "GETFH", "GETATTR", "READ", "WRITE"])
        #expect(compound.operations.flatMap(\.names) == ["dir", "new.txt"])
        #expect(compound.operations[6].offset == 4096)
        #expect(compound.operations[6].count == 100)
        #expect(compound.operations[7].count == 5)
        truncate(arguments) { _ = try? NFS4Compound(call: $0) }

        // The setup of a session has a layout that is not read, and nothing after it is.
        let session = try NFS4Compound(call: XDR("", 1, 2, 42, 1, 2, 3).data)
        #expect(session.operations.map(\.name) == ["EXCHANGE_ID"])
        #expect(!session.isComplete)
        let endless = try NFS4Compound(call: XDR("", 0, 0xFFFF_FFFF, 24, 24).data)
        #expect(endless.operations.count == 2)
        let reply = try NFS4Compound.Reply(XDR(2, "open", 3, 22, 0, 15, 2).data)
        #expect((reply.status.name(version: 4), reply.tag, reply.count) == ("NFS4ERR_NOENT", "open", 3))
        #expect(NFSStatus(rawValue: 10008).name(version: 4) == "NFS4ERR_DELAY")
        #expect(NFSStatus(rawValue: 13).name(version: 4) == "NFS4ERR_ACCESS")
        #expect(NFSStatus(rawValue: 10096).name(version: 4) == "NFS4ERR_XATTR2BIG")
        #expect(NFSStatus(rawValue: 10044).name(version: 4) == "NFS4ERR_OP_ILLEGAL")
        #expect(NFSStatus(rawValue: 10072).name(version: 4) == "NFS4ERR_HASH_ALG_UNSUPP")
        #expect(NFS4Compound.name(operation: 71) == "CLONE")
        #expect(NFS4Compound.name(operation: 10044) == "ILLEGAL")
    }
}
