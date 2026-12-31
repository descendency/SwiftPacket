import Foundation

/// One message of gRPC, which the DATA of an HTTP/2 or HTTP/3 stream carries.
public struct GRPCMessage: Sendable, Equatable {
    /// Whether the message uses the coding that `grpc-encoding` names.
    public let isCompressed: Bool
    /// gRPC-Web also sends its trailers this way.
    public let isTrailers: Bool
    /// Usually a message in protocol buffers.
    public let body: Data
    public var wireLength: Int { body.count + 5 }

    /// Reads one message at the start of the bytes. Returns nil if it is incomplete.
    public static func parse(_ bytes: Data) throws -> GRPCMessage? {
        guard let flags = bytes.first else { return nil }
        guard flags & 0x7E == 0 else {
            throw DecodingError.invalidValue(field: "grpc.flags", value: UInt64(flags))
        }
        guard bytes.count >= 5 else { return nil }
        let length = bytes.dropFirst().prefix(4).reduce(0) { $0 << 8 | Int($1) }
        guard bytes.count - 5 >= length else { return nil }
        return GRPCMessage(
            isCompressed: flags & 1 == 1, isTrailers: flags >> 7 == 1, body: bytes.dropFirst(5).prefix(length))
    }

    private static let statusNames = [
        "OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS",
        "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED",
        "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED",
    ]
    /// The name of a `grpc-status` code, or nil.
    public static func statusName(_ code: Int) -> String? {
        statusNames.indices.contains(code) ? statusNames[code] : nil
    }
}
