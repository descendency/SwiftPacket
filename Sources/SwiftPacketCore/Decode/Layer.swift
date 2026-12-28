import Foundation

/// A decoded protocol layer within a packet.
///
/// Mirrors GoPacket's split between a layer's own bytes (``layerContents``) and
/// the bytes it hands to the next decoder (``layerPayload``).
public protocol Layer: Sendable {
    /// The type of this layer.
    static var layerType: LayerType { get }

    /// The bytes that make up this layer (typically its header).
    var layerContents: Data { get }

    /// The bytes remaining after this layer, handed to the next decoder.
    var layerPayload: Data { get }
}

extension Layer {
    /// The type of this layer, as an instance property.
    public var layerType: LayerType { Self.layerType }
}

/// `layer` as an `L`, if that is what it is.
///
/// The same as `layer as? L`, which takes some ten times as long to find out:
/// it considers every way in which one type can be cast to another. Accessors
/// that look at each layer of a packet spent most of their time there.
@inline(__always)
package func cast<L: Layer>(_ layer: any Layer, to _: L.Type) -> L? {
    cast(layer, of: type(of: layer), to: L.self)
}

/// ``cast(_:to:)`` with the type of `layer`, for trying several types.
@inline(__always)
func cast<L: Layer>(_ layer: any Layer, of type: any Layer.Type, to _: L.Type) -> L? {
    if type == L.self { return layer.unchecked(as: L.self) }
    // A layer that is a class can also be a subclass of `L`.
    return L.self is AnyClass ? layer as? L : nil
}

extension Layer {
    fileprivate func unchecked<L: Layer>(as _: L.Type) -> L { unsafeBitCast(self, to: L.self) }
}

/// Opaque, undecoded bytes. The terminal layer appended when no decoder is
/// registered for the next layer type, or when a protocol's payload is not
/// itself decoded further.
public struct Payload: Layer {
    public static let layerType = LayerType.payload

    /// The undecoded bytes.
    public let bytes: Data

    public init(_ bytes: Data) {
        self.bytes = bytes
    }

    public var layerContents: Data { bytes }
    public var layerPayload: Data { Data() }
}

/// The bytes a decoder could not process, together with a description of why.
///
/// Recorded (rather than thrown) so that a partially decoded packet is still
/// returned in full: earlier layers remain accessible, and the failure is
/// available via ``Packet/decodeFailure``.
///
/// ``failedLayerType`` says which decoder failed, and ``decodingError`` the
/// typed error it threw, so code can react without parsing ``reason``:
///
/// ```swift
/// if packet.failedLayerType == .tcp { malformedTCP += 1 }
/// ```
public struct DecodeFailure: Layer {
    public static let layerType = LayerType.decodeFailure

    /// The bytes that were left undecoded at the point of failure.
    public let unconsumed: Data

    /// The layer type whose decoder threw (the type being decoded from
    /// ``unconsumed``), when known. Both decode drivers (`Packet.decode`, which lazy
    /// decoding shares, and ``StackDecoder``) always set it; it is `nil`
    /// only for a failure built with ``init(unconsumed:reason:failedLayerType:)``
    /// without one.
    public let failedLayerType: LayerType?

    /// The error the decoder threw, when it was a ``DecodingError`` (every
    /// built-in decoder throws only those); `nil` for other errors and for
    /// failures built from a reason string.
    public var decodingError: DecodingError? {
        if case let .decoding(error) = cause { return error }
        return nil
    }

    /// A human-readable description of the decoding error.
    ///
    /// Rendered on first access rather than at decode time: formatting the
    /// error is the most expensive part of handling a malformed packet, and
    /// most consumers never read it.
    public var reason: String {
        switch cause {
        case let .text(text): return text
        case let .decoding(error): return error.description
        }
    }

    private enum Cause: Sendable {
        case text(String)
        case decoding(DecodingError)
    }

    private let cause: Cause

    public init(unconsumed: Data, reason: String, failedLayerType: LayerType? = nil) {
        self.unconsumed = unconsumed
        self.cause = .text(reason)
        self.failedLayerType = failedLayerType
    }

    /// Records `error` without formatting it; ``reason`` renders it on demand
    /// (identically to `String(describing: error)`).
    init(unconsumed: Data, error: any Error, failedLayerType: LayerType) {
        self.unconsumed = unconsumed
        self.failedLayerType = failedLayerType
        if let decoding = error as? DecodingError {
            self.cause = .decoding(decoding)
        } else {
            self.cause = .text(String(describing: error))
        }
    }

    public var layerContents: Data { unconsumed }
    public var layerPayload: Data { Data() }
}

// MARK: - Serialization

extension Payload: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(bytes)
    }
}

extension DecodeFailure: SerializableLayer {
    public func serialize(into buffer: inout SerializeBuffer, context: SerializationContext, options: SerializeOptions) throws {
        buffer.prepend(unconsumed)
    }
}
