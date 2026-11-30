# Extending decoding

Add your own protocols and tell the decoder when to use them, without
re-implementing the built-in decoders.

## Overview

A ``DecoderRegistry`` holds three things:

- **Decoders**: which ``LayerDecoder`` handles each ``LayerType``.
- **Link mappings**: which layer type a capture's ``LinkType`` starts with.
- **Routes**: which layer type comes *next*, keyed by EtherType, IP protocol
  number, or UDP/TCP port, plus ordered **payload sniffers** that recognize a
  UDP or TCP payload by its content.

The built-in decoders never hard-code what follows them. Ethernet, 802.1Q,
Linux SLL, LLC/SNAP, GRE, and Geneve route by EtherType; IPv4, IPv6, the IPv6
extension headers, and AH route by IP protocol; UDP and TCP route by port and
sniffer. So adding a route is enough to plug a protocol in anywhere those
headers appear.

``DecoderRegistry/standard`` comes populated with every built-in decoder and
route. It is a value: copy it, customize the copy, and pass the copy to
decoding. `standard` itself never changes.

## Define a layer type and decoder

Give a third-party layer type an id derived from a namespaced identifier, so
it cannot collide with SwiftPacket's built-ins (which use ids below 65 536) or
with other libraries' types:

```swift
extension LayerType {
    static let myProto = LayerType(
        identifier: "com.example.myproto", name: "MyProto", category: .application)
}

struct MyProto: Layer {
    static let layerType = LayerType.myProto
    let version: UInt8
    let body: Data
    var layerContents: Data { body }
    var layerPayload: Data { Data() }
}

struct MyProtoDecoder: LayerDecoder {
    func decode(_ data: Data) throws -> DecodeResult {
        var reader = ByteReader(data)
        let version = try reader.readUInt8()   // throws on short input
        return DecodeResult(layer: MyProto(version: version, body: data), next: .done)
    }
}
```

## Route to it

```swift
var registry = DecoderRegistry.standard
registry.register(.myProto, decoder: MyProtoDecoder())

registry.route(udpPort: 9999, to: .myProto)                         // UDP 9999, either direction
registry.route(tcpPort: 502, matching: .destination, to: .myProto)  // requests to TCP 502
registry.route(etherType: EtherType(rawValue: 0x88B5), to: .myProto)
registry.route(ipProtocol: IPProtocol(rawValue: 253), to: .myProto)

let packet = captured.decoded(using: registry)
let mine = packet.layer(MyProto.self)
```

Both decode drivers honour the routes: ``Packet/decode(_:startingAt:using:layerLimit:)``
(and everything built on it, like ``CapturedPacket/decoded(using:)`` and lazy
decoding) and ``StackDecoder``. Layers without a typed ``DecodedStack`` slot,
such as `MyProto`, land in ``DecodedStack/overflow`` and are found with
``DecodedStack/layer(_:)``.

### Replace or remove a standard route

```swift
registry.route(udpPort: 53, to: .myProto)   // replaces the DNS route in place
registry.removeRoutes(udpPort: 53)          // UDP 53 is now opaque Payload
registry.removeRoute(etherType: .arp)       // ARP frames end in Payload
```

## Precedence

UDP and TCP port routes are ordered lists (``DecoderRegistry/udpPortRoutes``,
``DecoderRegistry/tcpPortRoutes``); the first route whose port matches wins.
``DecoderRegistry/route(udpPort:matching:to:)`` replaces a route with the same
port and match in place, and otherwise inserts the new route *first*, so it
beats the standard ones: a datagram from DNS port 53 to your port 9999 is
yours. To give the standard routes priority, append to the list yourself:

```swift
registry.udpPortRoutes.append(PortRoute(port: 9999, layerType: .myProto))
```

Sniffers (``DecoderRegistry/udpSniffers``, ``DecoderRegistry/tcpSniffers``)
run in list order. A sniffer in the ``PayloadSniffer/Phase/afterPortRoutes``
phase (the default) is consulted only when no port route matched, or when the
matching route targets ``LayerType/payload``. A
``PayloadSniffer/Phase/beforePortRoutes`` sniffer runs first and overrides any
port route.

The standard registry uses exactly these rules: UDP 443 is routed to
`.payload`, so the `"quic"` sniffer (QUIC long headers, port 443 only) and the
`"dtls"` sniffer (DTLS records on any port) decide; TCP has no port routes and
a `"tls"` sniffer that recognizes a TLS record header on any port.

```swift
let magic: [UInt8] = Array("MYP1".utf8)
registry.addUDPSniffer(PayloadSniffer(name: "myproto", layerType: .myProto) { payload, _, _ in
    payload.starts(with: magic)
})
registry.removeUDPSniffer(named: "dtls")
```

## Route from your own decoders

A decoder for a header that carries an EtherType, IP protocol number, or port
pair can reuse the registry's tables instead of naming a fixed next layer:

```swift
return DecodeResult(layer: shim, next: .etherType(shim.etherType, payload))
// also .ipProtocol(_:_:), .udpPorts(source:destination:_:), .tcpPorts(source:destination:_:)
```

These return a ``NextDecode/next(_:_:)`` whose layer type is a routing request
(``LayerType/isRoutingRequest``); the driver resolves it against whatever
registry is decoding. When you call a decoder directly, use
``NextDecode/resolved(using:)`` to see the concrete layer type. The built-in
decoders return routing requests too.

## Performance

The unmodified standard tables are resolved by static switches, exactly as
fast as before routing was configurable. Customizing one table moves only that
table onto the table-driven path: adding a UDP route leaves Ethernet, IP, and
TCP routing untouched, and costs UDP traffic a walk of the port-route list
(about 10 ns per datagram on Apple Silicon with the 24 standard routes).
Registering a decoder for a new layer type keeps ``StackDecoder``'s inline
fast path; only replacing the decoder of one of its inline layer types
(Ethernet, IPv4, TCP, …) turns that off.

## Topics

### Registry

- ``DecoderRegistry``
- ``PortRoute``
- ``PayloadSniffer``

### Decoders

- ``LayerDecoder``
- ``DecodeResult``
- ``NextDecode``
- ``LayerType``
