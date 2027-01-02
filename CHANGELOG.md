# Changelog

All notable changes to SwiftPacket are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [0.12.0] — 2027-01-02

- `TelnetReader` separates the text of Telnet from its commands, and `TelnetValues` reads
  the options. `RloginRequest` and `RemoteShellRequest` read the start of rlogin and rsh.
- `RPCMessage` reads the calls and replies of ONC RPC (RFC 5531). `PortMapperCall` and
  `PortMapperReply` read versions 2 to 4 of the port mapper, `NFSMountCall` and
  `NFSMountReply` versions 1 to 3 of MOUNT, and `NFS3` every procedure of NFS version 3.
  `NFS2` and `NFS4Compound` read the names of files and the results of the other versions.
- UDP port 137, the name service of NetBIOS, is decoded as `DNS`. `NetBIOSName` and
  `NetBIOSRecord` read its names and answers, `NetBIOSDatagram`, `MailslotMessage` and
  `BrowserMessage` port 138, and `NetBIOSSessionMessage` port 139.
- `IdentRequest`, `IdentReply` and `FingerRequest` read Ident (RFC 1413) and Finger
  (RFC 1288), and `NCPMessage` the frames of NetWare servers over TCP.
- `BitTorrentHandshake` and `BitTorrentMessage` read what peers of BitTorrent send,
  `BitTorrentAnnounce` and `BitTorrentTrackerReply` the requests to a tracker over HTTP,
  `BitTorrentDHTMessage` the distributed hash table, and `Bencode` their encoding.
- `GnutellaHandshake` and `GnutellaMessage` read Gnutella 0.4 and 0.6.
- `RDPFramer` reads the messages of Remote Desktop connections: request and confirm with the
  protection that both sides choose, and the settings of client and server with name, build,
  keyboard, screen, channels, encryption and certificates. `RDPClientInfo` has the user, and never
  the password.
- `CredSSPMessage` reads the login with CredSSP that comes inside TLS.
- `RDPEUDPHandshake` recognizes RDP over UDP by the datagrams that open it.
- MQTT 3.1, 3.1.1 and 5: `MQTTHeader` and `MQTTPacket` read every control packet with its
  properties. The header alone is enough to skip a long message.
- RFB, the protocol of VNC: `RFBVersion`, `RFBSecurityType`, `RFBAppleChallenge` and `RFBServerInit`.
- IRC: `IRCMessage` reads a line, with the tags of IRCv3, and `IRCDirectOffer` the offer of a file or a
  talk over DCC.
- XMPP: `XMPPToken` reads the XML of a stream tag by tag.
- `OCSPRequest` and `OCSPResponse` read questions and answers about revoked certificates
  (RFC 6960), from HTTP with `POST` or `GET`, or stapled to a TLS handshake.
  `TLSCertificateStatus.response` has the stapled answer, and `der` its bytes.
- `PortableExecutable` reads the headers of a Windows program from the first bytes of a file:
  machine, compile time, subsystem, protections, tables and sections.
- `SNMPMessage.parse` reads SNMP 1, 2c and 3: community or user, kind of message, error, bindings and traps.
- RADIUS is also decoded on the older ports 1645 and 1646. `RADIUSAttribute.name` and `contents` say what an
  attribute is, and the codes of RFC 5176 have names.
- `DNP3Frame`, `DNP3Reassembler` and `DNP3Message` read DNP3 (IEEE 1815): frames with their checksums,
  messages of several frames, function codes, internal indications and object headers. Values are read
  for relay commands, analog outputs, times, files and texts. Other points are returned as bytes.

## [0.11.1] — 2027-01-02

- ERSPAN Type I is decoded: GRE with the type `0x88BE` and no sequence number has the
  mirrored frame next. It was read as Type II, which ate the first 8 bytes.

## [0.11.0] — 2027-01-01

- `TLSRecordDecryptor` and `TLSSessionDecryptor` open SSL 3.0, TLS 1.0 and TLS 1.1,
  and the suites of TLS 1.2 with AES-CBC, AES-CCM, Triple DES, DES and RC4, also with
  encrypt-then-MAC (RFC 7366).
- `TLSCipherSuite.name(for:)` knows every suite of the IANA registry.
- AES-CBC decrypts many times faster, which also helps SSH.
- `KerberosSecurityContext` opens the messages that a Kerberos login seals, such as
  those of LDAP, with the key of the service. `KerberosKeytab` reads a keytab file, and
  `KerberosKey` decrypts with AES (RFC 3962 and RFC 8009) and RC4 (RFC 4757).
- `NTLMSecurityContext` opens the messages that an NTLM version 2 login seals, with the
  password hash of the user.
- `MIMEText.Base64Decoder` reads base64 that arrives in pieces.
- `SFlow.samples()` reads the samples of sFlow 5: packets with what the switch knows about
  their path, counters of interfaces, VLANs and processors, and discarded packets.
- Captures with the link types IPv4 (228), IPv6 (229), PPP (9 and 50), FDDI (10) and
  NFLOG (239) are decoded. They were shown as payload. New layers are `FDDI`, `NFLog`,
  `VNTag` (Cisco) and `PBB` (802.1ah), and `IPDefragmenter` finds fragments in all of them.
- QUIC is recognized on every UDP port by the form of its first packets, not only on 443.

## [0.10.2] — 2027-01-01

- Decrypt TLS 1.2 with every cipher suite that uses AES-GCM or
  ChaCha20-Poly1305. Suites with a pre-shared key, among others, were missing.
- Read the requests that a QUIC client repeats after the server refused its
  early data.
- `GSSWrapToken.signedMessage` gives the message of a token that is signed but
  not sealed, such as LDAP with signing.
- `SMB2Connection` follows the steps of a login only in the messages that hold
  them, which makes other traffic faster.
- `MonitorRoute` and `ParallelPipeline` send all packets of DHCP to one worker.
  Its clients have no address at first, so the two directions of an exchange
  could reach different workers.
- NetFlow 5 records have their times, type of service, AS numbers and prefix
  lengths, and the message has its engine and sampling. `NetFlowSession` counts
  what is missing between messages of NetFlow 5 too, and tells how many
  templates it holds.
- `SSHConnection.hostKey` is there even if the rest of the server's reply is cut.

## [0.10.1] — 2026-12-31

- `QUICConnection` decrypts about 45% more per second. `SSHConnection` and
  `TLSSessionDecryptor` gain up to 18% and 10%, and short SMB connections with
  signing or encryption about 19%.
- `ParallelPipeline` reads large classic captures faster, because it asks for
  the next packet header early. Office traffic with eight workers runs 10%
  faster.

## [0.10.0] — 2026-12-31

- `ParallelPipeline` chooses a worker for packets with one or two VLAN tags,
  ARP, ICMP and ordinary UDP without decoding them on the reading thread. A
  capture of VLAN traffic runs about 50% faster with eight workers.
- `ParallelPipeline.Configuration.inFlight` now defaults to twice the number of
  workers, at least 4 and at most 64, so that one busy flow does not leave other
  workers idle. Batches can wait longer and hold more memory: set it to 4 for
  the earlier behavior.
- Read SIP messages in less than half the time, and in about a quarter of the
  time in TCP streams. Read large mail messages in `SMTPConnection` and
  `POP3Connection` about ten times as fast.
- `packet-bench` measures its actors away from the main actor, which had added
  up to 9 microseconds to each call.

## [0.9.0] — 2026-12-31

- Decode CoAP on UDP port 5683: message type, code, token, every registered
  option with its typed value, block-wise transfer and content format.
- Decode Kerberos datagrams on UDP port 88 into a `Kerberos` layer.
- Add `TACACSPlusPacket`, which frames TACACS+ over TCP and reads
  authentication, authorization and accounting bodies with the shared secret.
- `SIP.header(_:)` finds a header by its full name when the message uses the
  one-letter form, and `SIP.values(of:)` returns every value.
- Add `SIPFramer` and `SyslogTCPFramer` for SIP and syslog in TCP streams.
- Read what BGP messages hold: capabilities, path attributes, communities,
  routes of all common families, EVPN routes, flow specifications,
  notifications and route refreshes. Accept messages of up to 65535 bytes.
- Read the bodies of all public Modbus functions, with diagnostics, exceptions
  and device identification.
- Add `MySQLSession` and `PostgreSQLSession`, which follow a connection and give
  each packet its meaning: logins, commands, columns, rows, statuses, errors,
  copies, replication, and compressed MySQL packets.
- Add `TLSSessionDecryptor`, which opens all records of a TLS 1.2 or 1.3
  connection with the secrets of a key log, and `TLSRecord.parse(_:)`.
- NTP: name kiss codes and reference clocks, read extension fields and
  authenticators, check MD5, SHA-1 and AES-CMAC codes, open the encrypted fields
  of Network Time Security, and read control variables and lists of hosts.
- DHCPv4: `DHCPOption.content` gives typed values for all common options, relay
  agent facts and vendor options. Name the messages of lease queries. Add
  `bootServerName` and `bootFile`.
- Add `Syslog.contents` with the header, the structured data and the text of
  both forms, and CEF, LEEF, JSON, Cisco and name-value bodies.
- DNS: `DNSResourceRecord.content` gives the meaning of 40 record types, and
  `DNSOPTInfo.options` those of EDNS options. Add `authenticData`,
  `checkingDisabled`, `opcodeName` and more names of types and codes.
- Add `LDAPMessage.body` with every field of all operations, `controls`, filters
  in the form of RFC 4515, and messages under the protection of a SASL login.
- Add `KerberosMessage.contents` with names, options, addresses, tickets, errors
  and preauthentication data, and `KerberosMessage.parse(token:)`.
- Add `SMB2Message.contents` with every field of all SMB 2 and 3 messages,
  `SMB2Message.parseAll(_:)` for chained ones, and parsers for file information,
  directory lists, changes, security descriptors, control requests, DFS
  referrals and remote procedure calls (`DCERPCMessage`).
- Add `SMB2Connection`, which opens encrypted SMB 3 messages and checks
  signatures with a session key, and `SPNEGOToken`.
- Add `TLSHandshakeReader`, which reads every handshake message of SSL 3 to
  TLS 1.3 with typed extensions, and AES-CCM for TLS 1.3 records.
- Add `HTTP2Connection`, which follows both sides with header compression and
  flow control, `HTTP2Frame.contents()` for every frame type, and
  `HPACKDecoder.decodeBlock`, which keeps how each field was written.
- Add `QUICConnection`, which opens the packets of QUIC versions 1 and 2 with
  the secrets of a key log, across key updates and retries. Read all frames,
  streams in order, and more transport parameters.
- Add `HTTP3Connection` and `QPACKDecoder` for the streams, frames and dynamic
  tables of HTTP/3, and `HTTP3Datagram`.
- Add `SSHConnection`, which opens SSH packets with the secrets of a key log,
  `SSHMessage` for all messages, `SFTPPacket` and `SCPMessage`.
- Add `GRPCMessage` and `WebSocketFrame`.
- Add `SMTPConnection`, `POP3Connection`, `IMAPConnection`, `HTTPConnection` and
  `FTPConnection`, which follow both sides and pair commands with replies, with
  SASL logins and the change to TLS.
- Add `MIMEEntity` with parts, encodings and addresses, `DKIMSignature`, which
  checks the body hash but not the signature, and `PGPArmor`.
- Add typed IMAP data: `IMAPFetch`, `IMAPEnvelope` and `IMAPBodyStructure`.
- SIP: read addresses, routes, credentials, events, presence, tones and session
  descriptions (`SessionDescription`).
- HTTP: read cookies, ranges, preferences, credentials, forms and server-sent
  events, and expand gzip and deflate bodies.
- Add `NetFlowSession`, which keeps the templates of NetFlow 9 and IPFIX and
  reads their records with the names and types of IANA's registry.
- **Breaking:** `RESPValue.null` is now `.null(_:)` with the form it was written
  in. `RESPValue` also has cases for the rest of RESP3, so a `switch` over it
  needs them.
- Decode IPFIX on its registered UDP port 4739. It was read only on port 2055.
- `SwiftPacket.version` said 0.7.0 in release 0.8.0.
- NetFlow 9: `observationDomainID` now gives the source ID. It was nil.
- `TLSSessionDecryptor` returns nil for a record that it cannot open. It gave
  the sealed bytes as if they were clear.
- Add `Inflate` for DEFLATE, zlib and gzip data, and `JSONValue`.

## [0.8.0] — 2026-12-31

- Serialize decoded TLS, DTLS, QUIC, SIP, NetFlow, sFlow and Linux SLL2 layers
  by replaying their captured bytes.
- Keep bytes after the last complete TLS or DTLS record as a `Payload` layer
  so a packet can be rebuilt without loss.
- Stop reading the HTTP/2 connection preface as an HTTP/1 request.
- Make `LayerType.allBuiltIn` public.
- Decode NTP control and private messages into `NTP.control` and
  `NTP.privateMessage`. They were read as time messages, so short ones failed
  and long ones had meaningless times.
- Decode a SIP keep-alive of line breaks as a `Payload`, and skip line breaks
  before a SIP message. Both were reported as malformed.
- Name the cipher suites `TLS_RSA_WITH_RC4_128_SHA`,
  `TLS_RSA_WITH_3DES_EDE_CBC_SHA` and `TLS_PSK_WITH_AES_128_GCM_SHA256`.

## [0.7.0] — 2026-12-29

- Expose the symmetric, fragment-aware MonitorRoute hash for captured packets
  and resumable HTTPFramer head parsing for incremental consumers.
- Share HTTPChunkFramer.parseSizeLine between whole-chunk and streaming
  parsers. Reject leading whitespace and missing chunk sizes consistently.
- Ignore TCP FINs behind delivered bytes and keep the earliest pending FIN,
  including across sequence wraparound.

## [0.6.0] — 2026-12-29

SwiftPacket now supports parallel packet analysis with ordered event delivery.
Use the `SwiftPacket` product for the new pipeline, archive and profiler APIs.
Existing serial readers and reassembly engines remain available.

### Added

- `ParallelPipeline` provides bounded, flow-affine workers, ordered stream events, per-run flow counts and optional capture output.
- `ContinuousArchive` rotates classic PCAP segments across destinations and reports storage timings. Write-ahead, vectored writes, preallocation and macOS uncached output are opt-in.
- `QueueProfiler` records batch transitions for offline analysis. See [Parallel monitoring](Docs/ParallelPipeline.md) for examples and benchmark commands.
- Application selection on `DecoderRegistry` allows callers to limit application decoding.

### Performance

- Reduce copying and allocations in packet decoding, TLS, SSH and stream processing. Reuse decoded fields for checksums and flow tracking.
- Batch compatible classic PCAP records and support native libpcap dispatch in the parallel pipeline.

### Fixed

- On macOS, classify generic libpcap activation failures accompanied by `EPERM` or `EACCES` as permission denials while retaining the libpcap status and message.

## [0.5.6] — 2026-12-27

`DecodedStack` keeps its layers behind one reference. A pipeline that decodes, checks, tracks and reassembles packets takes 16–27% less time. No API changes.

### Performance

- Capturing a `DecodedStack` in a closure, storing it or passing it on takes one reference count. It used to copy more than a kilobyte, with a reference count for every buffer in it, each time a field was read from a captured stack.
- Copies share their storage until one is changed. Decoding into a stack that has been copied takes new storage.
- TCP tracking reads the fields it needs in one call: 15% less time per segment for `TCPReassembler`, 30% for `TCPConnectionAssembler`.
- Slower: making a new `DecodedStack` for each packet costs about 30 ns more, so keep reusing one. `isNetworkChecksumValid` and `isTransportChecksumValid` cost 10 to 17 ns more on a stack that no closure has captured.

## [0.5.5] — 2026-12-27

Fixes over 30 bugs in application protocols, 802.11 and Linux capture. HPACK, HTTP heads and SSH key exchanges are parsed 1.5 to 6 times faster.

### Fixed

Application protocols:

- HTTP/2: the HPACK table counted the size of names and values that are not UTF-8 wrongly, and so lost track of the sender's table.
- DNS: names inside a record are written out when a message is serialized; they were copied with pointers into the old message. Names of 256 bytes are rejected.
- DHCPv4: options continued in the `file` and `sname` fields are read, options split into several parts are joined, and options over 255 bytes are split when serialized.
- IPFIX headers were read with the layout of NetFlow v9.
- SMB2 async messages had their async ID read as process and tree ID.
- MySQL handshake responses with over 250 bytes of authentication data were misread.
- PostgreSQL `Execute` messages were taken for error responses.
- SIP: bodies that are not text, folded headers and `Content-Length` are handled.
- FTP passive replies without parentheses are read, and numbers out of range rejected.
- IMAP continuation lines keep their text, and syslog priorities over 191 are rejected.
- `MIMESniffer` took Java classes for Mach-O programs, and HEIC, HEIF and AVIF images for video.

Wireless and routing:

- 802.11 frames with an HT Control field, A-MSDUs, later fragments, padded headers and frame check sequences were decoded in the wrong place.
- 802.11 Trigger, Block Ack request and NDP Announcement frames have their transmitter address.
- OSPF keeps the authentication digest after a packet, and VRRP reads more than 64 addresses.

Capture:

- `statistics()`, `send(_:)`, `setFilter(_:)` and similar calls on a live capture waited until the next packet arrived, if another task was reading.
- Linux `AFPacketCapture`: filters with `vlan` never matched; packets received before a filter was installed were delivered anyway; `snapshotLength` was ignored without a filter; packets on `lo` arrived twice; `sit`, `ipip` and raw IP devices were labelled Ethernet; and a read kept a processor busy after the interface went down, where it now throws.
- Linux `AFPacketCapture` without a ring lost VLAN tags, and the original length of packets that were cut. Closing a capture from inside a borrowed read crashed.

### Added

- `CaptureFileWriter.write(_:)` takes a `BorrowedPacketView`, which saves two allocations and a copy per packet.
- `messageLength` and `observationDomainID` for IPFIX, `asyncID` for SMB2, and `Radiotap.headerLength`.

### Performance

- HPACK decodes Huffman strings through a table and takes about 65% less time.
- SSH key exchange messages take 83% less, HTTP message heads 30% less.
- `AFPacketCapture` ends a read at once when it is closed or cancelled.

## [0.5.4] — 2026-12-27

Fixes 25 bugs in tunnels, checksums, serialization and the link and network protocols. Fingerprints, flow tables and serialization take about half the time.

### Fixed

- `Packet.connectionKey` and `communityID` mixed the addresses of a tunnel with the ports inside it. Both now describe the header around the transport, and so do the streams that `TCPReassembler` and the stream assemblers make from a `Packet`. `networkFlow` is always the outermost header.
- `isTransportChecksumValid` was `false` for packets with an IPv6 routing header and for IPv4 fragments. It now uses the final destination, and is `nil` for fragments. `DecodedStack` checks ICMPv4 inside IPv6.
- Serializing more data than a header field can describe wrote a wrong length. It now throws the new `SerializationError.valueTooLarge`. `AH` does too.
- 802.3 frames: padding was decoded as LLC data, and the length was not updated when serializing.
- `PFLog` read the direction from the wrong place in newer headers, and did not skip the padding after the header.
- IPv6 packets with a fragment header that are not fragmented are decoded on. Bytes after "no next header" are kept as payload.
- GTPv1 looked for extension headers when the flag for them was not set.
- L2TPv3 was decoded as if it were L2TPv2. It is now an error.
- ERSPAN type III decoded packets without an Ethernet header as Ethernet.
- Serializing a decoded `GRE` header kept its old checksum, and `RUDP` ignored whether its checksum covers the data.
- SCTP SACK chunks with over 1,024 entries and MLDv2 messages with over 512 were cut short.
- LLDP text identifiers of six characters were shown as MAC addresses.
- `ICMPv4.quotedFlow` took the payload of later fragments for ports.

### Changed

- IPv4-mapped IPv6 addresses are written as `::ffff:192.0.2.1`.

### Performance

- JA3, JA4, JA4X, JA4H and HASSH take 54–78% less time, Community ID about half, and `X509Certificate.sha256Fingerprint` 20% less.
- `ConnectionKey` is a flat value: updating a flow table takes half the time for IPv4 and a third less for IPv6.
- Serializing Ethernet, IP, TCP and UDP writes the headers in place, in 63% less time. `Packet.serializedData()` takes about 40% less.
- `Packet.connectionKey` takes a third less time and checking the checksums of a `Packet` 60% less. Looking for a layer by its type no longer goes through a dynamic cast.
- `SCTP.isChecksumValid` takes 70% less time.
- `stage-bench` has new stages for the accessors of `Packet`.

## [0.5.3] — 2026-12-27

Fixes 20 bugs in TLS, DTLS, QUIC and certificates and in their fingerprints, and parses certificates nine times faster.

### Fixed

- Absurd version numbers in certificates, Kerberos and LDAP messages crashed. So did serializing an `AH` with an integrity check value longer than 1,020 bytes.
- `DTLSDecoder` reserved as much memory as a handshake message claimed to need. It now keeps only what has arrived.
- JA4 and JA4S use the first and last byte of the ALPN value, also when it is not UTF-8.
- JA4 left GREASE values among the signature algorithms, and said that there was no server name when the extension was there but empty.
- JA4T and JA4TS left out the End of Option List and the padding after it.
- `TLSClientHello.versionName` named the lowest version that a DTLS client offers, not the highest.
- `TLS.isTruncated` was `true` for complete handshakes followed by encrypted messages, and `DTLS.isTruncated` for datagrams that also hold DTLS 1.3 encrypted records.
- `TLS.consumedBytes` and `layerContents` counted the start of a record that was cut off in its header.
- X.509 name attributes of uncommon string types were dropped. Values that are not text are now given as `#` and hexadecimal DER, and JA4X includes them.
- X.509 object identifiers with parts up to 128 bits long, such as `2.25.…`, are read.
- `X509Certificate.publicKeyBits` rounded the size of RSA keys up to whole bytes.
- X.509 dates before October 1582 were off by several days.
- QUIC Version Negotiation packets with connection IDs longer than 20 bytes were rejected.

### Changed

- JA4 and JA4S of DTLS write the version as `d1`, `d2` or `d3`, as the specification says. Stored fingerprints of DTLS traffic change: what was `d13…` is now `dd3…`.

### Performance

- Parsing a certificate takes 1.5 µs instead of 13.4 µs and 16 memory allocations instead of 163. A TLS 1.2 server handshake in a stream takes 76% less time, JA4X 70% less.
- A QUIC Initial takes 42% less time, a DNS response 36% less and a DNS query 11% less.
- `stage-bench` now times TLS 1.2 certificates in a stream. Its server flight selected TLS 1.3, so they were never read.

## [0.5.2] — 2026-12-27

Fixes more than 30 bugs in TCP, HTTP, TLS, SSH and IP fragment reassembly, and makes following streams faster.

### Fixed

TCP:

- `overlapPolicy: .firstWins`: a later segment could overwrite bytes that had arrived earlier.
- A capture that starts on a keep-alive probe held back the stream, then reported a gap of one byte that did not exist.
- Bytes missing right before a FIN were not reported. The end of the stream now has their number as its `gapLength`, also when the segment with the FIN was itself cut off by the snapshot length.
- A half-closed connection started again as a new one after the stream timeout, although the other side was still sending.
- A segment that repeats the end of a reset stream before going on delivered the old bytes twice.
- Data past a FIN could leave streams behind that were never removed, beyond `maximumStreams`.
- `TCPConnectionAssembler.flush` kept a connection seen in one direction only, such as an unanswered SYN, for a second timeout, and never said that it had closed.

HTTP:

- The answer to `CONNECT` counted as having a body, made of the bytes in the tunnel.
- A `HEAD` request was remembered across connections, so that the first response on a new connection using the same ports lost its body.
- `Transfer-Encoding` over two lines was misread. A response whose last coding is not `chunked` now runs until the connection closes, and one that has a `Content-Length` as well no longer goes by it.
- `Content-Length: 5, 5` was read as no body, and `contentLength` returned negative numbers.
- `bodyFraming` gave responses with status 1xx, 204 and 304 a body if they had a `Content-Length`.
- Names of headers with letters of other scripts could match: `Tranſfer-Encoding` counted as `Transfer-Encoding`.
- An empty line before a request or response lost the rest of the stream.
- A chunk-size line longer than 256 bytes was accepted or not depending on how it was split into segments. The limit is now 4,096 bytes.
- A body that runs until the connection closes was not reported if bytes were missing. It now is, with `bodyTruncated` set.
- A start line with non-ASCII characters that was not complete yet was taken for something other than HTTP.
- A chunk trailer limit of `.max` crashed.
- `HTTPStreamAssembler.close` returned streams in random order.

TLS and SSH:

- After a HelloRetryRequest the real ServerHello was never reported.
- SSH packets that may come at any time, such as `SSH_MSG_IGNORE`, hid a KEXINIT after them.
- SSH banners after lines of UTF-8 text, or after a long line, were missed.
- HTTP, TLS and SSH streams were given up when they paused for longer than the timeout, although ACKs or keep-alives showed that the connection was alive.

IP fragments:

- An IPv6 fragment that is a whole packet was mixed with the fragments of another one.
- IPv6 fragments that name different next headers never completed.
- IPv6 extension headers before the fragment header were missing from the result.
- Fragments inside an IPv6 tunnel were rebuilt with the addresses of the tunnel.
- `mayBeFragment` said no for tunnels, so `CapturedPacket` input missed fragments that `Packet` input found.
- IPv6 fragments with an impossible length were accepted, and a last fragment cut off by the snapshot length produced a datagram that was too short.
- A datagram reassembled from a `DecodedStack` had the current time, not that of the fragment that completed it.

### Changed

- `DefragmentationResult.passThrough` no longer claims to cover packets with Don't Fragment set. As before, they are reassembled.

### Performance

- `StreamAssembler`, `HTTPStreamAssembler`, `TLSStreamAssembler` and `SSHStreamAssembler` find the state of a stream without a second lookup, and no longer copy the start of streams that are not theirs. A segment of an HTTP response takes 27% less time, TLS bulk data 41% less, and a protocol that is none of the three 66% less.
- `TCPConnectionAssembler` with 4,096 flows takes 30% less time per segment.
- `IPDefragmenter` takes 28% less time per fragment, and 57% less for a packet that is not one.

## [0.5.1] — 2026-12-27

Makes TCP reassembly three to five times faster and fixes 12 bugs in capture file reading and writing.

### Fixed

- `CaptureFileReader`: after a cut-off or damaged record, `packets()`, `packetBatches` and repeated `forEachBorrowedPacket` calls went on reading from the middle of it and returned packets that were never captured. The file now ends there.
- `CaptureFileReader`: reading pcapng metadata (such as `interfaceDescriptions`) inside a borrowed read could deadlock with another thread asking for it at the same moment.
- pcapng: `if_tsoffset` was ignored, so an interface that uses it had all its times off by that offset.
- `packetBatches(maxCount:)` crashed for very large values such as `.max`.
- `CaptureFileReader.linkType` said Ethernet when any other block came before the first interface block.
- pcapng: packets in the obsolete Packet Block, which old files have, were skipped without notice.
- `PcapFileReader`: times after January 2038 in classic pcap files came out before 1970.
- `PcapFileReader.close()` waited forever while a read was waiting on a pipe. It now returns within half a second.
- `CaptureFileWriter`: more than 64 KB of names for one address, or an interface name that long, corrupted the block. Names now go into as many records as they need. A comment that is too long is cut between characters, not inside one.
- `LinkType`: on Apple platforms PFSYNC files got a different link type from each reader, and `CaptureFileWriter` wrote the wrong number for them.
- `CaptureStatistics.dropRate` counted dropped packets twice, so half of all packets dropped was reported as a third.
- The documentation said an iterator ends at once after `close()`. It first delivers what it had read ahead, at most 63 packets.

### Added

- `stage-bench` times every stage of the pipeline on its own, then the whole pipeline built up one stage at a time over a realistic mix of traffic.

### Performance

Measured on one Mac (M4 Pro), release build, 0.5.0 → 0.5.1:

- TCP reassembly looks each stream up once per segment instead of three times and changes it in place: 239 → 83 ns per segment in order, 384 → 74 ns with 4,096 flows. `TCPConnectionAssembler` with 4,096 flows: 965 → 236 ns.
- `Flow` and `ConnectionKey` hash their addresses and ports as whole words, so updating a flow table takes about 30% less time.
- `IPDefragmenter` no longer allocates to look a fragment up: 496 → 422 ns per fragment.
- Reading, decoding and recovering HTTP, TLS and SSH from mixed traffic: 2,240 → 1,820 ns per packet.

## [0.5.0] — 2026-12-27

Makes `Packet.decode` faster, especially on several threads, and adds `StreamAssembler`, which recovers HTTP, TLS and SSH from one pass over the TCP streams. Existing APIs are unchanged.

### Added

- `StreamAssembler` (and its synchronous `StreamAssembler.Engine`) recovers HTTP, TLS and SSH, or any of them, over one shared TCP reassembly. It gives the same events as `HTTPStreamAssembler`, `TLSStreamAssembler` and `SSHStreamAssembler`, which each reassemble TCP for themselves.
- `packet-bench` prints decode rates by number of threads, and compares separate stream assemblers with a shared one.

### Performance

Measured on one Mac (M4 Pro), release build, 0.4.2 → 0.5.0:

- **`Packet.decode` now gets faster with more threads.** It got slower: 1.5 → 0.9 million packets/s from 1 to 8 threads. It now goes from 2.4 to 6 or more. Every packet updated counters shared by all threads, both when copying `DecoderRegistry.standard` and when storing each layer. `DecoderRegistry.standard` no longer holds any reference; a customized registry holds one.
- `Packet.decode` on one thread: TCP ACK 570 → 360 ns (10 → 4 allocations), DNS response 1,050 → 790 ns (16 → 8), TLS ClientHello 1,750 → 1,370 ns (27 → 19). `StackDecoder` makes two fewer allocations for each layer it puts in `overflow`.
- Reading, decoding and recovering HTTP and TLS: 1,540 → 1,250 ns per packet with one `StreamAssembler.Engine` instead of two engines; with SSH as well, 2,280 → 1,450 ns.

## [0.4.3] — 2026-12-27

Speeds up TLS, HTTP and SSH fingerprints. No API or output changes.

### Performance

- JA3, JA4, JA4S, JA4X, JA4H and HASSH write their hex digits directly instead of calling `String(format:)` for every byte or value. So do certificate fingerprints, SSH host key fingerprints and QUIC connection IDs. In SwiftFlow's engine on one Mac (M4 Pro, release build), together with a SwiftFlow expiry fix, TLS traffic went from 9,530 to 2,300 ns per packet.

## [0.4.2] — 2026-12-27

Fixes a crash in 0.4.1 when a read is cancelled while a live capture closes, fixes two `AF_PACKET` bugs, and speeds up file writing, reassembly and several parsers. The two notes under *Changed* describe behaviour changes; the first affects anyone who reads a capture file while it is being written.

### Fixed

- `LiveCapture`: cancelling a read at the moment the capture was being closed could end the process with `SIGPIPE`, or write one stray byte into an unrelated file or socket that had just been given the same descriptor.
- `AFPacketCapture`: when the memory-mapped ring could be created but not mapped, the plain-socket fallback received no packets. It now starts over with a clean socket.
- `AFPacketCapture`: filters are compiled for the interface's own link type. On interfaces without Ethernet framing (TUN, 802.11 monitor mode) they looked at the wrong offsets, so they matched the wrong packets.

### Changed

- **`CaptureFileWriter` buffers.** Up to 64 KiB of recent packets wait in memory instead of each being written at once. They reach the file on `flush()`, `close()`, or when the writer is released, so call `flush()` if another process follows the file or yours may be killed. An I/O error can be reported by a later `write` than the one whose packet it affects; `flush()` reports it and `close()` does not. After an error, writing can be retried without damaging the file.
- `QUICDecoder` no longer tries to decrypt an Initial packet that cannot carry a client's own keys: one with a destination connection ID shorter than 8 bytes (RFC 9000 §7.2) and no token. These are normally a server's replies, and never decrypted. `decryptServerInitial` is unaffected.

### Performance

Measured on one Mac, release build, before → after:

- `CaptureFileWriter.write`, 200-byte packet: 1.8 → 0.07 µs (pcap), 2.0 → 0.09 µs (pcapng); `encode` is 8–9 times faster.
- `HTTPFramer.parse`, 13 headers: 12.3 → 0.9 µs. A head arriving in many small segments is no longer searched from its start each time (6.7 KB one byte at a time: 75 → 4 ms).
- `TCPReassembler` with `.lastWins`, 20,000 segments out of order: 1,114 → 54 ms, the same as `.firstWins`.
- `IPDefragmenter`, 64 KB datagram: 242 → 21 µs.
- DNS response with 4 records: 1.7 → 0.8 µs. TLS ClientHello: 1.4 → 1.0 µs.
- QUIC Initial that does not decrypt: 10.6 → 8.6 µs, or 0.1 µs when it is skipped as above.

## [0.4.1] — 2026-12-27

A bug-fix release. It restores packets that 0.4.0 could lose, and fixes capture-file fields and TCP stream lifecycle handling. The two notes under *Changed* describe small behaviour changes.

### Fixed

Capture sources:

- **Truncated savefiles lost packets (0.4.0 regression).** `PcapFileReader.packets()` and `packetBatches` dropped up to 64 whole packets read just before the error when a savefile was cut off mid-packet. They are now delivered first, and the error is thrown by the next read.
- **Leaving a loop early lost packets (0.4.0 regression).** `break`ing out of `for try await … in source.packets()` and reading again skipped up to 63 packets the iterator had read ahead. They now go back to the source, for every built-in source and read path. A filter set in between applies to them.

Capture files:

- `CaptureFileReader` and `CaptureFile` read raw-IP files as `LinkType(101)` instead of `.raw`, so their packets did not decode. Link types whose number in a file differs from the `DLT_*` value (raw IP, ATM RFC 1483, BSD/OS SLIP and PPP, ATM CLIP) are now translated in both directions, as libpcap does.
- Frame-check-sequence bits in a classic pcap header's link-type field are no longer read as part of the link type.
- A pcapng Simple Packet Block is limited to its interface's snap length; padding was returned as packet data.
- `CaptureFileWriter` writes a packet's own `CaptureInfo.comment` and `direction` to pcapng. They were dropped, so a read/write round trip lost them. A `comment:` argument still takes precedence, and comments too long for the format are cut instead of corrupting the file.

Reassembly:

- **Port reuse**: a SYN with a new initial sequence number on a stream still being tracked now ends that stream and starts another. The new connection's data was dropped or held as out of order.
- **After a close**: the final ACK of a normal close no longer creates a leftover stream and connection (which later reported a second end), and a retransmitted final segment is no longer delivered twice. Ended streams are remembered for `streamTimeout`, up to `maximumStreams` of them.
- **Resets** in `TCPConnectionAssembler` deliver what the other direction had buffered before reporting the close, instead of leaving that direction behind until it timed out.
- **Stream cap**: `HTTPStreamAssembler`, `TLSStreamAssembler` and `SSHStreamAssembler` now stay within `maximumStreams`. They kept state for every stream the cap had evicted, and joined a resumed stream to its old bytes with the gap unreported. An HTTP body being read until close when its stream is evicted is reported with `bodyTruncated`.
- **HEAD**: `HTTPStreamAssembler` matches responses to requests, so a response to `HEAD` that declares a `Content-Length` no longer swallows the responses after it.
- **Bogus timestamps**: one far-future timestamp no longer disables idle eviction for the rest of the capture. After 16 times in a row that are more than the timeout behind it, an engine's clock moves back to them.

### Changed

- Files written with `CaptureFileWriter` for `.raw` carry link type 101 (`LINKTYPE_RAW`) instead of 12, matching libpcap and `PcapFileWriter`. Both numbers are read as `.raw`.
- After a reset, late segments that only repeat or precede what was already delivered are ignored in both directions. Data past that point is still delivered.

## [0.4.0] — 2026-11-29

The library is split into a C-free core plus capture and reassembly modules; decode routing becomes configurable; capture times become exact integer nanoseconds that reassembly runs on; every capture source shares one `PacketSource` API with typed errors; and a round-trip suite now holds every serializer to its decoder.

### Migrating from 0.3

- **`import SwiftPacket` keeps working.** Depend on `SwiftPacketCore` instead when you do not need live capture or libpcap. A target that used only the `SwiftPacketOUI` product but wrote `import SwiftPacket` must add the `SwiftPacket` product (or import `SwiftPacketCore`).
- **Calling a built-in decoder directly** (`IPv4Decoder().decode(_:)` and friends): call `result.next.resolved()` (or `resolved(using: registry)`) before reading the next layer type. `Packet.decode`, lazy decoding, and `StackDecoder` need no change.
- **Capture times:** prefer `CaptureInfo.timestampNanoseconds` (and `Packet.timestampNanoseconds`) to `timestamp: Date`. Expect low-digit changes in timestamps read from files: they are now exact.
- **Reassembly:** drop `now: Date()` arguments when replaying captures; decode with `CapturedPacket.decoded(using:)` so packets carry their capture time and timeouts follow it. Pass `now:` only for packets decoded from bare bytes. Index `TCPSegmentDelivery.data` from `startIndex`, or copy it.
- **Errors:** switch on `PcapError.kind` instead of `code` or `message`; add a `default`. Handle the new `CaptureFileError` cases `.fileNotFound(path:)` and `.cannotOpen(path:reason:)`.
- **Capture configuration:** pass a real `snapshotLength` (262 144 for the maximum) instead of 0; replace `timestampType:` with `timestampSource:` and `ringBlockSize:` / `ringBlockCount:` with `afPacket:`; replace `withNextBorrowedPacket(_:)` with `forEachBorrowedPacket(maxCount:state:_:)`.
- **Custom `LayerType`s:** use `LayerType(identifier:name:category:)` (or ids of at least 65 536) instead of small hand-picked ids.
- **Serialized bytes:** re-serializing decoded packets now reproduces them byte for byte in more cases (reserved bits, Ethernet padding, extension headers), and a few crafted layers serialize differently (MPLS bottom-of-stack, GRE checksums, ERSPAN Type III index, L2TP offset). See *Fixed*; compare golden bytes in your own tests if you keep any.

### Breaking Changes

- **The library is split into modules.** `SwiftPacket` is now an umbrella that `@_exported import`s three new modules, so code that says `import SwiftPacket` and depends on the `SwiftPacket` product keeps compiling unchanged. Things that can break:
  - Every public type now lives in (and is mangled under) `SwiftPacketCore`, `SwiftPacketCapture`, or `SwiftPacketReassembly` instead of `SwiftPacket`. This matters only to code that names the module explicitly in a type name or that relies on the old binary interface.
  - `SwiftPacketOUI` now depends on `SwiftPacketCore` instead of `SwiftPacket`. A target that listed only the `SwiftPacketOUI` product but also did `import SwiftPacket` (which only worked because the module was reachable transitively) must now add the `SwiftPacket` product, or import `SwiftPacketCore` instead.
- **Built-in decoders return routing requests.** Calling a built-in decoder directly (`EthernetDecoder().decode(_:)`, `IPv4Decoder`, `IPv6Decoder` and its extension headers, `AHDecoder`, `Dot1QDecoder`, `LinuxSLLDecoder`, `LinuxSLL2Decoder`, `LLCDecoder` for SNAP, `GREDecoder`, `GeneveDecoder`, `UDPDecoder`, `TCPDecoder`) now yields `.next(type, bytes)` where `type.isRoutingRequest` is `true` instead of the concrete next layer type (e.g. `.ipv4`). Decoding through `Packet.decode`, `CapturedPacket.decoded(using:)`, lazy decoding, and `StackDecoder` is unaffected (they resolve the request). Code that inspects a decoder's `next` directly should call `result.next.resolved()` (or `resolved(using: registry)`). `NextDecode` itself still has exactly the cases `.done` and `.next`, so exhaustive `switch`es keep compiling.
- **Capture timestamps are integer nanoseconds.** `CaptureInfo` stores `timestampNanoseconds: Int64` (nanoseconds since 1970) instead of a `Double`; `timestamp: Date` and `init(timestamp:…)` remain, now converting with round-to-nearest. Consequences:
  - A `Date` no longer round-trips bit-for-bit through `CaptureInfo` in every case: it comes back identical when the `Date` is more than about 97 days from 2001-01-01 (where a `Date` is coarser than 1 ns), and to the nearest nanosecond otherwise. `Date`s outside 1677–2262 (including `.distantPast` / `.distantFuture`) saturate to `Int64.min` / `.max`.
  - `CaptureInfo` equality and hashing compare the nanosecond value, so two infos one nanosecond apart are unequal even when their `Date`s are equal.
  - Timestamps read from files and captures change in their low digits: they are now the exact values in the file (see *Fixed*).
  - `PcapNGInterfaceStatistics.timestamp` is computed from the new stored `timestampNanoseconds`; the memberwise initializer taking `timestamp: Date` still exists, and `init(interfaceID:timestampNanoseconds:…)` is new.
- **Reassembly timeouts run on packet time by default.** Every `now:` parameter on `IPDefragmenter`, `TCPReassembler`, `TCPConnectionAssembler`, `TLSStreamAssembler`, `HTTPStreamAssembler` and `SSHStreamAssembler` is now `now: Date? = nil` instead of `now: Date = Date()`. Callers that pass a `Date` compile unchanged. What changed is the default. A call's time is the explicit `now:` if given, else the packet's capture timestamp (`Packet.captureInfo`, set by `CapturedPacket.decoded(using:)`), else the latest time the assembler has seen. The wall clock is used only while the assembler has never seen an explicit or packet time. `flush()` and `close()` with no time use the latest time seen instead of `Date()`. Before, replaying a capture without passing `now:` on every call measured idleness against today's clock, so `flush()` evicted every stream of an old capture. Each assembler's clock is now the maximum time it has seen and never runs backwards, so an explicit `now:` earlier than a time already seen no longer rewinds idleness; see `TCPReassembler.Engine` for the full rules. `IPDefragmenter.process(_: Packet)` used the wall clock before and now uses the packet's timestamp; the `CapturedPacket` overload already used the capture time.
- **`TCPSegmentDelivery.data` (and `TCPConnectionEvent.data`) may be a slice** of the packet's bytes with a non-zero `startIndex`, instead of a fresh copy starting at 0. Index it from `data.startIndex`, or copy it with `Data(delivery.data)`. Delivered contents are unchanged.
- **`PcapError` has a typed `kind`** (see *Added*). `PcapError.description` now reads `PcapError.<kind>(<code>): <message>` instead of `PcapError(<code>): <message>`. `PcapError` is now `Hashable`, and equality compares `kind` and `code` only, not `message`. `PcapError(message:code:)` still compiles and infers the kind from `code`.
- **`CaptureConfig` is validated when a capture opens.** `LiveCapture(interface:config:)` and `AFPacketCapture` throw `PcapError` with kind `.invalidConfiguration` for `snapshotLength <= 0`, `timeoutMilliseconds < 0`, `bufferSize <= 0`, and (AF_PACKET) a non-positive ring block size or count, instead of passing them to the system. A `snapshotLength` of 0, which libpcap treated as its maximum, is now rejected; pass the maximum (262 144) explicitly.
- **Cancellation ends a `CaptureFileReader`**, like the libpcap and AF_PACKET sources: a read in a cancelled task returns end of source and the reader stays stopped. Before, a cancelled `for try await` over a `CaptureFileReader` kept going and silently skipped all but one packet of every read-ahead batch (see *Fixed*).
- **`CaptureFileError` has two new cases**, `.fileNotFound(path:)` and `.cannotOpen(path:reason:)`. `CaptureFileReader(contentsOf:)`, `CaptureFile.read(contentsOf:)` and `CaptureFile.detectFormat(contentsOf:)` throw them instead of Foundation's `CocoaError` when the file is missing or unreadable. Exhaustive `switch`es over `CaptureFileError` need the new cases (or a `default`).
- **`PacketSource` has two new requirements**, `packetBatches(maxCount:)` and `forEachBorrowedPacket(maxCount:state:_:)`, with default implementations; `LiveCapture` and `PcapFileReader` no longer declare their own `packetBatches(maxCount:)` (calls compile unchanged, through the protocol).
- **`LayerType(id:name:category:)` asserts in debug builds** when `id` is negative or equal to a built-in layer type's id (`0...LayerType.highestBuiltInID`, currently 0–59). Such a type silently *was* the built-in type before (identity is the id). Release builds are unchanged. Use `LayerType(identifier:name:category:)` or ids of at least 65 536.
- **Some serialized bytes change** because serializers were fixed to agree with their decoders: decoded layers keep reserved bits, trailing Ethernet padding, and extension headers when re-serialized, and crafted MPLS, GRE, ERSPAN Type III, and L2TP layers now serialize what their fields say. Every case is listed under *Fixed*. No public symbol changed.
- `Packet` and `DecodedStack` are larger (they now hold optional capture metadata); `Packet.init(data:layers:)` is unchanged at the source level (two defaulted parameters were added).

### Deprecated

- `withNextBorrowedPacket(_:)` on `LiveCapture`, `PcapFileReader` and `AFPacketCapture`: use `forEachBorrowedPacket(maxCount:state:_:)`, which lends a batch per call and threads caller state (pass `maxCount: 1` and return values through `state` for the old one-packet shape).
- `CaptureConfig.timestampType: Int32?`: use `timestampSource: CaptureTimestampType?`.
- `CaptureConfig.ringBlockSize` / `ringBlockCount`: use `afPacket.blockSize` / `afPacket.blockCount`.
- The `CaptureConfig` initializers taking `timestampType:`, `ringBlockSize:` or `ringBlockCount:`: use `timestampSource:` and `afPacket:`. Existing calls compile (with a deprecation warning).

### Added

- **VRRPv3 over IPv6, and VRRP checksum validation** (RFC 9568, which obsoletes RFC 5798). `VRRP.ipv6Addresses`, `VRRP.addressFamily`, and an initializer taking `ipv6Addresses:`. `VRRPDecoder(addressFamily:)` forces the family; by default it is inferred from the message length (eight bytes plus the address count times 4 or 16). `VRRP.isChecksumValid` (version 2, and version 3 over IPv4: no pseudo-header), `isChecksumValid(source:destination:)` for version 3 over IPv6, and `isChecksumValidWithIPv4PseudoHeader(source:destination:)` for the pre-RFC 9568 reading that some implementations still send (keepalived by default). `Packet.isTransportChecksumValid` and `DecodedStack.isTransportChecksumValid` now cover VRRP, accepting either reading for version 3 over IPv4.

#### Modules

- **New library products**: `SwiftPacketCore`, `SwiftPacketCapture`, and `SwiftPacketReassembly`. The existing `SwiftPacket` and `SwiftPacketOUI` products remain.
  - `SwiftPacketCore` has **no C dependencies and needs no libpcap**. It holds byte readers/writers, addresses, `Layer` / `Packet` / `DecoderRegistry` / `StackDecoder`, every protocol decoder, serialization and checksums, `LinkType`, `CaptureInfo`, `CapturedPacket` / `BorrowedPacketView`, `PacketSource` / `PacketSequence` / `PacketBatchSequence`, and the pure-Swift `CaptureFileReader` / `CaptureFileWriter`. It still depends on CryptoKit (Apple) or swift-crypto (Linux) for fingerprint hashes and QUIC/TLS decryption.
  - `SwiftPacketCapture` (needs libpcap) holds `LiveCapture`, `AFPacketCapture`, `PcapFileReader` / `PcapFileWriter`, `BPFProgram` / `MultiLinkBPFProgram`, `Devices` / `Interface`, `CaptureConfig`, `CaptureStatistics`, and `PcapError`.
  - `SwiftPacketReassembly` (core only) holds `IPDefragmenter`, `TCPReassembler`, `TCPConnectionAssembler`, and the TLS / HTTP / SSH stream assemblers.

#### Capture

- **One `PacketSource` API for every capture source.** `LiveCapture`, `PcapFileReader`, `AFPacketCapture` and `CaptureFileReader` all offer, through the protocol:
  - `packets()`, as before;
  - `packetBatches(maxCount:)` (and `packetBatches()`, 64 per batch), now also on `AFPacketCapture` and `CaptureFileReader`. `PacketBatchSequence`'s iterator has `next(isolation:)` and, with Swift 6.2+, a `nonisolated(nonsending)` `next()`, like `PacketSequence`'s;
  - `forEachBorrowedPacket(maxCount:state:_:)`: lends up to `maxCount` already-available packets per call as zero-copy `BorrowedPacketView`s (libpcap's buffer, the `TPACKET_V3` ring, or the mapped file), returning the count, `0` at end of source / close / cancellation. Caller-local mutable state (a `DecodedStack`, a reassembly `Engine`, …) is passed as `inout state: some Sendable`: it is moved to the reading thread and back without being copied, so the body needs no lock. With Swift 6.2+ the call is `nonisolated(nonsending)`: `CaptureFileReader` lends with no executor hop, and the queue-backed sources hop only to their read queue.
- **Uniform lifecycle**, documented on `PacketSource`: one shared cursor for all read paths (calling `packets()` twice does not restart), end of source stays ended, cancellation ends the source and discards read-ahead, and reads after `close()` end immediately while handle operations throw `.handleClosed`.
- **Capability protocols**: `ClosablePacketSource` (`close()`; adopted by all four sources, including the new `PcapFileReader.close()`), `FilterablePacketSource` (`setFilter(_:)`; `LiveCapture`, `PcapFileReader`, `AFPacketCapture`), both in `SwiftPacketCore`, and `StatisticsReportingPacketSource` (`statistics()`; `LiveCapture`, `AFPacketCapture`) in `SwiftPacketCapture`.
- **`CaptureFileReader` reads zero-copy**: `forEachBorrowedPacket(maxCount:_:)` is synchronous, with a non-escaping, non-`Sendable` body that can use any local variable; views point into the mapped file. It is the fastest read path (`packet-bench`: ~200 ns/packet including `StackDecoder` decoding, against ~340 ns through `packets()`). `CaptureFileReader.close()` releases the mapping early.
- **`PcapError.Kind`**: `permissionDenied`, `promiscuousPermissionDenied`, `noSuchDevice`, `interfaceNotUp`, `monitorModeUnsupported`, `timestampTypeUnsupported`, `timestampPrecisionUnsupported`, `notActivated`, `alreadyActivated`, `filterCompileFailed`, `filterInstallFailed`, `handleClosed`, `unsupportedOperation`, `fileNotFound`, `fileUnreadable`, `invalidFileFormat`, `io`, `invalidConfiguration`, `other`; new cases may be added. Every throw site sets it from what it was doing (compile vs. install, open, activate, read, statistics or injection on a savefile) or from libpcap's status (`PcapError.Kind(pcapStatus:)`) or, for AF_PACKET, `errno` (`PcapError.Kind(errno:)`). `PcapError(kind:message:code:)`.
- **`CaptureTimestampType`**, a `RawRepresentable` libpcap timestamp source with `.host`, `.hostLowPrecision`, `.hostHighPrecision`, `.adapter`, `.adapterUnsynced`, `.hostHighPrecisionUnsynced`; `CaptureConfig.timestampSource`. `CaptureConfig.AFPacketOptions` (`blockSize`, `blockCount`, `validate()`) groups the AF_PACKET ring options as `CaptureConfig.afPacket`; `CaptureConfig.validate()`. The `CaptureConfig` docs list which backend reads which option.
- **Exact capture times**: `CaptureInfo.timestampNanoseconds`, `CaptureInfo.init(timestampNanoseconds:captureLength:originalLength:interfaceID:comment:direction:)`, and the conversions `CaptureInfo.nanoseconds(from:)` / `CaptureInfo.date(fromNanoseconds:)`. `PcapNGInterfaceStatistics.timestampNanoseconds`.
- **libpcap timestamp precision**: `PcapFileWriter(path:linkType:snapshotLength:timestampPrecision:)` writes nanosecond-magic files with `.nanosecond` (`PcapFileWriter.timestampPrecision`); `PcapFileReader.timestampPrecision` and `LiveCapture.timestampPrecision` report the precision the handle delivers.

#### Decoding

- **Configurable decode routing on `DecoderRegistry`.** What follows a layer is no longer hard-coded in the decoders; it is looked up in routing tables owned by the registry and honoured by both `Packet.decode` (and lazy decoding) and `StackDecoder`:
  - EtherType: `route(etherType:to:)`, `removeRoute(etherType:)`, `layerType(forEtherType:)` (used by Ethernet, 802.1Q, Linux SLL/SLL2, LLC/SNAP, GRE, Geneve).
  - IP protocol: `route(ipProtocol:to:)`, `removeRoute(ipProtocol:)`, `layerType(forIPProtocol:)` (IPv4, IPv6, IPv6 extension headers, AH).
  - UDP / TCP ports: ordered `udpPortRoutes` / `tcpPortRoutes` of the new `PortRoute` (port, `.either` / `.source` / `.destination`, layer type), with `route(udpPort:matching:to:)`, `removeRoutes(udpPort:)`, and the TCP equivalents. First match wins; new routes go first, replacements keep their position.
  - Payload sniffers: ordered `udpSniffers` / `tcpSniffers` of the new `PayloadSniffer` (name, layer type, phase `.beforePortRoutes` / `.afterPortRoutes`, predicate over payload and ports), with `addUDPSniffer(_:)`, `removeUDPSniffer(named:)`, and the TCP equivalents. The standard sniffers are `"quic"` and `"dtls"` (UDP) and `"tls"` (TCP).
  - `layerType(forUDPSource:destination:payload:)` / `layerType(forTCPSource:destination:payload:)` expose the resolution.
  - `DecoderRegistry.standard` is pre-populated so it decodes exactly as before (checked by a differential test against a golden recorded from the previous code over 5 700 generated packets). Every registry, including `DecoderRegistry()`, starts with the standard routes.
- **Routing requests for third-party decoders**: `NextDecode.etherType(_:_:)`, `.ipProtocol(_:_:)`, `.udpPorts(source:destination:_:)`, `.tcpPorts(source:destination:_:)` let a decoder hand its payload to the registry's tables; `NextDecode.resolved(using:)` and `LayerType.isRoutingRequest` support calling decoders directly.
- **`LayerType(identifier:name:category:)`** derives a stable id (FNV-1a 64 of the identifier, folded into `65_536...Int.max`) from a namespaced string such as `"com.example.myproto"`; `LayerType.derivedID(forIdentifier:)` returns it. `LayerType.reservedRange` (`0..<65_536`) and `LayerType.highestBuiltInID` document SwiftPacket's id space; existing built-in ids are unchanged.
- **Capture metadata on decoded packets**: `Packet.captureInfo: CaptureInfo?` and `Packet.linkType: LinkType?` (set by `CapturedPacket.decoded(using:)`, `nil` for bare-byte decodes and hand-built packets; ignored by serialization), with `Packet.timestampNanoseconds` / `Packet.timestamp`. `DecodedStack` gains the same four properties, set by `StackDecoder.decode(_: CapturedPacket, into:)` and the `BorrowedPacketView` overload and cleared by `reset()` and the raw-bytes overload. `LayerSequence` (from `lazyLayers(using:)`) exposes `captureInfo` and `linkType`. `CapturedPacket.init?(_ packet: Packet)` converts back when the metadata is present.
- **`DecodeFailure.failedLayerType`** names the layer type whose decoder threw, set by both `Packet.decode` (and lazy decoding) and `StackDecoder`; `Packet.failedLayerType` and `DecodedStack.failedLayerType` read it, and `DecodeFailure.decodingError` returns the typed `DecodingError`. `DecodeFailure(unconsumed:reason:failedLayerType:)`. Reasons are unchanged.

#### Reassembly

- **Synchronous reassembly engines.** Each reassembly actor now wraps a public `Sendable` value type that holds its state and does the work with `mutating` methods and no `async`: `IPDefragmenter.Engine`, `TCPReassembler.Engine`, `TCPConnectionAssembler.Engine`, `TLSStreamAssembler.Engine`, `HTTPStreamAssembler.Engine` and `SSHStreamAssembler.Engine`. They give the same results as the actors. The actors keep their API, own one engine, and forward to it with exactly one actor hop per call. `TLSStreamAssembler`, `HTTPStreamAssembler` and `SSHStreamAssembler` no longer `await` a nested `TCPReassembler` actor: their engines store a `TCPReassembler.Engine` inline. Engines are not thread-safe; wrap one in your own isolation or use the actor. Configuration types are shared with the actors.
- **Sink-style results**: every engine has `process(_:into:)`, `flush(force:nowNanoseconds:into:)` and `close(nowNanoseconds:into:)` overloads that append to a caller-provided array, alongside the array-returning ones.
- **Nanosecond times**: every engine method takes `nowNanoseconds: Int64?` (the `CaptureInfo.timestampNanoseconds` scale), and every actor method gained a `nowNanoseconds: Int64` overload next to `now: Date?`.
- **`DecodedStack` input**: `process(_ stack: DecodedStack, ownership:nowNanoseconds:)` (and `into:`) on every engine, plus `process(_: DecodedStack, nowNanoseconds:)` on the actors for stacks that own their bytes. Streams are keyed by the stack's own `networkFlow` / `transportFlow`; the IP defragmenter reads IP headers outermost first, as on the `Packet` path. The new `PacketBufferOwnership` (`.owned` / `.borrowed`, default `.borrowed`) says whether bytes the engine keeps (out-of-order segments, IP fragments) can stay slices of the input or must be copied, because the input aliases a `BorrowedPacketView` buffer. `IPDefragmenter.Engine.process(_: DecodedStack)` returns the new `StackReassemblyResult` (`.passThrough`, `.incomplete`, `.reassembled(CapturedPacket)`).

#### Documentation, tests, and tooling

- DocC articles: *Extending decoding*, *Choosing a decode path* (with measured costs), *Bytes and lifetimes* (`Data` slices, `copiesPacketData: false`, borrowed views, `PacketBufferOwnership`), *Capture sources and errors*, and *Reassembly* (actors vs. engines, packet time), linked from the catalog root. `Sources/SwiftPacketCore/Protocols/README.md` maps where each protocol lives.
- **Round-trip tests for every `SerializableLayer`** (`Tests/SwiftPacketCoreTests/Serialize/RoundTripTests.swift`): wire bytes → decode → serialize must reproduce the bytes, also when the layer is rebuilt from its public fields; a few hundred seeded random crafted layers per type must survive serialize → decode field for field, re-serialize identically with and without fix-ups, and pass their checksums; representative stacks (Ethernet/VLAN/IPv4/TCP, IPv6 with extension headers/UDP/DNS, VXLAN, GRE, Radiotap/802.11, GTP-U) must round-trip through `Packet.serializedData`. A completeness test scans the sources and fails when a new `SerializableLayer` conformance has no case. Layers that are knowingly lossy carry a documented expectation instead of being skipped.
- A differential test replays a deterministic reassembly corpus through every actor, every engine and every input path (`Packet` with and without capture metadata, owned and borrowed `DecodedStack`), and compares each run with a golden recorded from the previous code. The corpus covers reordering, retransmits, conflicting overlaps under both TCP policies, gaps, FIN/RST, idle jumps, table caps, IP fragments under all four overlap policies, HTTP keep-alive / chunked / close-delimited messages, TLS flights split across segments, and SSH banners with KEXINIT.
- Tests run one generic suite against every macOS source (`PcapFileReader` and `CaptureFileReader`, pcap and pcapng): the three read paths agree, end of source, the shared cursor, cancellation, `close()`, body errors, and borrowed reads feeding a `DecodedStack` and a `TCPReassembler.Engine` with `.borrowed` ownership.
- Test targets mirror the modules: `SwiftPacketCoreTests` (which builds without libpcap, and fails to compile if `Cpcap` or `CLinuxPacket` ever becomes reachable from the core), `SwiftPacketCaptureTests`, `SwiftPacketReassemblyTests`, and `SwiftPacketTests` for the umbrella and cross-module tests, with shared fixtures in an internal `SwiftPacketTestSupport` target. `SwiftPacketCaptureTests` checks every hard-coded `LinkType` constant and link-type name against libpcap.
- CI: a Linux leg on Swift 6.2, which is the first to compile the `#if compiler(>=6.2)` paths; a job that builds `SwiftPacketCore` and its tests in a container with no libpcap installed (`Scripts/check-core-c-free.sh`); and a `packet-bench` smoke run (no timing assertions).
- `packet-bench` gained UDP, customized-registry, `CapturedPacket.decoded` and `StackDecoder CapturedPacket` lines; `+decode`, `borrowed` and `sync borrow` lines for `PcapFileReader` and `CaptureFileReader`; and many-flows lines for the reassembly actors and engines (200 000 one-segment flows through a 4096-entry table, 50 000 first fragments for `IPDefragmenter`, `HTTPStreamAssembler.Engine`).

### Changed

- Reassembly table caps (`TCPReassembler.Configuration.maximumStreams`, also used as the connection cap, and `IPDefragmenter.Configuration.maximumDatagrams`) evict the least recently active entry in O(1). Before, every packet over the cap scanned the whole table. Stale fragments are evicted in O(evicted) per packet; before, every packet rebuilt the whole table. Idle sweeps in `flush` only visit idle streams, or every stream when `force` is `true`. With 200 000 flows against a 4096-entry table, `TCPReassembler` drops from ~100 µs to ~9 µs per packet through the actor (~0.6 µs through the engine), `TCPConnectionAssembler` from ~200 µs to ~10 µs, and `IPDefragmenter` from ~270 µs to ~9 µs.
- `flush` and `close` results across several streams come out least recently active stream first. Before, the order was that of a dictionary, which is randomly seeded per process. When two entries tie for oldest at the cap, the least recently touched one is evicted.
- The TCP engine delivers an in-order segment on a stream with nothing buffered straight from the payload, without touching the out-of-order buffer. Buffered segments are kept sorted, so draining no longer searches the buffer linearly. Under `.firstWins` the earliest arrival still wins.
- `HTTPStreamAssembler` parses a delivery in place when nothing is buffered, so body bytes are copied once, into the body. It keeps only the leftover bytes, compacting them once the consumed prefix outgrows what is left, and reserves body capacity up front (up to 64 KiB). Before, every segment was appended to a per-stream buffer whose storage kept every consumed byte until the stream ended.
- `TLSStreamAssembler` tracks record and handshake-message boundaries as bytes arrive. It re-parses its buffer only when a handshake message completes or an application-data record appears, not on every delivery.
- `IPDefragmenter` returns a reassembled `Packet` with `captureInfo` (the completing fragment's time and the datagram's length) and `linkType == .raw` when the input packet had capture metadata, so downstream reassembly keeps packet time. A reassembled `CapturedPacket` carries the completing fragment's exact `timestampNanoseconds` instead of a value round-tripped through `Date`. A `CapturedPacket` that `mayBeFragment(_:)` rules out passes through without being decoded.
- `DecoderRegistry.register(_:decoder:)` no longer turns off `StackDecoder`'s inline fast path unless the type is one the fast path decodes inline (Ethernet, loopback, 802.1Q, Linux SLL/SLL2, IPv4, IPv6, ARP, TCP, UDP, ICMPv4, ICMPv6, Payload). Registering a new protocol, or replacing e.g. the DNS decoder, keeps it.
- `StackDecoder` places layers without a typed slot (DNS, TLS, third-party layers, …) straight into `overflow` instead of trying ~20 casts first, which makes boxed layers noticeably cheaper.
- `LinkType`'s named constants are integer literals (the stable `DLT_*` values) instead of being read from libpcap's headers, and `LinkType.description` uses a built-in copy of libpcap 1.10.1's link-type name table instead of calling `pcap_datalink_val_to_name`. Every value that libpcap 1.10.1 names prints the same as before; a value that only a newer libpcap names now prints as `DLT(n)`. The table carries both the Apple and the upstream numbers for the link types that differ between them (PFSYNC 18/246, PKTAP 149/258, PCAPNG 151), so a value prints the same name on macOS and Linux.
- **Sources and tests are organized by protocol domain.** `Sources/SwiftPacketCore/Protocols/` has `Link/`, `Network/`, `Transport/`, `Tunnel/`, `Wireless/`, `Routing/`, `Application/`, and `Security/`, one file per protocol, each holding its layer, decoder, and `SerializableLayer` conformance (the `SerializableLayers*.swift` grab-bags and the `AdditionalProtocols` / `Enterprise*` / `IPTransports` / `Tunnels` / `LinkCaptures` / `MailAndFileProtocols` / `DatabaseProtocols` / `Wireless` / `LLC` multi-protocol files are gone). `hexDump` and `ByteDiff` moved to `Utilities/`; the pcapng metadata types and `StreamingCaptureEngine` left `CaptureFileFormat.swift` for files of their own. Tests mirror the tree (`Tests/SwiftPacketCoreTests/Protocols/<Domain>/<Protocol>Tests.swift`, …) with suites named for their subject instead of a development phase; every existing test was kept unchanged. No public API changed.
- The DocC catalog moved to `Sources/SwiftPacketCore/SwiftPacketCore.docc` to follow its symbols; build it with `swift package generate-documentation --target SwiftPacketCore`.
- `dump-pcap --tls` uses `TLSStreamAssembler.Engine` directly, timed by each packet's capture timestamp.

### Fixed

- **VRRPv3 over IPv6 was misread.** IP protocol 112 under an IPv6 header reached the VRRP decoder, which always read four-byte IPv4 addresses, so an IPv6 advertisement decoded with garbage in `addresses`. The decoder now reads sixteen-byte addresses into `VRRP.ipv6Addresses` when the message carries IPv6 addresses, and serialization adds the IPv6 pseudo-header to the checksum as RFC 9568 §5.2.8 requires (it was omitted, so a crafted VRRPv3-over-IPv6 packet carried a wrong checksum).

#### Capture and timestamps

- **Nanosecond timestamps were lost.** `PcapFileReader` opened files with `pcap_open_offline`, which makes libpcap truncate a nanosecond-magic `.pcap` (or nanosecond pcapng) to microseconds; it now opens at nanosecond precision (`pcap_open_offline_with_tstamp_precision`) and reads `tv_usec` as nanoseconds. Live libpcap handles that granted `CaptureConfig.timestampPrecision = .nanosecond` had their nanosecond `tv_usec` misread as microseconds (times off by up to ~17 minutes); they are now converted according to `pcap_get_tstamp_precision`.
- **Timestamps drifted through floating point.** Every reader (classic pcap, pcapng, libpcap, `AF_PACKET`) and writer (`CaptureFileWriter`, `PcapFileWriter`) now converts with integer arithmetic. Nanosecond pcap/pcapng files round-trip exactly (they came back off by tens of nanoseconds), and microsecond values no longer come back one microsecond low after `PcapFileWriter` → read (e.g. `…000_001` µs was written as `…000_000`).
- pcapng `if_tsresol` is converted exactly where the resolution divides into nanoseconds (any power of ten down to 10^-9, binary up to 2^-9) and rounded to the nearest nanosecond otherwise, with a 128-bit intermediate so large tick counts cannot overflow; results past 2262 saturate. Interface Statistics Block timestamps use the same conversion.
- `CaptureFileWriter` and `PcapFileWriter` at microsecond precision truncate the sub-microsecond part (as libpcap does) instead of rounding a `Double`, so seconds never carry; times before 1970, which neither format can hold, are written as 0, and classic pcap seconds past 2106 clamp instead of wrapping.
- A cancelled iteration of `CaptureFileReader.packets()` did not end: each read discarded its read-ahead and fetched another batch, so the loop silently skipped 63 of every 64 packets until the file ended. It now ends at the first read after cancellation.
- `AFPacketCapture.setFilter(_:)`, `send(_:)` and `statistics()` after `close()` used a closed descriptor; they now throw `PcapError` `.handleClosed`.

#### Reassembly and decoding

- `TCPConnectionAssembler.flush` / `close` could mislabel events when both half-streams of one connection produced events in the same call. Once the first half closed the connection, the other half's events got a fresh state and reported `.clientToServer` whatever their real direction, and in `flush` the connection was registered again. Which half came first depended on dictionary order. A connection that closes part-way through a batch now keeps its roles for the rest of the batch.
- `DNSDecoder.parse(_:)` (TCP framing), `TLSDecoder.parse(_:)`, and `DTLSDecoder.parse(_:)` no longer force-cast the decoder's boxed result (`as!`); they build the concrete layer directly.

#### Serialization (found by the round-trip suite)

Decoded layers now re-serialize to their original bytes, and crafted layers serialize what their fields say:

- **GRE** never computed its checksum: with `checksumPresent` and `computeChecksums` it wrote the `checksum` field (usually 0) instead of the RFC 2784 checksum over the GRE header and payload. It now computes it.
- **ERSPAN Type III** dropped `index`: the serializer never wrote the optional platform subheader the decoder reads it from. A non-zero `index` now sets the O bit and is written in the subheader.
- **L2TP** dropped `hasOffset`: the O bit and Offset Size field were never written. They are now (with an offset size of 0).
- **MPLS** label stacks built with `MPLSLabel`'s default `bottomOfStack: true` set the bottom-of-stack bit on every entry, so they decoded as a one-label stack. The bit is now positional: set on the last entry only.
- **Ethernet** dropped a decoded frame's trailing bytes (minimum-length padding, an FCS) in `Packet.serializedData`: no layer accounted for them. A decoded `Ethernet` now re-appends them when the inner layers serialize to a prefix of its payload.
- **IPv4** dropped the reserved flag bit and **TCP** dropped the three reserved header bits of decoded headers (both rebuild headers from fields so they can fix lengths and checksums). Decoded headers now keep them.
- **IPv6 fragment, VXLAN, EtherIP, and AH** headers dropped reserved bits and fields of decoded headers. Decoded headers now replay their bytes, like most other layers.
- **RUDP** dropped header bytes past the fixed six (and rewrote the header length to 6) for decoded headers. They are now kept.
- **IGMP, VRRP, and SCTP** rebuilt decoded messages from fields when asked to compute checksums, which dropped IGMPv3 query fields, v3 record auxiliary data, and VRRPv2 authentication data. With `computeChecksums` they now recompute only the checksum (CRC-32C for SCTP) over the preserved bytes.
- **GTPv1, L2TP, and EAPOL** rebuilt decoded headers from fields when asked to fix lengths, which dropped GTP extension headers (and the E flag) and L2TP offset padding. With `fixLengths` they now patch only the length field of the preserved header.

Knowingly lossy cases, recorded as explicit expectations in the round-trip table rather than fixed (the public fields cannot express them):

- A layer *rebuilt from its public fields* through the initializer loses what has no field: the IPv4 reserved flag, TCP and IPv6-fragment reserved bits, VXLAN/EtherIP/AH reserved fields, RUDP extra header bytes, IGMPv3 query trailers and auxiliary data, VRRPv2 authentication, GTPv1 extension headers, L2TP offset padding, DNS name compression (rebuilt messages write names uncompressed), PPP HDLC framing and protocol-field compression (rebuilt as the plain 2-byte form), and big-endian (`DLT_LOOP`) loopback headers (rebuilt little-endian). Decoded layers keep all of these.
- LLC: a 2-byte I/S control field whose value is at most 0xFF with low bits `11` is indistinguishable from a 1-byte U-frame control and is rebuilt as one.
- GTPv1: when only one of `sequenceNumber` / `npduNumber` is set, the other is written as zero (the optional word is all or nothing on the wire) and decodes as `nil`.
- DHCPv6 relay messages (RELAY-FORW, RELAY-REPL) have a header the initializer cannot express; crafting one writes a client/server header.
- UDP-Lite: a `checksumCoverage` of 1–7 or larger than the datagram is written as given and, per RFC 3828, fails validation on receipt.
- Decode-only layers (no public initializer: STP, LLDP, CDP, EAP, EAPOL, LinuxSLL, PFLog, OSPF, BFD, WireGuard, RADIUS, Syslog) serialize by replaying their captured bytes, which the suite verifies; there is nothing to craft. `DecodeFailure` serializes its unconsumed bytes.

## [0.3.0] — 2026-11-28

### Breaking Changes

- **`ConnectionKey` is now a true 5-tuple**: added `proto: IPProtocol?` (defaulting to `nil`) so TCP and UDP flows sharing the same IP/port endpoints no longer collide.
- **`CaptureFileWriter.write(_:interfaceID:comment:)` now throws**: migrated from deprecated `FileHandle.write(_:)` (which raised uncatchable ObjC exceptions on I/O errors) to `FileHandle.write(contentsOf:)`.
- **`BPFProgram.matches(_ packet:)` enforces link-type matching**: returns `false` when `packet.linkType != self.linkType` instead of running bytecode compiled for a different link layer.
- **`Dot11.bssid` follows IEEE 802.11 `toDS`/`fromDS` semantics**: returns `address1` for STA→AP, `address2` for AP→STA, `address3` for Management/IBSS, and `nil` for WDS.

### Fixed

- **ASN.1 / X.509**: eliminated runtime force-unwrap trap on non-ASCII Unicode digits in `UTCTime`/`GeneralizedTime`; rejected invalid calendar date rollovers (e.g. Feb 30), trailing garbage, and unterminated high-tag numbers.
- **IPDefragmenter**: fixed `UInt8` overflow traps in IPv4/IPv6 header rebuilds when payloads approach or exceed 64 KiB; replaced per-fragment buffer allocation with O(k log k) interval coverage checks; added deterministic `now:` timestamps.
- **TCPReassembler**: enforced `maximumBufferedBytes` during `process(_:)`; cleared buffered segments immediately on `RST`; closed streams cleanly when `skipGap` reaches `FIN`; emitted `isEnd` on idle eviction.
- **TLSStreamAssembler**: freed per-stream state on `isEnd` and idle flush (fixing unbounded memory leak and 4-tuple port-reuse drops); stopped re-parsing TLS 1.3 server streams after `ServerHello` / `ApplicationData`.
- **PcapFileWriter**: clamped `caplen` to `packet.data.count` (fixing heap buffer over-read) and guarded empty `Data` pointers.
- **AFPacketCapture (Linux)**: set up `TPACKET_V3` RX ring *before* `PACKET_FANOUT` (avoiding kernel `-EBUSY` fallback to `recvmsg`) and mapped `SIOCGIFHWADDR` hardware type to `LinkType`.
- **OUIDatabase**: fixed double `data.startIndex` addition on sliced `Data` and added section blob bounds checking.
- **Fingerprints**: fixed JA4 trailing underscore when `signatureAlgorithms` is empty; added Corelight Community ID v1 ICMPv4/ICMPv6 request/reply pairing.
- **Wireless**: fixed Radiotap TSFT 8-byte alignment with extended presence words, 2-byte FHSS size, and `headerLength` bounds; stopped routing encrypted (`isProtected`) and Null Data 802.11 frames to LLC.
- **PcapNG**: enforced block-body and option bounds and re-detected byte order on subsequent Section Header Blocks.
- **DNS**: enforced RDATA bounds in MX/SRV/SOA/CNAME parsing and RFC 1035 255-octet name length cap.
- **Serialization & Checksums**: resolved per-layer enclosing IP context for tunneled packets (VXLAN/GRE/IP-in-IP); rejected zero UDP checksums over IPv6; derived IHL/dataOffset from `20 + options.count` when `fixLengths` is enabled.
- **Concurrency & Portability**: serialized `pcap_compile` behind a global lock; fixed `packet-bench` Linux formatting; clamped `OSPF`/`EAP` to declared lengths; removed stray `.DS_Store`.

### Added

- **SwiftFlow / SwiftBeat consumer library ergonomics**:
  - `DecodedStack`: fixed tunnel L4 slot isolation (clearing outer tunnel UDP/TCP/ICMP slots when entering an encapsulated inner IP header so VXLAN/Geneve/L2TP/GTPv1 never leak outer headers into inner packets); added `layer(_:)`, `ipTTL`, `transportPayload`, `topLayerType`, `communityID(seed:)`, and `SCTP`/`UDPLite` parity in `transportFlow` and `isTransportChecksumValid`.
  - **Zero-allocation checksum validation**: replaced temporary buffer allocations in `IPv4`/`TCP`/`UDP`/`ICMPv4`/`ICMPv6` checksum verification with a streaming `InternetChecksumAccumulator`, and added `UDPLite.isChecksumValid` plus `SCTP`/`UDPLite` support in `Packet.isTransportChecksumValid`.
  - **Pure-function helpers migrated to decode layer**: standalone `CommunityID.compute(...)` & `CommunityID.icmpPortEquivalents(...)` over raw IP bytes, and stateless `MIMESniffer.sniff(...)` magic-byte classifier.
  - **Stateless protocol & capture helpers**: `TCPFlags` option set (`TCP.flags`); `TLS.versionName(for:)`, `TLS.cipherSuiteName(for:)`, `TLSCipherSuite.name(for:)`, `TLSVersion.name(for:)`, public `TLSClientHello.parse(_:isDTLS:)` / `TLSServerHello.parse(_:)`, `TLSRecord.isComplete`/`wireLength`, `TLS.consumedBytes`, and coalesced HRR+ServerHello resolution; `QUIC.versionName` & connection-ID hex accessors; `HTTPFramer.looksLikeHTTPRequest`/`looksLikeHTTPResponse`, `HTTPMessage.rawHeaderBlock`, `HTTPMessage.headers(named:)`, `HTTPMessage.anomalies` (`HTTPFramingAnomalies`), `HTTPMessage.bodyFraming(forRequestMethod:)`, and zero-copy `HTTPChunkFramer`; `SSHIdentification.looksLikeSSH`, `SSHBinaryPacketFramer`, `SSHBinaryPacket.parse(_:)` + `SSHMessageCode` + `SSHKEXDHReply` host-key fingerprints; `X509Certificate.sha1FingerprintColonSeparated`/`sha256FingerprintColonSeparated` and `extensionOIDs`; `IPDefragmenter.mayBeFragment(_:)`, `CaptureFile.detectFormat(contentsOf:)`, and `MultiLinkBPFProgram`.
- **QUIC, DTLS & offline TLS decryption**: fixed QUIC `extractCryptoFragments` frame-loop control flow (proper `ACK`/`CONNECTION_CLOSE` skipping and labeled loop exit on unknown frames), exposed decrypted `QUIC.cryptoFragments` independently of full ClientHello parsing, added QUIC Server Initial decryption (`QUICDecoder.decryptServerInitial`), parsed QUIC transport parameters (TLS extension `0x0039` / CYU fingerprint); added `DTLS` 1.2/1.3 record decoding with handshake fragment reassembly and `d12`/`d13` JA4/JA4S; added pure-Swift offline TLS 1.2/1.3 record decryption (`SSLKeyLog`, `TLS13TrafficKeys`, `TLS12KeyBlock`).
- **HTTP/2 & HPACK**: added `HTTP2Framer` (cleartext `h2c` preface detection + RFC 9113 binary frame parsing) and RFC 7541 `HPACKDecoder` (static table, caller-owned `HPACKDynamicTable`, prefix integers, canonical Huffman decoding).
- **Decode hot path, inline addresses & tunnel visibility**: replaced heap `[UInt8]` backing in `MACAddress`, `IPv6Address`, and `Endpoint` with fixed-width inline storage; added `Comparable` to `IPv4Address`, `IPv6Address`, and `MACAddress`; eliminated allocations in `IPv6Prefix.contains(_:)`; added `LinkType.linuxSLL2` + `LinuxSLL2` decoder and non-boxing `DecodedStack` fast slots (`vlan`, `innerVLAN`, `vlans`, `linuxSLL`, `linuxSLL2`); retained outer tunnel IP headers (`outerIPv4`, `outerIPv6`, `isTunneled`, `outerNetworkFlow`, `outerIPTTL`, `isOuterNetworkChecksumValid`) alongside inner headers while preserving outer L4 isolation; added `IPProtocol.ipv4Encap` and `IPProtocol.ipv6Encap`.
- **Fingerprints**: added `TCP.parsedOptions`/`mss`/`windowScale` + `TCP.ja4t`/`ja4ts`, `X509Certificate.ja4x`, `HTTPMessage.ja4h`, `JA4SSH` (`mode(of:)` & `fingerprint(...)`), and `DHCPv4`/`DHCPv6` Fingerbank-style fingerprint helpers.
- **Capture performance & PcapNG completeness**: added `LiveCapture.packetBatches(maxCount:)` / `PcapFileReader.packetBatches(maxCount:)` (`pcap_dispatch`), `pcap_get_selectable_fd` + self-pipe cancellation wakeup in `PcapEngine`, scoped zero-copy `BorrowedPacketView` (`withNextBorrowedPacket` + `StackDecoder.decode(_:into:)`), per-packet pcapng `CaptureInfo.interfaceID`/`comment`/`direction`, and `CaptureFileReader.interfaceDescriptions` (IDB) + `interfaceStatistics` (ISB).
- **Additional stateless enterprise & database protocols**: added `SMTPFramer`, `FTPFramer` (with `PASV`/`EPSV` extraction), `IMAPFramer`, `POP3Framer`, `SMB2Message`, standalone `NTLMMessage`, `KerberosMessage`, `LDAPMessage`, `PostgreSQLFramer`, `MySQLPacket`, `RESPFramer` (Redis RESP2/RESP3), `OSPFv3` decoding (`OSPF.instanceID` / `helloV3`), `NDPRedirect` + `NDPRouteInformation`/`NDPRDNSS`/`NDPDNSSL`, and typed LLDP TLVs (`LLDPSystemCapabilities`, `LLDPManagementAddress`, `LLDPOrganizationTLV`, `LLDPTypedTLV`).
- **Architecture documentation**: documented the SwiftPacket / SwiftFlow / SwiftBeat boundary and stateful-assembler disposition in `Docs/ArchitectureBoundary.md`.
- **Packet crafting & serialization breadth (~48 `SerializableLayer`s)**: public initializers and field-based wire serialization (including checksums & length fix-up) for `Ethernet`, `IPv4`, `IPv6`, `ARP`, `TCP`, `UDP`, `ICMPv4`, `ICMPv6`, `Dot1Q`, `VXLAN`, `GRE`, `Loopback`, IPv6 extension headers, `DNS`, `DHCPv4`, `DHCPv6`, `NTP`, `MPLS`, `LLC`, `STP`, `LLDP`, `EAPOL`, `LinuxSLL`, `PFLog`, `EtherIP`, `ERSPAN`, `Geneve`, `L2TP`, `PPPoE`, `PPP`, `GTPv1`, `IPv6Fragment`, `IGMP`, `ESP`, `AH`, `SCTP` (CRC-32C), `UDPLite`, `VRRP`, `RUDP`, `Radiotap`, `Dot11`, `CDP`, `EAP`, `OSPF`, `WireGuard`, `RADIUS`, `BFD`, and `Syslog`.
- **Deeper wireless, SCTP & tunnel decoders**: Radiotap bitfields 0–19 (`tsft`, `flags`/`hasFCS`, `rate`/`rateMbps`, `channelFlags`, `fhss`, `antennaNoise`, `lockQuality`, TX attenuation/power, `antenna`, `dbAntennaSignal`/`Noise`, `rxFlags`, `mcs`), 802.11 management IEs (`ssid`, `managementElements`), `subtypeName`, 4-address WDS (`address4`), and `qosControl`; structured SCTP `DATA`/`INIT`/`SACK` chunk decoders + CRC-32C validation (`SCTP.isChecksumValid`); `Geneve` (UDP 6081), `L2TP` (UDP 1701 → `PPP`), `ERSPAN` Type III (`0x22EB`), and `RUDP`.
- **Streaming `CaptureFileReader` & enhanced `CaptureFileWriter`**: memory-mapped lazy streaming cursor (O(1) memory), multi-interface pcapng writing (`addInterface`), per-packet `opt_comment`, Interface Statistics Blocks (`writeStatistics`), Name Resolution Blocks (`writeNameResolution` / `nameRecords`), Decryption Secrets Blocks (`writeDecryptionSecrets` / `decryptionSecrets`), `flush()`, and zero-file in-memory `CaptureFileWriter.encode(...)`.
- **Reassembly & diffing**: `IPDefragmenter.OverlapPolicy` (`firstWins`, `lastWins`, `bsd`, `linux`), `TCPReassembler.OverlapPolicy` (`firstWins`, `lastWins`), bidirectional `TCPConnectionAssembler` pairing client/server TCP streams, and `ByteDiff` (`diff` / `format`).
- **Capture & AF_PACKET parity**: `LiveCapture.setDirection(_:)`, `availableDatalinks()`, `setDatalink(_:)`, explicit `LiveCapture.close()` / `AFPacketCapture.close()`, `AFPacketFanoutMode` selection, Linux `TPACKET_V3` hardware-stripped 802.1Q VLAN tag re-insertion, `CaptureConfig.timestampPrecision` & `timestampType`, and `dump-pcap` pcapng + `--tls` / `--flows` support.
- **QUIC Initial packet decryption**: QUIC v1/v2 long-header decoding and RFC 9001/9369 Initial packet decryption (HKDF-SHA256 + AES-128-GCM + header protection) recovering embedded TLS 1.3 ClientHello (SNI, ALPN, `q13d` JA4).
- **Stateful `HTTPStreamAssembler` & `SSHStreamAssembler`**: cross-segment HTTP/1.x (Content-Length + chunked + keep-alive) and SSH (pre-banner lines + KEXINIT/HASSH) stream reassembly actors.
- **IPv6 extension headers & tunnels**: `IPv6HopByHop`, `IPv6Routing`, `IPv6DestinationOptions`, `NoNextHeader` handling, IP-in-IP (4), 6in4 (41), and `Packet.layers(ofType:)` / `Packet.lastLayer(_:)`.
- **Address & CIDR utilities**: `MACAddress(string:)`, MAC/IPv4/IPv6 classification properties, `IPv4Prefix` & `IPv6Prefix` CIDR matching, and `Interface.addresses` (`pcap_addr_t`).
- **DNS, TLS & X.509 depth**: EDNS0 (`OPT` / `extendedResponseCode`), `CAA`, `SVCB`/`HTTPS`, `DNSTCPFramer`, mDNS/LLMNR routing; `TLSAlert`, `HelloRetryRequest`, `keyShareGroups`; X.509 `keyUsage`, `extendedKeyUsage`, `subjectKeyIdentifier`, `authorityKeyIdentifier`, `basicConstraintsPathLength`; `ICMPv4`/`ICMPv6` checksum validation.
- **On-demand protocols**: `WireGuard`, `RADIUS`, `SIP`, `GTPv1` (chaining to inner IPv4/IPv6), `BFD`, `Syslog`, `NetFlow`, `SFlow`, `BGPMessage`, and `ModbusTCPMessage`.

## [0.2.0] — 2026-07-10

Deepens the decode pipeline for network-monitoring consumers: uniform L4
protocol identity, ICMP error correlation, structured DNS answers, and a
TLS/X.509 path. Now builds and tests on Linux as well as macOS.

### Added

- **Consumer-driven API updates.** Six additions requested by downstream
  projects (SwiftBeat, SwiftFlow):
  - *Checksum validation* — `IPv4.isChecksumValid`, `TCP`/`UDP.isChecksumValid(source:destination:)`
    (IPv4 and IPv6 overloads), and `Packet.isTransportChecksumValid` /
    `isNetworkChecksumValid` (also on `DecodedStack`). A zero UDP checksum is
    valid over IPv4.
  - *Decode-once ergonomics* — `DecodedStack` gains `linkFlow` / `networkFlow` /
    `transportFlow` / `connectionKey` and checksum accessors, so a consumer can
    wrap the fast path without re-boxing.
  - *Stateless app-layer framers* — `HTTPFramer` (request/response head, header
    fields, body framing: Content-Length / chunked / until-close) and SSH
    `SSHIdentification` (banner) + `SSHKEXInit` (the ten algorithm name-lists),
    as pure decoders over a buffer.
  - *Fingerprints* — JA4 / JA4S on the TLS hellos, HASSH / HASSH-Server on the
    SSH KEXINIT, and `ConnectionKey.communityID(proto:seed:)` /
    `Packet.communityID(seed:)` (Community ID v1, verified against the spec's
    reference vector). `ConnectionKey` now canonicalizes its network and
    transport flows together, fixing address↔port pairing for both directions.
  - *Defrag round-trip* — `IPDefragmenter.process(_ CapturedPacket)` returns a
    reassembled `CapturedPacket` (bare-IP, link type `.raw`, timestamp carried
    over) so it flows through the capture pipeline.
  - *Typed address round-trips* — `IPv4Address(string:)` / `IPv6Address(string:)`
    (pure-Swift, with `::` compression and embedded IPv4) and `IPv4Address.bytes`.
- **Layer breadth (Phase 13).** Structured **Neighbor Discovery** (Router/
  Neighbor Solicitation & Advertisement, Redirect, with link-layer-address,
  prefix-information, and MTU options) and **MLDv1/v2** (queries and
  multicast-address records) as `ICMPv6` accessors; **CDP** (Cisco Discovery
  Protocol TLVs, auto-routed from LLC/SNAP with the Cisco OUI); **EAP**
  (message bodies, auto-routed from EAPOL); **OSPFv2** (common header + Hello).
  A wireless stack — **Radiotap** (channel frequency, antenna signal) chaining
  to **802.11** (`Dot11`: frame control, type/subtype, addresses, DS flags;
  data frames route to LLC) — wired to `DLT_IEEE802_11` and
  `DLT_IEEE802_11_RADIO`. `SerializableLayer` conformances added for VLAN
  (`Dot1Q`), GRE, VXLAN, DHCPv4/v6, and NTP, so more of the decoded protocols
  round-trip. (SIP/RADIUS/GTP/sFlow/BFD and OSPFv3 remain on-demand additions.)
- **Allocation-free fast path (Phase 12).** `StackDecoder` decodes the common
  stack (Ethernet, loopback, IPv4/IPv6, ARP, TCP, UDP, ICMPv4/v6) into concrete
  value slots on a reusable `DecodedStack`, with no `any Layer` boxing and no
  per-packet array allocation — about **2× faster** than `Packet.decode` on
  Ethernet/IPv4/TCP (~2.2M vs ~1.1M packets/sec on Apple Silicon). Layers
  outside the fast set fall back to the registry and collect in
  `DecodedStack.overflow`, so results always match `Packet.decode` (verified by
  a fuzz-parity test). The hot decoders now share one implementation between
  the boxed and unboxed paths via a `decodeValue` returning `(Self, NextDecode)`.
  A dependency-free `packet-bench` executable reports the numbers.
- **Pure-Swift capture files (Phase 11).** `CaptureFileReader` and
  `CaptureFileWriter` read and write both classic pcap (either byte order,
  microsecond or nanosecond timestamps) and pcapng (SHB/IDB/EPB/SPB blocks,
  per-interface link types and `if_tsresol` resolutions) with no libpcap
  dependency — the reader conforms to `PacketSource` like the rest of the
  library and tolerates a truncated tail. `CaptureFile.read(_:)` /
  `detectFormat(_:)` are lower-level entry points. The libpcap-backed
  `PcapFileReader`/`PcapFileWriter` remain. Verified round-trip against
  libpcap both ways, and the output is read by `tcpdump`.
- **Reassembly (Phase 10).** `IPDefragmenter` reassembles fragmented IPv4 and
  IPv6 datagrams (keyed by src/dst/id/proto, overlap first-fragment-wins, with
  byte/fragment/time caps) and re-decodes the result; IPv6 fragment extension
  headers now decode as an `IPv6Fragment` layer. `TCPReassembler` turns TCP
  segments into ordered, per-direction (`TCPStreamKey`) byte streams —
  handling out-of-order delivery, retransmits and overlaps, 32-bit sequence
  wraparound, mid-stream capture, gap reporting, and FIN/RST teardown — and
  returns `[TCPSegmentDelivery]`. `TLSStreamAssembler` layers TLS parsing on
  top, emitting `TLSHandshakeEvent`s so a ClientHello/ServerHello/certificate
  chain is recovered even when it spans many segments. All three are actors.
- **Linux support.** The package builds and passes its full test suite on
  Linux (Swift 6 + `libpcap-dev`) with no API changes: CryptoKit is replaced
  by swift-crypto via conditional import (Linux only — macOS binaries still
  link the system CryptoKit), Dispatch is imported explicitly, and pcap
  `timeval` fields use the portable `time_t`/`suseconds_t` typedefs. The
  `Cpcap` system library now carries apt/yum/brew provider hints, and CI
  exercises macOS and `swift:6.0`/`6.1` Linux containers.
- **Capture plumbing (Phase 9).** `LiveCapture.statistics()` (received/dropped
  counters via `pcap_stats`) and `send(_:)` (frame injection via
  `pcap_inject`); `CaptureConfig` gains `monitorMode` (RFMON) and `bufferSize`.
  A `Flow`/`Endpoint` model with `Packet.linkFlow` / `networkFlow` /
  `transportFlow` and a canonical `ConnectionKey` that folds both directions
  of a conversation into one key. `Packet.hexDump()` / `Data.hexDump()` with a
  per-layer legend, surfaced as `dump-pcap -x`.
- **Native AF_PACKET capture (Linux).** `AFPacketCapture` reads from a
  memory-mapped `TPACKET_V3` RX ring (with a plain-socket fallback), with
  promiscuous mode, nanosecond timestamps, injection, `PACKET_STATISTICS`,
  and — the reason to use it over libpcap — kernel `PACKET_FANOUT` so several
  captures on one interface share its traffic across cores. Filters keep
  tcpdump syntax (compiled by libpcap, attached via `SO_ATTACH_FILTER`). The
  kernel struct handling, including the ring's block/frame walk, lives in a
  new `CLinuxPacket` C shim; the internal `CaptureEngine` seam lets
  `PacketSequence` drive either backend.
- **OUI vendor lookup.** A separate opt-in `SwiftPacketOUI` library adds
  `MACAddress.vendor` and `OUIDatabase`, resolving MAC prefixes to registered
  vendors from the IEEE registry with correct longest-prefix (MA-L/MA-M/MA-S)
  semantics. The table is a generated, memory-mapped binary resource.
- **`live-dump` example** — live capture printing per-packet summaries with
  OUI-annotated MAC addresses.
- A full GoPacket parity gap analysis and roadmap (Phases 9–14) lives in
  `Docs/GoPacketParity.md`; this release completes Phase 14.

- **Uniform IP protocol access.** `Packet.ipProtocol` reads the L4 protocol
  number from either IP version; `IPv6.proto` aliases `nextHeader` to match
  IPv4's field name. `IPProtocol` gains the common IANA constants
  (IGMP/GRE/ESP/AH/OSPF/SCTP/…) and renders names via
  `CustomStringConvertible` — unknown numbers keep their raw identity instead
  of collapsing into "other".
- **ICMP enrichment.** Echo `identifier`/`sequenceNumber` on both families,
  `typeName`, `isError`, `nextHopMTU` (v4 frag-needed) and `mtu` (v6
  packet-too-big). Error messages expose the embedded quoted packet:
  `quotedData`, `quotedPacket(using:)` for a full decode, and `quotedFlow` —
  a lenient 5-tuple parse that recovers addresses, protocol, and ports even
  from RFC-minimum truncated quotes (where a full TCP decode cannot).
- **Structured DNS answers.** `DNSResourceRecord` decodes TXT strings, MX,
  SRV, and SOA rdata (`DNSMXRecord`/`DNSSRVRecord`/`DNSSOARecord`), is now
  `Hashable`, and offers `typeName` ("A", "AAAA", RFC 3597 `TYPEn` fallback)
  plus `rdataDescription`. `DNS.responseCodeName` names rcodes ("NOERROR",
  "NXDOMAIN", …).
- **TLS decoding.** A `TLS` layer parsing records and plaintext handshake
  content: `TLSClientHello` (SNI, ALPN, cipher suites, groups, point formats,
  supported versions, signature algorithms, and JA3 with GREASE handling),
  `TLSServerHello` (cipher, ALPN, negotiated version, JA3S), and TLS ≤ 1.2
  `Certificate` chains. TCP payloads that begin with a well-formed record
  header route to TLS automatically; `TLSDecoder.parse(_:)` works standalone
  on reassembled streams and reports truncation via `TLS.isTruncated`.
- **X.509 certificate parsing.** `X509Certificate(der:)` over a new internal
  DER reader: version, serial, subject/issuer distinguished names, validity,
  signature/public-key algorithms, key size, subject alternative names,
  basic constraints, and SHA-256/SHA-1 fingerprints.
- **GoPacket layer parity (the practical set).** Twenty-three new decoders,
  all wired into `DecoderRegistry.standard`:
  - *Link:* 802.1Q VLAN (`Dot1Q`, including Q-in-Q), MPLS label stacks,
    802.2 LLC with SNAP, STP BPDUs, LLDP TLVs, EAPOL. Ethernet now chains
    802.3 length-framed payloads to LLC instead of stopping.
  - *Capture link types:* Linux SLL (`tcpdump -i any` files) and BSD/macOS
    `pflog`, with `LinkType.linuxSLL`/`.pflog` mappings.
  - *Tunnels:* GRE (checksum/key/sequence flags), VXLAN, EtherIP, ERSPAN
    Type II, PPPoE and PPP — each chains to its inner Ethernet/IP layers, so
    e.g. `IPv4 | GRE | ERSPAN | Ethernet | IPv4 | UDP | DNS` decodes fully.
  - *IP transports:* IGMP (v1–v3 with group records), IPsec ESP and AH (AH
    chains through to the protected payload), SCTP (common header + chunks),
    UDP-Lite, VRRP v2/v3.
  - *UDP applications:* DHCPv4 (options, message type, requested address,
    lease), DHCPv6 (options), NTP (stratum, mode, timestamps as `Date`).
    UDP now routes ports 67/68, 546/547, 123, and 4789 (VXLAN) in addition
    to 53.

## [0.1.0] — 2026-07-03

The first tagged release: a complete capture → decode → serialize → filter
pipeline for macOS, written in Swift 6 with complete concurrency checking.

### Added

- **Capture & file I/O.** Live capture (`LiveCapture`) and `.pcap` reading
  (`PcapFileReader`) and writing (`PcapFileWriter`) over libpcap, delivered as a
  backpressured `AsyncSequence`. Interface enumeration via `Devices`.
- **Decoding model.** A bounds-checked, throwing `ByteReader`; a `Layer` /
  `LayerType` / `Packet` model; and a value-type `DecoderRegistry` that drives a
  decode chain. Decoding never traps — malformed input yields a `DecodeFailure`
  layer, unknown protocols an opaque `Payload`.
- **Protocol decoders.** Ethernet, BSD loopback, IPv4, IPv6, ARP, TCP, UDP,
  ICMPv4/v6, and DNS (including compressed-name resolution), wired together in
  `DecoderRegistry.standard`.
- **Serialization.** A prepend-model `SerializeBuffer` with `SerializableLayer`
  conformances, automatic length fix-up, and Internet-checksum computation for
  the IPv4 header and the TCP/UDP pseudo-header.
- **Filtering.** BPF filters compiled and applied in-kernel via
  `LiveCapture.setFilter(_:)` / `PcapFileReader.setFilter(_:)`, or evaluated in
  userspace via `BPFProgram` (no privileges required).
- **Lazy decoding.** `CapturedPacket.lazyLayers(using:)` and
  `firstLayer(_:using:)` decode only as far as needed.
- **Tooling.** `list-interfaces` and `dump-pcap` example executables, a DocC
  catalog, and a fuzz/hardening test suite.

[0.1.0]: https://github.com/yourname/SwiftPacket/releases/tag/0.1.0
