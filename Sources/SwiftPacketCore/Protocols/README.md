# Protocols: where things live

One file per protocol (or per tight family), grouped by domain. Each file
holds the layer type, its `LayerDecoder`, and, at the bottom under
`// MARK: - Serialization`, its `SerializableLayer` conformance if it has one.
Tests mirror this tree under `Tests/SwiftPacketCoreTests/Protocols/`.

| Directory | What goes there | Files |
|---|---|---|
| *(root)* | Types shared by every domain | `ProtocolTypes` (`EtherType`, `IPProtocol`, built-in `LayerType`s), `Addresses` (MAC/IPv4/IPv6 and prefixes), `StandardRegistry` (the standard routing tables, `RawIPDecoder`) |
| `Link/` | Frames below IP: link headers, tags, link-local discovery, capture pseudo-headers | `Ethernet`, `VLAN` (802.1Q), `MPLS`, `ARP`, `Loopback`, `LLC` (+SNAP), `STP`, `LLDP`, `CDP`, `EAPOL`, `EAP`, `PPPoE`, `PPP`, `LinuxSLL` (SLL and SLL2), `PFLog`, `NFLog`, `FDDI`, `VNTag`, `PBB` |
| `Network/` | IP and its control protocols | `IPv4`, `IPv6`, `IPv6Extensions` (Hop-by-Hop, Routing, Destination Options), `IPv6Fragment`, `ICMPv4`, `ICMPv6`, `NDP`, `MLD`, `IGMP` |
| `Transport/` | End-to-end transports carried by IP | `TCP`, `UDP`, `UDPLite`, `SCTP` (+ `crc32c`), `RUDP` |
| `Tunnel/` | Encapsulations that carry another link or network layer | `GRE`, `VXLAN`, `Geneve`, `EtherIP`, `ERSPAN`, `L2TP`, `GTPv1`, `WireGuard` |
| `Wireless/` | 802.11 capture | `Radiotap`, `Dot11` |
| `Routing/` | Routing and router-redundancy protocols | `OSPF`, `BGP`, `BFD`, `VRRP` |
| `Application/` | Application protocols and stateless stream framers, including enterprise, mail, and database protocols | `DNS`, `DHCPv4`, `DHCPv6`, `NTP`, `HTTP`, `HTTP2` (+HPACK), `HTTP3`, `QPACK`, `GRPC`, `WebSocket`, `SFTP`, `SIP` (+TCP framer), `Syslog` (+TCP framer), `CoAP`, `RADIUS`, `SNMP`, `NetFlow`, `SFlow`, `ModbusTCP`, `DNP3`, `SMTP`, `FTP`, `IMAP`, `POP3`, `HTTP` (framers and connections), `MIME`, `MailSignatures`, `SASL`, `SessionDescription`, `NetFlowSession` and `IPFIXRegistry`, `LineFramer` (shared by the line-based framers), `SMB` (messages, and connections with keys), `DCERPC`, `WindowsSecurity` (SIDs and descriptors), `LDAP`, `PostgreSQL` and `MySQL` (framers, and sessions that follow a connection), `RESP` (Redis), `MQTT`, `RFB` (VNC), `IRC`, `XMPP` (a reader of its stream of XML), `RDP` and `RDPEUDP`, `Telnet`, `RemoteShell` (rlogin and rsh), `ONCRPC` with `PortMapper`, `NFSMount`, `NFS` and `NFS4`, `NetBIOS`, `UserInformation` (Ident and Finger), `BitTorrent`, `Gnutella`, `NCP` |
| `Security/` | Cryptographic and authentication protocols, their encodings, and fingerprints | `TLS` (records, hellos, cipher/version names), `DTLS`, `QUIC`, `QUICConnection`, `TLSHandshake`, `TLSDecryption` (SSLKEYLOG), `X509`, `OCSP`, `ASN1`, `SSH`, `SSHConnection`, `Kerberos`, `TACACSPlus`, `NTLM`, `SPNEGO`, `CredSSP`, `ESP`, `AH`, `Fingerprints` (JA3/JA4 family, HASSH, Community ID) |

## Adding a protocol

1. Pick the directory by what the protocol *is*, not by what carries it
   (VRRP rides on IP but is a routing protocol; WireGuard rides on UDP but
   is a tunnel). When torn, choose the layer a reader would look in first.
2. Create `Name.swift` with the layer, its decoder, and (optionally) the
   `SerializableLayer` conformance at the bottom. A new `SerializableLayer`
   also needs a case in
   `Tests/SwiftPacketCoreTests/Serialize/RoundTripTests.swift`; a test fails
   until it has one.
3. Declare its `LayerType(builtIn:)` and append it to `LayerType.allBuiltIn`
   (both in `ProtocolTypes.swift`), bump `LayerType.highestBuiltInID`
   (`Decode/LayerType.swift`; `LayerTypeIdentityTests` enforces all three),
   then register its routes in `StandardRegistry.swift`.
4. Add `Tests/SwiftPacketCoreTests/Protocols/<Domain>/NameTests.swift`.

Keep the tree two levels deep: no subdirectories inside a domain.
