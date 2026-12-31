/// The information elements that IANA registers for IPFIX. NetFlow 9 uses the same numbers for the
/// first ones. Each entry is the number, a letter for the type and the name.
enum IPFIXRegistry {
    static let elements: [UInt16: (type: Character, name: String)] = {
        var result: [UInt16: (Character, String)] = [:]
        for item in source.split(whereSeparator: \.isWhitespace) {
            let digits = item.prefix { $0.isNumber }
            let rest = item[digits.endIndex...]
            if let number = UInt16(digits), let type = rest.first { result[number] = (type, String(rest.dropFirst())) }
        }
        return result
    }()

    private static let source = """
        1uoctetDeltaCount 2upacketDeltaCount 3udeltaFlowCount 4uprotocolIdentifier 5uipClassOfService 6utcpControlBits
        7usourceTransportPort 8AsourceIPv4Address 9usourceIPv4PrefixLength 10uingressInterface
        11udestinationTransportPort 12AdestinationIPv4Address 13udestinationIPv4PrefixLength 14uegressInterface
        15AipNextHopIPv4Address 16ubgpSourceAsNumber 17ubgpDestinationAsNumber 18AbgpNextHopIPv4Address
        19upostMCastPacketDeltaCount 20upostMCastOctetDeltaCount 21uflowEndSysUpTime 22uflowStartSysUpTime
        23upostOctetDeltaCount 24upostPacketDeltaCount 25uminimumIpTotalLength 26umaximumIpTotalLength
        27PsourceIPv6Address 28PdestinationIPv6Address 29usourceIPv6PrefixLength 30udestinationIPv6PrefixLength
        31uflowLabelIPv6 32uicmpTypeCodeIPv4 33uigmpType 34usamplingInterval 35usamplingAlgorithm 36uflowActiveTimeout
        37uflowIdleTimeout 38uengineType 39uengineId 40uexportedOctetTotalCount 41uexportedMessageTotalCount
        42uexportedFlowRecordTotalCount 43Aipv4RouterSc 44AsourceIPv4Prefix 45AdestinationIPv4Prefix 46umplsTopLabelType
        47AmplsTopLabelIPv4Address 48usamplerId 49usamplerMode 50usamplerRandomInterval 51uclassId 52uminimumTTL
        53umaximumTTL 54ufragmentIdentification 55upostIpClassOfService 56msourceMacAddress 57mpostDestinationMacAddress
        58uvlanId 59upostVlanId 60uipVersion 61uflowDirection 62PipNextHopIPv6Address 63PbgpNextHopIPv6Address
        64uipv6ExtensionHeaders 70omplsTopLabelStackSection 71omplsLabelStackSection2 72omplsLabelStackSection3
        73omplsLabelStackSection4 74omplsLabelStackSection5 75omplsLabelStackSection6 76omplsLabelStackSection7
        77omplsLabelStackSection8 78omplsLabelStackSection9 79omplsLabelStackSection10 80mdestinationMacAddress
        81mpostSourceMacAddress 82sinterfaceName 83sinterfaceDescription 84ssamplerName 85uoctetTotalCount
        86upacketTotalCount 87uflagsAndSamplerId 88ufragmentOffset 89uforwardingStatus 90omplsVpnRouteDistinguisher
        91umplsTopLabelPrefixLength 92usrcTrafficIndex 93udstTrafficIndex 94sapplicationDescription 95oapplicationId
        96sapplicationName 98upostIpDiffServCodePoint 99umulticastReplicationFactor 100sclassName
        101uclassificationEngineId 102ulayer2packetSectionOffset 103ulayer2packetSectionSize 104olayer2packetSectionData
        128ubgpNextAdjacentAsNumber 129ubgpPrevAdjacentAsNumber 130AexporterIPv4Address 131PexporterIPv6Address
        132udroppedOctetDeltaCount 133udroppedPacketDeltaCount 134udroppedOctetTotalCount 135udroppedPacketTotalCount
        136uflowEndReason 137ucommonPropertiesId 138uobservationPointId 139uicmpTypeCodeIPv6 140PmplsTopLabelIPv6Address
        141ulineCardId 142uportId 143umeteringProcessId 144uexportingProcessId 145utemplateId 146uwlanChannelId
        147swlanSSID 148uflowId 149uobservationDomainId 150SflowStartSeconds 151SflowEndSeconds
        152LflowStartMilliseconds 153LflowEndMilliseconds 154MflowStartMicroseconds 155MflowEndMicroseconds
        156NflowStartNanoseconds 157NflowEndNanoseconds 158uflowStartDeltaMicroseconds 159uflowEndDeltaMicroseconds
        160LsystemInitTimeMilliseconds 161uflowDurationMilliseconds 162uflowDurationMicroseconds
        163uobservedFlowTotalCount 164uignoredPacketTotalCount 165uignoredOctetTotalCount 166unotSentFlowTotalCount
        167unotSentPacketTotalCount 168unotSentOctetTotalCount 169PdestinationIPv6Prefix 170PsourceIPv6Prefix
        171upostOctetTotalCount 172upostPacketTotalCount 173uflowKeyIndicator 174upostMCastPacketTotalCount
        175upostMCastOctetTotalCount 176uicmpTypeIPv4 177uicmpCodeIPv4 178uicmpTypeIPv6 179uicmpCodeIPv6
        180uudpSourcePort 181uudpDestinationPort 182utcpSourcePort 183utcpDestinationPort 184utcpSequenceNumber
        185utcpAcknowledgementNumber 186utcpWindowSize 187utcpUrgentPointer 188utcpHeaderLength 189uipHeaderLength
        190utotalLengthIPv4 191upayloadLengthIPv6 192uipTTL 193unextHeaderIPv6 194umplsPayloadLength
        195uipDiffServCodePoint 196uipPrecedence 197ufragmentFlags 198uoctetDeltaSumOfSquares 199uoctetTotalSumOfSquares
        200umplsTopLabelTTL 201umplsLabelStackLength 202umplsLabelStackDepth 203umplsTopLabelExp 204uipPayloadLength
        205uudpMessageLength 206uisMulticast 207uipv4IHL 208uipv4Options 209utcpOptions 210opaddingOctets
        211AcollectorIPv4Address 212PcollectorIPv6Address 213uexportInterface 214uexportProtocolVersion
        215uexportTransportProtocol 216ucollectorTransportPort 217uexporterTransportPort 218utcpSynTotalCount
        219utcpFinTotalCount 220utcpRstTotalCount 221utcpPshTotalCount 222utcpAckTotalCount 223utcpUrgTotalCount
        224uipTotalLength 225ApostNATSourceIPv4Address 226ApostNATDestinationIPv4Address 227upostNAPTSourceTransportPort
        228upostNAPTDestinationTransportPort 229unatOriginatingAddressRealm 230unatEvent 231uinitiatorOctets
        232uresponderOctets 233ufirewallEvent 234uingressVRFID 235uegressVRFID 236sVRFname 237upostMplsTopLabelExp
        238utcpWindowScale 239ubiflowDirection 240uethernetHeaderLength 241uethernetPayloadLength
        242uethernetTotalLength 243udot1qVlanId 244udot1qPriority 245udot1qCustomerVlanId 246udot1qCustomerPriority
        247smetroEvcId 248umetroEvcType 249upseudoWireId 250upseudoWireType 251upseudoWireControlWord
        252uingressPhysicalInterface 253uegressPhysicalInterface 254upostDot1qVlanId 255upostDot1qCustomerVlanId
        256uethernetType 257upostIpPrecedence 258LcollectionTimeMilliseconds 259uexportSctpStreamId 260SmaxExportSeconds
        261SmaxFlowEndSeconds 262omessageMD5Checksum 263umessageScope 264SminExportSeconds 265SminFlowStartSeconds
        266oopaqueOctets 267usessionScope 268MmaxFlowEndMicroseconds 269LmaxFlowEndMilliseconds
        270NmaxFlowEndNanoseconds 271MminFlowStartMicroseconds 272LminFlowStartMilliseconds 273NminFlowStartNanoseconds
        274ocollectorCertificate 275oexporterCertificate 276bdataRecordsReliability 277uobservationPointType
        278unewConnectionDeltaCount 279uconnectionSumDurationSeconds 280uconnectionTransactionId
        281PpostNATSourceIPv6Address 282PpostNATDestinationIPv6Address 283unatPoolId 284snatPoolName
        285uanonymizationFlags 286uanonymizationTechnique 287uinformationElementIndex 288sp2pTechnology
        289stunnelTechnology 290sencryptedTechnology 291BbasicList 292TsubTemplateList 293XsubTemplateMultiList
        294ubgpValidityState 295uIPSecSPI 296ugreKey 297unatType 298uinitiatorPackets 299uresponderPackets
        300sobservationDomainName 301uselectionSequenceId 302uselectorId 303uinformationElementId 304uselectorAlgorithm
        305usamplingPacketInterval 306usamplingPacketSpace 307usamplingTimeInterval 308usamplingTimeSpace
        309usamplingSize 310usamplingPopulation 311fsamplingProbability 312udataLinkFrameSize 313oipHeaderPacketSection
        314oipPayloadPacketSection 315odataLinkFrameSection 316omplsLabelStackSection 317omplsPayloadPacketSection
        318uselectorIdTotalPktsObserved 319uselectorIdTotalPktsSelected 320fabsoluteError 321frelativeError
        322SobservationTimeSeconds 323LobservationTimeMilliseconds 324MobservationTimeMicroseconds
        325NobservationTimeNanoseconds 326udigestHashValue 327uhashIPPayloadOffset 328uhashIPPayloadSize
        329uhashOutputRangeMin 330uhashOutputRangeMax 331uhashSelectedRangeMin 332uhashSelectedRangeMax
        333bhashDigestOutput 334uhashInitialiserValue 335sselectorName 336fupperCILimit 337flowerCILimit
        338fconfidenceLevel 339uinformationElementDataType 340sinformationElementDescription 341sinformationElementName
        342uinformationElementRangeBegin 343uinformationElementRangeEnd 344uinformationElementSemantics
        345uinformationElementUnits 346uprivateEnterpriseNumber 347ovirtualStationInterfaceId
        348svirtualStationInterfaceName 349ovirtualStationUUID 350svirtualStationName 351ulayer2SegmentId
        352ulayer2OctetDeltaCount 353ulayer2OctetTotalCount 354uingressUnicastPacketTotalCount
        355uingressMulticastPacketTotalCount 356uingressBroadcastPacketTotalCount 357uegressUnicastPacketTotalCount
        358uegressBroadcastPacketTotalCount 359LmonitoringIntervalStartMilliSeconds
        360LmonitoringIntervalEndMilliSeconds 361uportRangeStart 362uportRangeEnd 363uportRangeStepSize
        364uportRangeNumPorts 365mstaMacAddress 366AstaIPv4Address 367mwtpMacAddress 368uingressInterfaceType
        369uegressInterfaceType 370urtpSequenceNumber 371suserName 372sapplicationCategoryName
        373sapplicationSubCategoryName 374sapplicationGroupName 375uoriginalFlowsPresent 376uoriginalFlowsInitiated
        377uoriginalFlowsCompleted 378udistinctCountOfSourceIPAddress 379udistinctCountOfDestinationIPAddress
        380udistinctCountOfSourceIPv4Address 381udistinctCountOfDestinationIPv4Address
        382udistinctCountOfSourceIPv6Address 383udistinctCountOfDestinationIPv6Address 384uvalueDistributionMethod
        385urfc3550JitterMilliseconds 386urfc3550JitterMicroseconds 387urfc3550JitterNanoseconds 388bdot1qDEI
        389bdot1qCustomerDEI 390uflowSelectorAlgorithm 391uflowSelectedOctetDeltaCount 392uflowSelectedPacketDeltaCount
        393uflowSelectedFlowDeltaCount 394uselectorIDTotalFlowsObserved 395uselectorIDTotalFlowsSelected
        396usamplingFlowInterval 397usamplingFlowSpacing 398uflowSamplingTimeInterval 399uflowSamplingTimeSpacing
        400uhashFlowDomain 401utransportOctetDeltaCount 402utransportPacketDeltaCount 403AoriginalExporterIPv4Address
        404PoriginalExporterIPv6Address 405uoriginalObservationDomainId 406uintermediateProcessId
        407uignoredDataRecordTotalCount 408udataLinkFrameType 409usectionOffset 410usectionExportedOctets
        411odot1qServiceInstanceTag 412udot1qServiceInstanceId 413udot1qServiceInstancePriority
        414mdot1qCustomerSourceMacAddress 415mdot1qCustomerDestinationMacAddress 417upostLayer2OctetDeltaCount
        418upostMCastLayer2OctetDeltaCount 420upostLayer2OctetTotalCount 421upostMCastLayer2OctetTotalCount
        422uminimumLayer2TotalLength 423umaximumLayer2TotalLength 424udroppedLayer2OctetDeltaCount
        425udroppedLayer2OctetTotalCount 426uignoredLayer2OctetTotalCount 427unotSentLayer2OctetTotalCount
        428ulayer2OctetDeltaSumOfSquares 429ulayer2OctetTotalSumOfSquares 430ulayer2FrameDeltaCount
        431ulayer2FrameTotalCount 432ApseudoWireDestinationIPv4Address 433uignoredLayer2FrameTotalCount
        434imibObjectValueInteger 435omibObjectValueOctetString 436omibObjectValueOID 437omibObjectValueBits
        438AmibObjectValueIPAddress 439umibObjectValueCounter 440umibObjectValueGauge 441umibObjectValueTimeTicks
        442umibObjectValueUnsigned 443TmibObjectValueTable 444TmibObjectValueRow 445omibObjectIdentifier
        446umibSubIdentifier 447umibIndexIndicator 448umibCaptureTimeSemantics 449omibContextEngineID 450smibContextName
        451smibObjectName 452smibObjectDescription 453smibObjectSyntax 454smibModuleName 455smobileIMSI 456smobileMSISDN
        457uhttpStatusCode 458usourceTransportPortsLimit 459shttpRequestMethod 460shttpRequestHost 461shttpRequestTarget
        462shttpMessageVersion 463unatInstanceID 464ointernalAddressRealm 465oexternalAddressRealm
        466unatQuotaExceededEvent 467unatThresholdEvent 468shttpUserAgent 469shttpContentType 470shttpReasonPhrase
        471umaxSessionEntries 472umaxBIBEntries 473umaxEntriesPerUser 474umaxSubscribers
        475umaxFragmentsPendingReassembly 476uaddressPoolHighThreshold 477uaddressPoolLowThreshold
        478uaddressPortMappingHighThreshold 479uaddressPortMappingLowThreshold
        480uaddressPortMappingPerUserHighThreshold 481uglobalAddressMappingHighThreshold 482ovpnIdentifier
        483ubgpCommunity 484BbgpSourceCommunityList 485BbgpDestinationCommunityList 486obgpExtendedCommunity
        487BbgpSourceExtendedCommunityList 488BbgpDestinationExtendedCommunityList 489obgpLargeCommunity
        490BbgpSourceLargeCommunityList 491BbgpDestinationLargeCommunityList 492usrhFlagsIPv6 493usrhTagIPv6
        494PsrhSegmentIPv6 495PsrhActiveSegmentIPv6 496BsrhSegmentIPv6BasicList 497osrhSegmentIPv6ListSection
        498usrhSegmentsIPv6Left 499osrhIPv6Section 500usrhIPv6ActiveSegmentType 501usrhSegmentIPv6LocatorLength
        502usrhSegmentIPv6EndpointBehavior 503utransportChecksum 504oicmpHeaderPacketSection 505ugtpuFlags
        506ugtpuMsgType 507ugtpuTEid 508ugtpuSequenceNum 509ugtpuQFI 510ugtpuPduType 511BbgpSourceAsPathList
        512BbgpDestinationAsPathList 513uipv6ExtensionHeaderType 514uipv6ExtensionHeaderCount
        515oipv6ExtensionHeadersFull 516Tipv6ExtensionHeaderTypeCountList 517bipv6ExtensionHeadersLimit
        518uipv6ExtensionHeadersChainLength 519Tipv6ExtensionHeaderChainLengthList 520otcpOptionsFull
        521utcpSharedOptionExID16 522utcpSharedOptionExID32 523BtcpSharedOptionExID16List 524BtcpSharedOptionExID32List
        525oudpSafeOptions 526uudpUnsafeOptions 527uudpExID 528BudpSafeExIDList 529BudpUnsafeExIDList
        530upathDelayMeanDeltaMicroseconds 531upathDelayMinDeltaMicroseconds 532upathDelayMaxDeltaMicroseconds
        533upathDelaySumDeltaMicroseconds
        """
}
