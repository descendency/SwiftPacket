import Foundation
import Testing
import SwiftPacketCore

@Suite("MIMESniffer — payload signatures")
struct MIMESnifferTests {
    @Test("MIMESniffer identifies common binary, archive, executable, and text signatures")
    func mimeSniffer() {
        #expect(MIMESniffer.sniff(Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) == "image/png")
        #expect(MIMESniffer.sniff(Data([0xFF, 0xD8, 0xFF, 0xE0])) == "image/jpeg")
        #expect(MIMESniffer.sniff(Data([0x25, 0x50, 0x44, 0x46, 0x2D])) == "application/pdf")
        #expect(MIMESniffer.sniff(Data([0x50, 0x4B, 0x03, 0x04])) == "application/zip")
        #expect(MIMESniffer.sniff(Data([0x1F, 0x8B, 0x08])) == "application/gzip")
        #expect(MIMESniffer.sniff(Data([0x7F, 0x45, 0x4C, 0x46])) == "application/x-executable")
        #expect(MIMESniffer.sniff(Data([0x4D, 0x5A, 0x90, 0x00])) == "application/x-dosexec")
        #expect(MIMESniffer.sniff(Data([0xCF, 0xFA, 0xED, 0xFE])) == "application/x-mach-binary")
        #expect(MIMESniffer.sniff(Data([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00])) == "application/wasm")
        #expect(MIMESniffer.sniff(Data("  \r\n<!DOCTYPE html><html>".utf8)) == "text/html")
        #expect(MIMESniffer.sniff(Data("<?xml version=\"1.0\"?>".utf8)) == "text/xml")
        #expect(MIMESniffer.sniff(Data("-----BEGIN CERTIFICATE-----\nMII".utf8)) == "application/x-pem-file")
        #expect(MIMESniffer.sniff(Data("hello plain text\n".utf8)) == "text/plain")
        #expect(MIMESniffer.sniff(Data([0x00, 0x01, 0x02, 0xFF, 0xFE])) == nil)
        #expect(MIMESniffer.sniff(Data()) == nil)
    }

    @Test("shared signatures are told apart by what follows them", arguments: [
        ([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52], "application/java-vm"),
        ([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2], "application/x-mach-binary"),
        ([0, 0, 0, 24] + Array("ftypheic".utf8), "image/heic"),
        ([0, 0, 0, 24] + Array("ftypmif1".utf8), "image/heif"),
        ([0, 0, 0, 24] + Array("ftypavif".utf8), "image/avif"),
        ([0, 0, 0, 24] + Array("ftypisom".utf8), "video/mp4"),
        ([0, 0, 0, 24] + Array("ftyp".utf8), "video/mp4"),
    ] as [([UInt8], String)])
    func sharedSignatures(bytes: [UInt8], type: String) {
        #expect(MIMESniffer.sniff(bytes) == type)
    }
}
