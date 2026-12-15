import CPcap
import XCTest
@testable import AppNetMapCore

final class SnifferTests: XCTestCase {
    /// Sent by `openssl s_client -servername tuoitre.vn`.
    static let hello = [UInt8](Data(base64Encoded: "FgMBATcBAAEzAwN9aYWQTHujZ9nygJvzf3W7TqZQE8uc8b9UvdkK3dulsiC++InsPe6PIIMveU5NyLLzPN1WD6IWmgvbrqHQovE12QA+EwITAxMBwCzAMACfzKnMqMyqwCvALwCewCTAKABrwCPAJwBnwArAFAA5wAnAEwAzAJ0AnAA9ADwANQAvAP8BAACsAAAADwANAAAKdHVvaXRyZS52bgALAAQDAAECAAoAFgAUAB0AFwAeABkAGAEAAQEBAgEDAQQAIwAAABYAAAAXAAAADQAqACgEAwUDBgMIBwgICAkICggLCAQIBQgGBAEFAQYBAwMDAQMCBAIFAgYCACsACQgDBAMDAwIDAQAtAAIBAQAzACYAJAAdACDR2KFDDB4jkYuHbNbuuemOWZb+FL31CsGMnQuKH+WlLg==")!)
    /// Answer to `cdn.tuoitre.vn A`: a CNAME to the CDN, then four addresses.
    static let dns = [UInt8](Data(base64Encoded: "o6OBgAABAAUAAAAAA2Nkbgd0dW9pdHJlAnZuAAABAAHADAAFAAEAAAEsABoLY2RuLXR1b2l0cmUDY2RuB3ZjY2xvdWTAGMAsAAEAAQAAASwABHse1xLALAABAAEAAAEsAAR7Htc3wCwAAQABAAABLAAEex7yCsAsAAEAAQAAASwABHse8g0=")!)

    func testClientHello() {
        XCTAssertTrue(ClientHello.starts(Self.hello))
        XCTAssertEqual(ClientHello.serverName(Self.hello), .serverName("tuoitre.vn"))
        XCTAssertEqual(ClientHello.serverName(Array(Self.hello.prefix(200))), .incomplete)
        XCTAssertEqual(ClientHello.serverName([0x17, 0x03, 0x03, 0, 1, 0]), .notClientHello)
        // The same hello split over two TLS records.
        let body = Array(Self.hello.dropFirst(5))
        let split = [0x16, 0x03, 0x01, 0, 100] + body.prefix(100) + [0x16, 0x03, 0x01, UInt8((body.count - 100) >> 8), UInt8((body.count - 100) & 255)] + body.dropFirst(100)
        XCTAssertEqual(ClientHello.serverName(split), .serverName("tuoitre.vn"))
    }

    func testDNSAnswer() {
        let answer = DNSResponse.addresses(Self.dns)
        XCTAssertEqual(answer?.name, "cdn.tuoitre.vn")
        XCTAssertEqual(answer?.addresses.map(\.description), ["123.30.215.18", "123.30.215.55", "123.30.242.10", "123.30.242.13"])
        var query = Self.dns; query[2] &= 0x7f
        XCTAssertNil(DNSResponse.addresses(query))
        XCTAssertNil(DNSResponse.addresses(Array(Self.dns.prefix(40))))
    }

    func testCleansNames() {
        XCTAssertEqual(DomainName.clean("WWW.Example.COM."), "www.example.com")
        XCTAssertNil(DomainName.clean("1.2.3.4"))
        XCTAssertNil(DomainName.clean("bad name.com"))
        XCTAssertNil(DomainName.clean("localhost"))
    }

    private func ethernetTCP(_ payload: [UInt8], seq: UInt32, v6: Bool = false) -> [UInt8] {
        var tcp: [UInt8] = [0xd4, 0x31, 0x01, 0xbb] + withUnsafeBytes(of: seq.bigEndian, Array.init) + [0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]
        tcp += payload
        if v6 {
            let src = Array(repeating: UInt8(0x20), count: 15) + [1], dst = [0x26, 0x06] + Array(repeating: UInt8(0), count: 13) + [2]
            let ip: [UInt8] = [0x60, 0, 0, 0, UInt8(tcp.count >> 8), UInt8(tcp.count & 255), 6, 64] + src + dst
            return Array(repeating: 0, count: 12) + [0x86, 0xdd] + ip + tcp
        }
        let total = 20 + tcp.count
        let ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 255), 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 168, 1, 5, 14, 225, 10, 29]
        return Array(repeating: 0, count: 12) + [0x08, 0x00] + ip + tcp
    }

    func testTracksHelloAcrossSegments() throws {
        var tracker = FlowTracker()
        let first = Array(Self.hello.prefix(150)), rest = Array(Self.hello.dropFirst(150))
        let a = try XCTUnwrap(Packet.decode(ethernetTCP(first, seq: 1000), linkType: Packet.LinkType.ethernet))
        XCTAssertEqual(a.destination.description, "14.225.10.29")
        XCTAssertEqual(a.destinationPort, 443)
        XCTAssertNil(tracker.handle(a))
        XCTAssertNil(tracker.handle(a))                       // retransmission
        let b = try XCTUnwrap(Packet.decode(ethernetTCP(rest, seq: 1150), linkType: Packet.LinkType.ethernet))
        XCTAssertEqual(tracker.handle(b), .tls(remote: IPAddress("14.225.10.29")!, remotePort: 443, localPort: 54321, name: "tuoitre.vn"))

        let v6 = try XCTUnwrap(Packet.decode(ethernetTCP(Self.hello, seq: 7, v6: true), linkType: Packet.LinkType.ethernet))
        XCTAssertEqual(v6.destination.description, "2606::2")
        if case .tls(_, _, _, let name) = tracker.handle(v6) { XCTAssertEqual(name, "tuoitre.vn") } else { XCTFail() }
    }

    func testPrefersOwnHelloThenDNS() {
        let sniffer = DomainSniffer()
        let ip = IPAddress("123.30.215.18")!
        sniffer.record(.dns(name: "cdn.tuoitre.vn", addresses: [ip]))
        XCTAssertEqual(sniffer.name(remote: ip, remotePort: 443, localPort: 1)?.name, "cdn.tuoitre.vn")
        sniffer.record(.tls(remote: ip, remotePort: 443, localPort: 2, name: "tuoitre.vn"))
        XCTAssertEqual(sniffer.name(remote: ip, remotePort: 443, localPort: 2)?.name, "tuoitre.vn")
        XCTAssertEqual(sniffer.name(remote: ip, remotePort: 443, localPort: 1)?.source, .dns)
        XCTAssertNil(sniffer.name(remote: IPAddress("1.1.1.1")!, remotePort: 443, localPort: 1))
        let other = IPAddress("14.225.10.29")!
        sniffer.record(.tls(remote: other, remotePort: 443, localPort: 3, name: "amcdn.vn"))
        XCTAssertEqual(sniffer.name(remote: other, remotePort: 443, localPort: 4)?.source, .tlsSameAddress)
    }

    func testFilterCompiles() {
        for link in [DLT_EN10MB, DLT_NULL, DLT_RAW] {
            let handle = pcap_open_dead(link, 65535)!
            defer { pcap_close(handle) }
            var program = bpf_program()
            XCTAssertEqual(pcap_compile(handle, &program, DomainSniffer.filter, 1, PCAP_NETMASK_UNKNOWN), 0, String(cString: pcap_geterr(handle)))
            pcap_freecode(&program)
        }
    }

    /// Runs only after access was granted (the app's "Allow…" button), since that needs a password.
    func testLiveCaptureSeesServerName() throws {
        let sniffer = DomainSniffer()
        sniffer.update(enabled: true, force: true)
        guard case .running(let interfaces) = sniffer.status, !interfaces.isEmpty else {
            throw XCTSkip("No packet capture permission: \(sniffer.status)")
        }
        defer { sniffer.update(enabled: false) }
        Thread.sleep(forTimeInterval: 0.5)
        let curl = Process()
        curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        curl.arguments = ["-s", "-o", "/dev/null", "-w", "%{remote_ip} %{local_port}", "--http1.1", "https://tuoitre.vn/"]
        let pipe = Pipe(); curl.standardOutput = pipe
        try curl.run(); curl.waitUntilExit()
        let parts = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).split(separator: " ")
        let ip = try XCTUnwrap(IPAddress(String(parts[0]))), localPort = try XCTUnwrap(Int(parts[1]))
        Thread.sleep(forTimeInterval: 0.5)
        let found = sniffer.name(remote: ip, remotePort: 443, localPort: localPort)
        XCTAssertEqual(found?.name, "tuoitre.vn")
        XCTAssertEqual(found?.source, .tls)
    }
}

/// Feeds a saved capture through the tracker: `ANM_PCAP=/path/file.pcap swift test --filter Offline`.
final class OfflineCaptureTests: XCTestCase {
    func testOfflineCapture() throws {
        guard let path = ProcessInfo.processInfo.environment["ANM_PCAP"] else { throw XCTSkip("ANM_PCAP is not set") }
        var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        let handle = try XCTUnwrap(pcap_open_offline(path, &error), String(cString: error))
        defer { pcap_close(handle) }
        let link = pcap_datalink(handle)
        var tracker = FlowTracker()
        var header: UnsafeMutablePointer<pcap_pkthdr>?, data: UnsafePointer<UInt8>?
        var packets = 0, decoded = 0
        while pcap_next_ex(handle, &header, &data) == 1, let header, let data {
            packets += 1
            let bytes = Array(UnsafeBufferPointer(start: data, count: Int(header.pointee.caplen)))
            guard let packet = Packet.decode(bytes, linkType: link) else { continue }
            decoded += 1
            if let finding = tracker.handle(packet) { print("FOUND", finding) }
        }
        print("packets \(packets) decoded \(decoded)")
    }
}
