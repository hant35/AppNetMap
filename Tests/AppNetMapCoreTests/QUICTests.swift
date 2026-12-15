import CryptoKit
import XCTest
@testable import AppNetMapCore

final class QUICTests: XCTestCase {
    func hex(_ s: String) -> [UInt8] { QUICInitial.hex(s) }

    /// RFC 9001 appendix A.1 and A.2.
    func testVersion1KeysMatchRFC() throws {
        let keys = try XCTUnwrap(QUICInitial.clientKeys(connectionID: hex("8394c8f03e515708"), version: 1))
        XCTAssertEqual(keys.key, hex("1f369613dd76d5467730efcbe3b1a22d"))
        XCTAssertEqual(keys.iv, hex("fa044b2f42a3fd3b46fb255c"))
        XCTAssertEqual(keys.hp, hex("9f50449e04a0e810283a1e9933adedd2"))
        let mask = try XCTUnwrap(QUICInitial.headerMask(hp: keys.hp, sample: hex("d1b1c98dd7689fb8ec11d242b123dc9b")))
        XCTAssertEqual(Array(mask.prefix(5)), hex("437b9aec36"))
    }

    /// RFC 9369 appendix A.1.
    func testVersion2KeysMatchRFC() throws {
        let keys = try XCTUnwrap(QUICInitial.clientKeys(connectionID: hex("8394c8f03e515708"), version: 0x6b3343cf))
        XCTAssertEqual(keys.key, hex("8b1a0bc121284290a29e0971b5cd045d"))
        XCTAssertEqual(keys.iv, hex("91f73e2351d8fa91660e909f"))
        XCTAssertEqual(keys.hp, hex("45b95e15235d6f45a6b19cbcb0294ba9"))
    }

    /// Builds a protected client Initial the way RFC 9001 section 5 describes.
    func initial(version: UInt32, dcid: [UInt8], packetNumber: UInt8, frames: [UInt8]) throws -> [UInt8] {
        let keys = try XCTUnwrap(QUICInitial.clientKeys(connectionID: dcid, version: version))
        let type: UInt8 = version == 1 ? 0 : 1
        var plain = frames
        plain += [UInt8](repeating: 0, count: max(0, 1100 - plain.count))     // PADDING
        let length = 1 + plain.count + 16                                      // 1-byte packet number
        var header: [UInt8] = [0xc0 | type << 4] + withUnsafeBytes(of: version.bigEndian, Array.init)
        header += [UInt8(dcid.count)] + dcid + [0] + [0]                       // no SCID, no token
        header += [0x40 | UInt8(length >> 8), UInt8(length & 0xff), packetNumber]
        var nonce = keys.iv; nonce[11] ^= packetNumber
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: keys.key), nonce: AES.GCM.Nonce(data: nonce), authenticating: header)
        var packet = header + box.ciphertext + box.tag
        let pnOffset = header.count - 1
        let mask = try XCTUnwrap(QUICInitial.headerMask(hp: keys.hp, sample: packet[(pnOffset + 4)..<(pnOffset + 20)]))
        packet[0] ^= mask[0] & 0x0f
        packet[pnOffset] ^= mask[1]
        return packet
    }

    func crypto(_ offset: Int, _ data: ArraySlice<UInt8>) -> [UInt8] {
        [0x06, 0x40 | UInt8(offset >> 8), UInt8(offset & 0xff), 0x40 | UInt8(data.count >> 8), UInt8(data.count & 0xff)] + data
    }

    func testReadsScatteredClientHelloOverTwoPackets() throws {
        let hello = Array(SnifferTests.hello.dropFirst(5))      // QUIC carries the handshake message without TLS records
        let dcid = hex("0011223344556677")
        for version: UInt32 in [1, 0x6b3343cf] {
            let one = try initial(version: version, dcid: dcid, packetNumber: 0,
                                  frames: [0x01] + crypto(120, hello[120..<200]) + [0, 0] + crypto(0, hello[0..<120]))
            let two = try initial(version: version, dcid: dcid, packetNumber: 1,
                                  frames: [0x02, 0, 0, 0, 0] + crypto(200, hello[200...]))   // with an ACK first
            XCTAssertTrue(QUICInitial.looksLikeInitial(one))
            XCTAssertEqual(QUICInitial.cryptoFrames(one)?.map(\.offset), [120, 0])

            var packet = Packet(source: IPAddress("192.168.1.5")!, destination: IPAddress("123.30.242.10")!,
                                sourcePort: 50000, destinationPort: 443, transport: .udp, payload: one[...])
            var tracker = FlowTracker()
            XCTAssertNil(tracker.handle(packet))
            packet = Packet(source: packet.source, destination: packet.destination, sourcePort: 50000, destinationPort: 443,
                            transport: .udp, payload: two[...])
            XCTAssertEqual(tracker.handle(packet), .tls(remote: IPAddress("123.30.242.10")!, remotePort: 443, localPort: 50000, name: "tuoitre.vn"))
        }
    }

    func testRejectsTamperingAndOtherTraffic() throws {
        var packet = try initial(version: 1, dcid: hex("0102030405060708"), packetNumber: 0,
                                 frames: crypto(0, SnifferTests.hello.dropFirst(5)[...]))
        packet[packet.count - 1] ^= 1
        XCTAssertNil(QUICInitial.cryptoFrames(packet))
        XCTAssertFalse(QUICInitial.looksLikeInitial([0x40, 1, 2, 3, 4, 5]))               // short header
        XCTAssertFalse(QUICInitial.looksLikeInitial([0xc0, 0xff, 0, 0, 0x1d]))            // draft version
    }
}
