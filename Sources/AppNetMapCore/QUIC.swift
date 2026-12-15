import CommonCrypto
import CryptoKit
import Foundation

/// Opens a client's QUIC Initial packets (RFC 9001 section 5, RFC 9369 for version 2).
/// Their keys come from the connection ID written in the packet, so anyone on the path can read
/// them: QUIC only protects them against tampering. They carry the TLS ClientHello.
public enum QUICInitial {
    struct Version {
        let salt: [UInt8]
        let labelPrefix: String
        let initialType: UInt8
    }

    static let versions: [UInt32: Version] = [
        0x0000_0001: Version(salt: hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), labelPrefix: "quic", initialType: 0),
        0x6b33_43cf: Version(salt: hex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), labelPrefix: "quicv2", initialType: 1),
    ]

    public struct Keys: Equatable, Sendable {
        public let key: [UInt8], iv: [UInt8], hp: [UInt8]
    }

    public struct CryptoFrame: Equatable, Sendable {
        public let offset: Int
        public let data: [UInt8]
    }

    /// True if the datagram starts with a QUIC long header of a version we can open.
    public static func looksLikeInitial(_ datagram: some Collection<UInt8>) -> Bool {
        let b = Array(datagram.prefix(5))
        guard b.count == 5, b[0] & 0xc0 == 0xc0 else { return false }
        return versions[b[1...4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }] != nil
    }

    public static func clientKeys(connectionID: [UInt8], version: UInt32) -> Keys? {
        guard let v = versions[version] else { return nil }
        let initial = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: connectionID), salt: v.salt)
        let client = SymmetricKey(data: expandLabel(SymmetricKey(data: Data(initial)), "client in", 32))
        return Keys(key: expandLabel(client, "\(v.labelPrefix) key", 16),
                    iv: expandLabel(client, "\(v.labelPrefix) iv", 12),
                    hp: expandLabel(client, "\(v.labelPrefix) hp", 16))
    }

    /// TLS 1.3 HKDF-Expand-Label with an empty context.
    static func expandLabel(_ secret: SymmetricKey, _ label: String, _ length: Int) -> [UInt8] {
        let full = Array("tls13 \(label)".utf8)
        let info = [UInt8(length >> 8), UInt8(length & 0xff), UInt8(full.count)] + full + [0]
        let out = HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        return out.withUnsafeBytes { Array($0) }
    }

    /// AES-128-ECB of the 16-byte sample, as header protection uses it.
    public static func headerMask(hp: [UInt8], sample: some Collection<UInt8>) -> [UInt8]? {
        let input = Array(sample)
        guard hp.count == 16, input.count == 16 else { return nil }
        var output = [UInt8](repeating: 0, count: 16)
        var written = 0
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                             hp, hp.count, nil, input, input.count, &output, output.count, &written)
        return status == kCCSuccess && written == 16 ? output : nil
    }

    /// The CRYPTO frames of every client Initial packet in one UDP datagram; nil if none could be opened.
    public static func cryptoFrames(_ datagram: some Collection<UInt8>) -> [CryptoFrame]? {
        let d = Array(datagram)
        var frames: [CryptoFrame] = []
        var opened = false
        var at = 0
        // Several packets may share a datagram; each says how long it is.
        while at + 7 <= d.count, d[at] & 0xc0 == 0xc0 {
            let version = d[(at + 1)..<(at + 5)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            guard let v = versions[version] else { break }
            var p = at + 5
            let dcidLength = Int(d[p]); p += 1
            guard dcidLength <= 20, p + dcidLength < d.count else { break }
            let dcid = Array(d[p..<(p + dcidLength)]); p += dcidLength
            let scidLength = Int(d[p]); p += 1
            guard scidLength <= 20 else { break }
            p += scidLength
            let type = (d[at] >> 4) & 0x03
            if type == v.initialType {
                guard let token = varint(d, &p) else { break }
                p += Int(clamping: token)
            }
            guard let length = varint(d, &p), length <= UInt64(d.count) else { break }
            let pnOffset = p, end = p + Int(length)
            guard end <= d.count else { break }
            defer { at = end }
            guard type == v.initialType, let keys = clientKeys(connectionID: dcid, version: version),
                  pnOffset + 4 + 16 <= end, let mask = headerMask(hp: keys.hp, sample: d[(pnOffset + 4)..<(pnOffset + 20)])
            else { continue }
            let first = d[at] ^ (mask[0] & 0x0f)
            let pnLength = Int(first & 0x03) + 1
            guard pnOffset + pnLength + 16 <= end else { continue }
            var header = Array(d[at..<(pnOffset + pnLength)])
            header[0] = first
            var packetNumber: UInt64 = 0
            for i in 0..<pnLength {
                header[pnOffset - at + i] ^= mask[1 + i]
                packetNumber = packetNumber << 8 | UInt64(header[pnOffset - at + i])
            }
            var nonce = keys.iv
            for i in 0..<8 { nonce[11 - i] ^= UInt8(truncatingIfNeeded: packetNumber >> (8 * i)) }
            guard let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                                   ciphertext: d[(pnOffset + pnLength)..<(end - 16)], tag: d[(end - 16)..<end]),
                  let plain = try? AES.GCM.open(box, using: SymmetricKey(data: keys.key), authenticating: header)
            else { continue }
            opened = true
            frames += parseFrames(Array(plain))
        }
        return opened ? frames : nil
    }

    /// Frames a client may put in an Initial packet: PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE.
    static func parseFrames(_ b: [UInt8]) -> [CryptoFrame] {
        var frames: [CryptoFrame] = []
        var i = 0
        while i < b.count {
            let type = b[i]
            i += 1
            switch type {
            case 0x00, 0x01: continue
            case 0x02, 0x03:
                guard varint(b, &i) != nil, varint(b, &i) != nil, let ranges = varint(b, &i), ranges < 256,
                      varint(b, &i) != nil else { return frames }
                for _ in 0..<(ranges * 2 + (type == 0x03 ? 3 : 0)) { guard varint(b, &i) != nil else { return frames } }
            case 0x06:
                guard let offset = varint(b, &i), let length = varint(b, &i), offset < 1 << 20,
                      length <= UInt64(b.count - i) else { return frames }
                frames.append(CryptoFrame(offset: Int(offset), data: Array(b[i..<(i + Int(length))])))
                i += Int(length)
            default: return frames                       // CONNECTION_CLOSE or something unexpected
            }
        }
        return frames
    }

    /// RFC 9000 variable-length integer.
    static func varint(_ b: [UInt8], _ i: inout Int) -> UInt64? {
        guard i < b.count else { return nil }
        let length = 1 << Int(b[i] >> 6)
        guard i + length <= b.count else { return nil }
        var value = UInt64(b[i] & 0x3f)
        for k in 1..<length { value = value << 8 | UInt64(b[i + k]) }
        i += length
        return value
    }

    static func hex(_ text: String) -> [UInt8] {
        var bytes: [UInt8] = []
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            bytes.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }
}

/// Joins CRYPTO frames by offset. Chrome scatters its ClientHello over frames in random order
/// and over two packets, since it no longer fits in one.
public struct CryptoStream {
    private var pieces: [Int: [UInt8]] = [:]
    public init() {}

    public mutating func add(_ frame: QUICInitial.CryptoFrame) {
        if (pieces[frame.offset]?.count ?? -1) < frame.data.count { pieces[frame.offset] = frame.data }
    }

    /// Bytes available without a gap from offset 0.
    public var contiguous: [UInt8] {
        var out: [UInt8] = []
        for (offset, data) in pieces.sorted(by: { $0.key < $1.key }) {
            if offset > out.count { break }
            let skip = out.count - offset
            if skip < data.count { out += data[skip...] }
            if out.count > ClientHello.maxSize { break }
        }
        return out
    }
}
