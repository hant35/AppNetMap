import Foundation

/// Offline lookup over the file produced by scripts/build_geoip.py.
public final class GeoIP: Sendable {
    private struct Table<Bound: FixedWidthInteger & Sendable, Value: Sendable>: Sendable {
        let starts: [Bound], ends: [Bound], values: [Value]
        func lookup(_ key: Bound) -> Value? {
            var lo = 0, hi = starts.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if starts[mid] <= key { lo = mid + 1 } else { hi = mid }
            }
            return lo > 0 && ends[lo - 1] >= key ? values[lo - 1] : nil
        }
    }

    private let country4: Table<UInt32, UInt16>, country6: Table<UInt64, UInt16>
    private let asn4: Table<UInt32, UInt32>, asn6: Table<UInt64, UInt32>
    private let names: [String]

    public init?(url: URL) {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe), data.count >= 24,
              data.prefix(4) == Data("ANM1".utf8) else { return nil }
        var offset = 4
        func read<T: FixedWidthInteger>(_ count: Int, _: T.Type) -> [T]? {
            let size = count * MemoryLayout<T>.size
            guard offset + size <= data.count else { return nil }
            defer { offset += size }
            return [T](unsafeUninitializedCapacity: count) { buffer, filled in
                data.copyBytes(to: buffer, from: offset..<(offset + size))
                filled = count
            }
        }
        func table<B: FixedWidthInteger & Sendable, V: FixedWidthInteger & Sendable>(_ n: UInt32, _: B.Type, _: V.Type) -> Table<B, V>? {
            guard let s = read(Int(n), B.self), let e = read(Int(n), B.self), let v = read(Int(n), V.self) else { return nil }
            return Table(starts: s, ends: e, values: v)
        }
        guard let counts = read(5, UInt32.self),
              let c4 = table(counts[0], UInt32.self, UInt16.self), let c6 = table(counts[1], UInt64.self, UInt16.self),
              let a4 = table(counts[2], UInt32.self, UInt32.self), let a6 = table(counts[3], UInt64.self, UInt32.self),
              let blob = read(Int(counts[4]), UInt8.self) else { return nil }
        country4 = c4; country6 = c6; asn4 = a4; asn6 = a6
        names = blob.split(separator: 10).map { String(decoding: $0, as: UTF8.self) }
    }

    public func country(_ ip: IPAddress) -> String? {
        guard ip.scope == .publicInternet,
              let v = ip.isV6 ? country6.lookup(ip.high) : country4.lookup(UInt32(ip.low)) else { return nil }
        return String(decoding: [UInt8(v & 255), UInt8(v >> 8)], as: UTF8.self)
    }

    public func organization(_ ip: IPAddress) -> String? {
        guard ip.scope == .publicInternet,
              let i = ip.isV6 ? asn6.lookup(ip.high) : asn4.lookup(UInt32(ip.low)), Int(i) < names.count else { return nil }
        return names[Int(i)].split(separator: "\t", maxSplits: 1).last.map(String.init)
    }
}
