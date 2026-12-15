import XCTest
@testable import AppNetMapCore

final class CoreTests: XCTestCase {
    func testParsesNettop() {
        let s = Nettop.parse("""
            ,state,bytes_in,bytes_out,
            Foo, Inc.12,,300,40,
            tcp4 10.0.0.2:5000<->1.2.3.4:443,Established,200,30,
            tcp6 fe80::1%en0.1024<->2606:4700::1.443,Established,100,10,
            udp4 *:5353<->*:*,,9,9,
            tcp4 *:80<->*:*,Listen,,,
            Bar.b.99,,,,
            udp4 10.0.0.2:5001<->8.8.8.8:53,,5,6,
            """)
        XCTAssertEqual(s.processes.map(\.pid), [12, 99])
        XCTAssertEqual(s.processes[0].name, "Foo, Inc")
        XCTAssertEqual(s.sockets.count, 3)
        let v6 = s.sockets.first { $0.remote.isV6 }
        XCTAssertEqual(v6?.remote.description, "2606:4700::1")
        XCTAssertEqual(v6?.remotePort, 443)
        XCTAssertEqual(s.sockets.first { $0.proto == "UDP" }?.pid, 99)
    }

    func testLiveSampleNeedsNoAdmin() throws {
        XCTAssertFalse(try Nettop.sample().processes.isEmpty)
    }

    func testAddressScopes() {
        let cases: [(String, IPAddress.Scope)] = [
            ("127.0.0.1", .loopback), ("::1", .loopback), ("10.1.1.1", .privateNetwork), ("172.32.0.1", .publicInternet),
            ("172.17.0.1", .privateNetwork), ("169.254.1.1", .linkLocal), ("fe80::1%en0", .linkLocal), ("fd00::1", .privateNetwork),
            ("ff02::fb", .multicast), ("224.0.0.251", .multicast), ("2606:4700::1", .publicInternet), ("0.0.0.0", .unspecified)]
        for (text, scope) in cases { XCTAssertEqual(IPAddress(text)?.scope, scope, text) }
        XCTAssertEqual(IPAddress("::ffff:1.2.3.4")?.description, "1.2.3.4")
        XCTAssertNil(IPAddress("1.2.3.4'; rm -rf /"))
        XCTAssertNil(IPAddress("1.2.3.0/24"))
    }

    func testGroupsHelpersIntoApp() {
        let chrome = AppResolver.identity(
            path: "/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
            processName: "Google Chrome H")
        XCTAssertEqual(chrome, AppIdentity(key: "/Applications/Google Chrome.app", name: "Google Chrome", isBundle: true))
        XCTAssertEqual(AppResolver.identity(path: "/x/versions/2.1.0", processName: "claude").name, "claude")
        XCTAssertEqual(AppResolver.identity(path: "/usr/libexec/identityservicesd", processName: "identityservice").name, "identityservicesd")
    }

    func testGeoIP() throws {
        let url = URL(fileURLWithPath: #filePath).appendingPathComponent("../../../Resources/geoip.bin").standardizedFileURL
        guard FileManager.default.fileExists(atPath: url.path) else { throw XCTSkip("geoip.bin not built") }
        let geo = try XCTUnwrap(GeoIP(url: url))
        XCTAssertEqual(geo.country(IPAddress("8.8.8.8")!), "US")
        XCTAssertEqual(geo.organization(IPAddress("8.8.8.8")!), "Google LLC")
        XCTAssertEqual(geo.country(IPAddress("203.113.131.1")!), "VN")
        XCTAssertEqual(geo.organization(IPAddress("2606:4700::1111")!), "Cloudflare, Inc.")
        XCTAssertNil(geo.country(IPAddress("192.168.1.1")!))
        XCTAssertEqual(Countries.flag("VN"), "🇻🇳")
        XCTAssertNotNil(Countries.center("VN"))
    }

    private func record(_ ip: String, country: String?, host: String? = nil, app: String = "a") -> HistoryRecord {
        HistoryRecord(appKey: app, appName: app, proto: "TCP", ip: ip, port: 443, host: host, country: country, organization: nil,
                      firstSeen: Date(), lastSeen: Date(), bytesIn: 10, bytesOut: 1)
    }

    func testHistoryAccumulatesAndAlertsOnceAfterLearning() throws {
        let path = NSTemporaryDirectory() + UUID().uuidString + ".sqlite"
        defer { for s in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: path + s) } }
        let store = try HistoryStore(path: path)
        try store.record([record("1.1.1.1", country: "US", host: "x.example.com")])
        try store.record([record("1.1.1.1", country: "US")])
        let rows = try store.history(appKey: "a")
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0].bytesIn, 20)
        XCTAssertEqual(rows[0].host, "x.example.com")
        XCTAssertEqual(try store.otherApps(using: ["1.1.1.1"], except: "b"), ["a"])

        let start = Date(), later = start.addingTimeInterval(HistoryStore.learningPeriod + 1)
        XCTAssertTrue(try store.detectNew([record("1.1.1.1", country: "US")], now: start).isEmpty)
        XCTAssertTrue(try store.detectNew([record("1.1.1.1", country: "US")], now: later).isEmpty)
        XCTAssertEqual(try store.detectNew([record("2.2.2.2", country: "DE")], now: later).map(\.value), ["DE"])
        XCTAssertTrue(try store.detectNew([record("2.2.2.2", country: "DE")], now: later).isEmpty)
        XCTAssertEqual(try store.alerts().count, 1)
    }

    func testDomains() {
        XCTAssertEqual(HostNames.registrableDomain("a.b.example.com"), "example.com")
        XCTAssertEqual(HostNames.registrableDomain("www.shop.com.vn"), "shop.com.vn")
    }

    func testFirewallScript() throws {
        let ips = ["1.2.3.4", "2606:4700::1", "127.0.0.1"].compactMap { IPAddress($0) }
        let on = Firewall.script(target: ips, newlyBlocked: ips, token: nil)
        XCTAssertFalse(on.contains("127.0.0.1"))
        XCTAssertTrue(on.contains("-E"))
        XCTAssertTrue(on.contains("-k ::/0 -k 2606:4700::1"))
        XCTAssertFalse(Firewall.script(target: ips, newlyBlocked: [], token: "77").contains("-E"))
        let off = Firewall.script(target: [], newlyBlocked: [], token: "77")
        XCTAssertTrue(off.contains("-X 77"))
        XCTAssertFalse(off.contains("pfctl -d"))
        XCTAssertFalse(Firewall.script(target: [], newlyBlocked: [], token: "1; reboot").contains("reboot"))
        XCTAssertEqual(Firewall.token(in: "pf enabled\nToken : 1234\n"), "1234")

        // Let the real pfctl parse the rules; -n never loads them.
        for (tool, args, input) in [("/sbin/pfctl", ["-n", "-f", "-"], Firewall.rules(for: ips) + "\n"), ("/bin/sh", ["-n"], on), ("/bin/sh", ["-n"], off)] {
            let p = Process(), pipe = Pipe()
            p.executableURL = URL(fileURLWithPath: tool); p.arguments = args; p.standardInput = pipe
            p.standardError = FileHandle.nullDevice
            try p.run()
            pipe.fileHandleForWriting.write(Data(input.utf8)); try pipe.fileHandleForWriting.close()
            p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0, tool)
        }
    }
}
