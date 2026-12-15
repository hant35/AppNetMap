import Foundation
import SQLite3

public struct HistoryRecord: Identifiable, Sendable {
    public let appKey: String, appName: String, proto: String, ip: String
    public let port: Int
    public let host: String?, country: String?, organization: String?
    public let firstSeen: Date, lastSeen: Date
    public let bytesIn: Int64, bytesOut: Int64
    public var id: String { "\(appKey)|\(proto)|\(ip)|\(port)" }

    public init(appKey: String, appName: String, proto: String, ip: String, port: Int, host: String?, country: String?,
                organization: String?, firstSeen: Date, lastSeen: Date, bytesIn: Int64, bytesOut: Int64) {
        self.appKey = appKey; self.appName = appName; self.proto = proto; self.ip = ip; self.port = port
        self.host = host; self.country = country; self.organization = organization
        self.firstSeen = firstSeen; self.lastSeen = lastSeen; self.bytesIn = bytesIn; self.bytesOut = bytesOut
    }
}

public struct AlertRecord: Identifiable, Sendable {
    public enum Kind: String, Sendable { case country, domain }
    public let id: Int64
    public let date: Date
    public let appKey: String, appName: String
    public let kind: Kind
    public let value: String, ip: String
}

public struct StoreError: Error, LocalizedError {
    let message: String
    public var errorDescription: String? { "Lỗi cơ sở dữ liệu: \(message)" }
}

/// Local SQLite history. All access goes through one serial queue.
public final class HistoryStore: @unchecked Sendable {
    /// A newly seen app connects to many places at once; stay quiet while learning its baseline.
    public static let learningPeriod: TimeInterval = 10 * 60

    private var db: OpaquePointer?
    private let queue = DispatchQueue(label: "appnetmap.history")
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    public init(path: String) throws {
        guard sqlite3_open(path, &db) == SQLITE_OK else { throw StoreError(message: "không mở được \(path)") }
        sqlite3_busy_timeout(db, 2000)
        try run("PRAGMA journal_mode=WAL")
        try run("""
            CREATE TABLE IF NOT EXISTS history(app_key TEXT, app_name TEXT, proto TEXT, ip TEXT, port INTEGER, host TEXT,
              country TEXT, org TEXT, first_seen REAL, last_seen REAL, bytes_in INTEGER, bytes_out INTEGER,
              PRIMARY KEY(app_key, proto, ip, port))
            """)
        try run("CREATE INDEX IF NOT EXISTS history_ip ON history(ip)")
        try run("CREATE TABLE IF NOT EXISTS seen(app_key TEXT, kind TEXT, value TEXT, first_seen REAL, PRIMARY KEY(app_key, kind, value))")
        try run("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, time REAL, app_key TEXT, app_name TEXT, kind TEXT, value TEXT, ip TEXT)")
    }

    deinit { sqlite3_close_v2(db) }

    /// Byte counts in `records` are increments since the previous call.
    public func record(_ records: [HistoryRecord]) throws {
        try queue.sync {
            try transaction {
                for r in records {
                    try run("""
                        INSERT INTO history VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(app_key, proto, ip, port) DO UPDATE SET app_name=excluded.app_name,
                          host=COALESCE(excluded.host, host), country=COALESCE(excluded.country, country),
                          org=COALESCE(excluded.org, org), last_seen=excluded.last_seen,
                          bytes_in=bytes_in+excluded.bytes_in, bytes_out=bytes_out+excluded.bytes_out
                        """, [r.appKey, r.appName, r.proto, r.ip, r.port, r.host, r.country, r.organization,
                              r.firstSeen.timeIntervalSince1970, r.lastSeen.timeIntervalSince1970, r.bytesIn, r.bytesOut])
                }
            }
        }
    }

    /// Notes countries and domains seen for the first time and returns those worth an alert.
    public func detectNew(_ records: [HistoryRecord], now: Date = Date()) throws -> [AlertRecord] {
        try queue.sync {
            var alerts: [AlertRecord] = []
            try transaction {
                for r in records {
                    _ = try insertSeen(r.appKey, "app", "", now)
                    var since = now
                    try query("SELECT first_seen FROM seen WHERE app_key=? AND kind='app'", [r.appKey]) {
                        since = Date(timeIntervalSince1970: sqlite3_column_double($0, 0))
                    }
                    let learned = now.timeIntervalSince(since) >= Self.learningPeriod
                    let candidates: [(AlertRecord.Kind, String?)] = [
                        (.country, r.country), (.domain, r.host.flatMap(HostNames.registrableDomain))]
                    for (kind, value) in candidates {
                        guard let value, try insertSeen(r.appKey, kind.rawValue, value, now), learned else { continue }
                        try run("INSERT INTO alerts(time, app_key, app_name, kind, value, ip) VALUES(?,?,?,?,?,?)",
                                [now.timeIntervalSince1970, r.appKey, r.appName, kind.rawValue, value, r.ip])
                        alerts.append(AlertRecord(id: sqlite3_last_insert_rowid(db), date: now, appKey: r.appKey,
                                                  appName: r.appName, kind: kind, value: value, ip: r.ip))
                    }
                }
            }
            return alerts
        }
    }

    public func history(appKey: String, limit: Int = 1000) throws -> [HistoryRecord] {
        try queue.sync {
            var rows: [HistoryRecord] = []
            try query("SELECT * FROM history WHERE app_key=? ORDER BY last_seen DESC LIMIT ?", [appKey, limit]) { s in
                rows.append(HistoryRecord(
                    appKey: Self.text(s, 0) ?? "", appName: Self.text(s, 1) ?? "", proto: Self.text(s, 2) ?? "",
                    ip: Self.text(s, 3) ?? "", port: Int(sqlite3_column_int64(s, 4)), host: Self.text(s, 5),
                    country: Self.text(s, 6), organization: Self.text(s, 7),
                    firstSeen: Date(timeIntervalSince1970: sqlite3_column_double(s, 8)),
                    lastSeen: Date(timeIntervalSince1970: sqlite3_column_double(s, 9)),
                    bytesIn: sqlite3_column_int64(s, 10), bytesOut: sqlite3_column_int64(s, 11)))
            }
            return rows
        }
    }

    /// Names of other apps that have used any of these addresses.
    public func otherApps(using ips: [String], except appKey: String) throws -> Set<String> {
        try queue.sync {
            var names: Set<String> = []
            for ip in ips {
                try query("SELECT DISTINCT app_name FROM history WHERE ip=? AND app_key<>?", [ip, appKey]) {
                    if let name = Self.text($0, 0) { names.insert(name) }
                }
            }
            return names
        }
    }

    public func alerts(limit: Int = 300) throws -> [AlertRecord] {
        try queue.sync {
            var rows: [AlertRecord] = []
            try query("SELECT id, time, app_key, app_name, kind, value, ip FROM alerts ORDER BY id DESC LIMIT ?", [limit]) { s in
                guard let kind = AlertRecord.Kind(rawValue: Self.text(s, 4) ?? "") else { return }
                rows.append(AlertRecord(id: sqlite3_column_int64(s, 0), date: Date(timeIntervalSince1970: sqlite3_column_double(s, 1)),
                                        appKey: Self.text(s, 2) ?? "", appName: Self.text(s, 3) ?? "", kind: kind,
                                        value: Self.text(s, 5) ?? "", ip: Self.text(s, 6) ?? ""))
            }
            return rows
        }
    }

    public func clearAlerts() throws { try queue.sync { try run("DELETE FROM alerts") } }

    public func clearHistory(appKey: String) throws {
        try queue.sync { try run("DELETE FROM history WHERE app_key=?", [appKey]) }
    }

    public func prune(olderThan date: Date) throws {
        try queue.sync {
            try run("DELETE FROM history WHERE last_seen<?", [date.timeIntervalSince1970])
            try run("DELETE FROM alerts WHERE time<?", [date.timeIntervalSince1970])
        }
    }

    // MARK: SQLite plumbing

    private func insertSeen(_ app: String, _ kind: String, _ value: String, _ now: Date) throws -> Bool {
        try run("INSERT OR IGNORE INTO seen VALUES(?,?,?,?)", [app, kind, value, now.timeIntervalSince1970])
        return sqlite3_changes(db) > 0
    }

    private func transaction(_ body: () throws -> Void) throws {
        try run("BEGIN IMMEDIATE")
        do { try body(); try run("COMMIT") } catch { try? run("ROLLBACK"); throw error }
    }

    private func run(_ sql: String, _ values: [Any?] = []) throws { try query(sql, values) { _ in } }

    private func query(_ sql: String, _ values: [Any?], row: (OpaquePointer) -> Void) throws {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw lastError }
        defer { sqlite3_finalize(statement) }
        for (i, value) in values.enumerated() {
            let n = Int32(i + 1)
            switch value {
            case let v as String: sqlite3_bind_text(statement, n, v, -1, Self.transient)
            case let v as Int: sqlite3_bind_int64(statement, n, Int64(v))
            case let v as Int64: sqlite3_bind_int64(statement, n, v)
            case let v as Double: sqlite3_bind_double(statement, n, v)
            default: sqlite3_bind_null(statement, n)
            }
        }
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW: row(statement)
            case SQLITE_DONE: return
            default: throw lastError
            }
        }
    }

    private var lastError: StoreError { StoreError(message: String(cString: sqlite3_errmsg(db))) }
    private static func text(_ s: OpaquePointer, _ column: Int32) -> String? {
        sqlite3_column_text(s, column).map { String(cString: $0) }
    }
}
