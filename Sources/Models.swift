import CryptoKit
import Foundation

enum Duration: Int, CaseIterable, Codable {
    case never = 0, minutes15 = 900, hour = 3600, day = 86400, week = 604800, days30 = 2592000

    var title: String {
        switch self {
        case .never: "Never cache"
        case .minutes15: "15 minutes"
        case .hour: "1 hour"
        case .day: "1 day"
        case .week: "1 week"
        case .days30: "30 days"
        }
    }
}

struct Secret: Hashable, Codable {
    let account: String
    let user: String
    let reference: String

    static func supports(_ value: String) -> Bool {
        value.range(of: #"\A(?i:op)://[a-zA-Z0-9 ._-]+(?:/[a-zA-Z0-9 ._-]+){2,3}\z"#,
                    options: .regularExpression) != nil
    }

    var displayPath: String {
        let path = reference.prefix(5).lowercased() == "op://" ? String(reference.dropFirst(5)) : reference
        return path.replacingOccurrences(of: "/", with: " / ")
    }

    var id: String {
        let components = [account, user, reference.lowercased()].joined(separator: "\n")
        return SHA256.hash(data: Data(components.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

struct CacheEntry: Codable {
    let secret: Secret
    var revision = UUID()
    var storedAt: Date?
    var lastAccessedAt: Date?
    var lastBatchID: UUID?
    var expiresNoLaterThan: Date?

    func expiration(for duration: Duration) -> Date? {
        storedAt.map { min($0.addingTimeInterval(TimeInterval(duration.rawValue)), expiresNoLaterThan ?? .distantFuture) }
    }

    func lifetime(for duration: Duration, at now: Date) -> CacheLifetime? {
        guard duration != .never, let storedAt, storedAt <= now,
              let expiration = expiration(for: duration), expiration > now else { return nil }
        let remaining = expiration.timeIntervalSince(now) / expiration.timeIntervalSince(storedAt)
        return CacheLifetime(expiration: expiration, remaining: remaining)
    }
}

struct CacheLifetime {
    let expiration: Date
    let remaining: Double

    var isLow: Bool { remaining <= 0.25 }
}

struct AccessReceipt: Codable {
    let id: String
    let revision: UUID
}

struct Lookup: Codable {
    let revision: UUID?
    let value: Data?
}

struct Submission: Codable {
    let secret: Secret
    let revision: UUID?
    let value: Data
}

enum Request: Codable {
    case lookup([Secret], deferAccess: Bool? = nil)
    case store([Submission], hits: [AccessReceipt]? = nil)
    #if DEMO
    case demo(operation: String, secret: Secret)
    #endif
}

struct Reply: Codable {
    var entries: [String: Lookup] = [:]
    #if DEMO
    var demoEntries: [DemoEntry]?
    #endif
}

#if DEMO
struct DemoEntry: Codable {
    let path: String
    let duration: Duration
    let lastAccessedAt: Date?
    let batchID: UUID?
    let period: String
    let cacheStatus: String
    let groupCacheStatus: String
    let nextGroupExpiration: Date?
}
#endif

enum Configuration {
    #if DEMO
    static let testSuffix = ProcessInfo.processInfo.environment["OPCACHE_DEMO_NAMESPACE"].flatMap { value in
        value.range(of: #"\A[0-9a-f]{8}\z"#, options: .regularExpression) == nil ? nil : "-\(value)"
    } ?? ""
    static let identifier = "local.opcache.demo" + testSuffix
    static let name = "OP Cache Demo"
    static let socketDirectory = "opcache-demo" + testSuffix
    #else
    static let identifier = "local.opcache"
    static let name = "OP Cache"
    static let socketDirectory = "opcache"
    #endif

    static var socketURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support")
            .appendingPathComponent(socketDirectory, isDirectory: true)
            .appendingPathComponent("cache.sock")
    }
}
