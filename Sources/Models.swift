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

struct Policy: Codable {
    let secret: Secret
    var duration: Duration
    var revision = UUID()
    var storedAt: Date?
    var lastAccessedAt: Date?

    var expiration: Date? {
        storedAt?.addingTimeInterval(TimeInterval(duration.rawValue))
    }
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
    case lookup([Secret])
    case store([Submission])
    #if DEMO
    case demo(operation: String, secret: Secret)
    #endif
}

struct Reply: Codable {
    var entries: [String: Lookup] = [:]
    #if DEMO
    var demoPolicies: [DemoPolicy]?
    #endif
}

#if DEMO
struct DemoPolicy: Codable {
    let path: String
    let duration: Duration
    let lastAccessedAt: Date?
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
