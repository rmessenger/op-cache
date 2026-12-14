import Foundation
import LocalAuthentication
import Security

enum KeychainFailure: Error {
    case status(OSStatus)
}

struct Keychain {
    private var noInteraction: LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    private func item(_ id: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Configuration.identifier,
            kSecAttrAccount as String: id
        ]
    }

    func read(_ id: String) -> Data? {
        var query = item(id)
        query[kSecReturnData as String] = true
        query[kSecUseAuthenticationContext as String] = noInteraction
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    func write(_ value: Data, id: String) throws {
        let query = item(id).merging([kSecUseAuthenticationContext as String: noInteraction]) { _, right in right }
        let changes = [kSecValueData as String: value]
        let status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            var newItem = item(id).merging(changes) { _, right in right }
            newItem[kSecAttrLabel as String] = "\(Configuration.name) cached secret"
            newItem[kSecUseAuthenticationContext as String] = noInteraction
            let addition = SecItemAdd(newItem as CFDictionary, nil)
            guard addition == errSecSuccess else { throw KeychainFailure.status(addition) }
        } else if status != errSecSuccess {
            throw KeychainFailure.status(status)
        }
    }

    func remove(_ id: String) throws {
        var query = item(id)
        query[kSecUseAuthenticationContext as String] = noInteraction
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainFailure.status(status) }
    }
}

final class PolicyStore {
    private struct State: Codable {
        var duration: Duration = .week
        var entries: [String: CacheEntry] = [:]
    }

    private struct LegacyPolicy: Decodable {
        let secret: Secret
        let duration: Duration
        let storedAt: Date?
        let lastAccessedAt: Date?

        var entry: CacheEntry {
            CacheEntry(secret: secret, storedAt: storedAt,
                       lastAccessedAt: lastAccessedAt ?? storedAt,
                       expiresNoLaterThan: storedAt?.addingTimeInterval(TimeInterval(duration.rawValue)))
        }
    }

    private let keychain = Keychain()
    private let defaults = UserDefaults(suiteName: Configuration.identifier + ".settings")!
    private var state = State()
    private var pending: [String: (revision: UUID, expiresAt: Date)] = [:]

    var entries: [String: CacheEntry] { state.entries }
    var duration: Duration { state.duration }

    init() {
        let decoder = JSONDecoder()
        if let data = defaults.data(forKey: "cache"),
           let saved = try? decoder.decode(State.self, from: data) {
            state = saved
        } else if let data = defaults.data(forKey: "policies"),
                  let legacy = try? decoder.decode([String: LegacyPolicy].self, from: data) {
            state.entries = legacy.mapValues(\.entry)
            save()
            defaults.removeObject(forKey: "policies")
        }
        purgeExpired()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(state) {
            defaults.set(data, forKey: "cache")
        }
    }

    func lookup(_ secrets: [Secret], deferAccess: Bool) -> [String: Lookup] {
        let now = Date()
        var results: [String: Lookup] = [:]
        var hits: [AccessReceipt] = []
        for secret in secrets where Secret.supports(secret.reference) {
            let id = secret.id
            guard results[id] == nil else { continue }
            guard let entry = state.entries[id] else {
                // A request that began before an item was forgotten cannot restore that item.
                let request = pending[id] ?? (revision: UUID(), expiresAt: now.addingTimeInterval(3600))
                pending[id] = request
                results[id] = Lookup(revision: request.revision, value: nil)
                continue
            }
            let value = cachedValue(entry, id: id, now: now)
            results[id] = Lookup(revision: entry.revision, value: value)
            if value != nil && !deferAccess {
                hits.append(AccessReceipt(id: id, revision: entry.revision))
            }
        }
        if !hits.isEmpty { record([], hits: hits) }
        return results
    }

    private func cachedValue(_ entry: CacheEntry, id: String, now: Date) -> Data? {
        guard let storedAt = entry.storedAt, let expiration = entry.expiration(for: duration) else { return nil }
        guard duration != .never, storedAt <= now, expiration > now else {
            discardCachedValue(id)
            save()
            return nil
        }
        return keychain.read(id)
    }

    @discardableResult
    func record(_ submissions: [Submission], hits: [AccessReceipt]) -> Bool {
        let now = Date()
        let batch = UUID()
        var changed = false
        var saved = true
        for hit in hits where state.entries[hit.id]?.revision == hit.revision {
            state.entries[hit.id]?.lastAccessedAt = now
            state.entries[hit.id]?.lastBatchID = batch
            changed = true
        }
        for submission in submissions where Secret.supports(submission.secret.reference) {
            let id = submission.secret.id
            guard let revision = submission.revision,
                  revision == (state.entries[id]?.revision ?? pending[id]?.revision) else { continue }
            var entry = state.entries[id] ?? CacheEntry(secret: submission.secret)
            entry.lastAccessedAt = now
            entry.lastBatchID = batch
            if duration != .never {
                do {
                    try keychain.write(submission.value, id: id)
                    entry.storedAt = now
                    entry.expiresNoLaterThan = nil
                    entry.revision = UUID()
                } catch {
                    saved = false
                }
            }
            state.entries[id] = entry
            pending.removeValue(forKey: id)
            changed = true
        }
        if changed { save() }
        return saved
    }

    func changeDuration(to duration: Duration) {
        guard duration != state.duration else { return }
        purgeExpired()
        state.duration = duration
        purgeExpired()
        save()
    }

    func clear(_ ids: [String]) -> Bool {
        var cleared = true
        var changed = false
        for id in ids {
            guard var entry = state.entries[id] else { continue }
            do {
                try keychain.remove(id)
                entry.revision = UUID()
                entry.storedAt = nil
                entry.expiresNoLaterThan = nil
                state.entries[id] = entry
                changed = true
            } catch {
                cleared = false
            }
        }
        if changed { save() }
        return cleared
    }

    func forget(_ id: String) throws {
        try keychain.remove(id)
        state.entries.removeValue(forKey: id)
        pending.removeValue(forKey: id)
        save()
    }

    private func discardCachedValue(_ id: String) {
        // Prevent a cached value from becoming eligible again even if deletion must be retried.
        state.entries[id]?.expiresNoLaterThan = .distantPast
        do {
            try keychain.remove(id)
            state.entries[id]?.storedAt = nil
            state.entries[id]?.expiresNoLaterThan = nil
        } catch {
            return
        }
    }

    func purgeExpired() {
        let now = Date()
        pending = pending.filter { $0.value.expiresAt > now }
        let expired = state.entries.filter { _, entry in
            guard let expiration = entry.expiration(for: duration), let storedAt = entry.storedAt else { return false }
            return duration == .never || expiration <= now || storedAt > now
        }
        for id in expired.keys { discardCachedValue(id) }
        if !expired.isEmpty { save() }
    }

    #if DEMO
    func demo(_ action: String, secret: Secret) throws {
        guard !Configuration.testSuffix.isEmpty else { throw SocketFailure.unavailable }
        switch action {
        case "clear":
            guard clear([secret.id]) else { throw SocketFailure.unavailable }
        case "clear-group":
            guard let group = AccessGroup.ordered(entries).first(where: { $0.entries.contains { $0.secret.id == secret.id } }),
                  clear(group.entries.map(\.secret.id)) else { throw SocketFailure.unavailable }
        case "cached-at":
            let lowLifetimeDate = Date(timeIntervalSinceNow: -TimeInterval(duration.rawValue) * 0.8)
            state.entries[secret.id]?.storedAt = lowLifetimeDate
            save()
        case "forget": try forget(secret.id)
        case "expire":
            state.entries[secret.id]?.storedAt = Date(timeIntervalSinceNow: -3_000_000)
            purgeExpired()
        case "reset":
            for id in Array(state.entries.keys) { try forget(id) }
            pending.removeAll()
        default:
            if action.hasPrefix("duration:"), let value = Int(action.dropFirst("duration:".count)),
               let duration = Duration(rawValue: value) {
                changeDuration(to: duration)
            } else if action.hasPrefix("accessed:"), let value = Double(action.dropFirst("accessed:".count)) {
                state.entries[secret.id]?.lastAccessedAt = Date(timeIntervalSince1970: value)
                state.entries[secret.id]?.lastBatchID = nil
                save()
            } else {
                throw SocketFailure.unavailable
            }
        }
    }
    #endif
}
