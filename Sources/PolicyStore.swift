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
    private let keychain = Keychain()
    private let defaults = UserDefaults(suiteName: Configuration.identifier + ".settings")!
    private(set) var policies: [String: Policy] = [:]

    init() {
        if let data = defaults.data(forKey: "policies"),
           let saved = try? JSONDecoder().decode([String: Policy].self, from: data) {
            policies = saved
        }
        purgeExpired()
    }

    private func save() {
        defaults.set(try? JSONEncoder().encode(policies), forKey: "policies")
    }

    func lookup(_ secret: Secret) -> Lookup {
        let id = secret.id
        let policy = policies[id]
        let revision = policy?.revision
        guard let policy, let expiration = policy.expiration, policy.duration != .never,
              let storedAt = policy.storedAt, storedAt <= Date() else {
            return Lookup(revision: revision, value: nil)
        }
        guard expiration > Date() else {
            expire(id)
            return Lookup(revision: revision, value: nil)
        }
        return Lookup(revision: revision, value: keychain.read(id))
    }

    func remember(_ submission: Submission, duration: Duration) throws {
        let id = submission.secret.id
        let current = policies[id]
        guard current?.revision == submission.revision else { return }
        var policy = current ?? Policy(secret: submission.secret, duration: duration)
        if duration != .never {
            try keychain.write(submission.value, id: id)
            policy.storedAt = Date()
        }
        policy.revision = UUID()
        policies[id] = policy
        save()
    }

    func change(_ id: String, to duration: Duration) throws {
        guard var policy = policies[id], policy.duration != duration else { return }
        let expired = policy.storedAt.map { $0.addingTimeInterval(TimeInterval(duration.rawValue)) <= Date() } ?? false
        if duration == .never || expired {
            try keychain.remove(id)
            policy.storedAt = nil
        }
        policy.duration = duration
        policy.revision = UUID()
        policies[id] = policy
        save()
    }

    func clear(_ id: String) throws {
        guard var policy = policies[id] else { return }
        try keychain.remove(id)
        policy.revision = UUID()
        policy.storedAt = nil
        policies[id] = policy
        save()
    }

    func eligible(_ submission: Submission) -> Bool {
        let id = submission.secret.id
        let policy = policies[id]
        return policy?.revision == submission.revision && policy?.duration != .never
    }

    private func expire(_ id: String) {
        do {
            try keychain.remove(id)
            policies[id]?.storedAt = nil
            save()
        } catch {
            // Preserve the expired timestamp so the next sweep retries deletion.
        }
    }

    func purgeExpired() {
        let now = Date()
        let expired = policies.filter { _, policy in
            guard let expiration = policy.expiration, let storedAt = policy.storedAt else { return false }
            return expiration <= now || storedAt > now
        }
        for id in expired.keys { expire(id) }
    }

    #if DEMO
    func demo(_ action: String, secret: Secret) throws {
        guard !Configuration.testSuffix.isEmpty else { throw SocketFailure.unavailable }
        switch action {
        case "clear": try clear(secret.id)
        case "never": try change(secret.id, to: .never)
        case "expire":
            policies[secret.id]?.storedAt = Date(timeIntervalSinceNow: -3_000_000)
            purgeExpired()
        case "reset":
            for id in Array(policies.keys) { try clear(id) }
            policies = [:]
            save()
        default: throw SocketFailure.unavailable
        }
    }
    #endif
}
