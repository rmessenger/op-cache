import AppKit
import Foundation
import OSLog

final class MenuAgent: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let store = PolicyStore()
    private let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let logger = Logger(subsystem: Configuration.identifier, category: "menu")
    private var server: CacheServer?
    private var timer: Timer?
    private var keychainMessage: String?

    func applicationDidFinishLaunching(_ notification: Notification) {
        status.button?.image = NSImage(systemSymbolName: "key.horizontal", accessibilityDescription: Configuration.name)
        status.button?.toolTip = Configuration.name
        menu.delegate = self
        status.menu = menu
        do {
            let server = try CacheServer()
            server.start { [weak self] request in self?.handle(request) ?? Reply() }
            self.server = server
        } catch {
            logger.error("Could not start the cache service.")
            NSApp.terminate(nil)
        }
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            self?.store.purgeExpired()
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        store.purgeExpired()
        menu.removeAllItems()
        menu.addItem(durationItem())
        if let keychainMessage {
            menu.addItem(NSMenuItem(title: keychainMessage, action: nil, keyEquivalent: ""))
        }
        menu.addItem(.separator())

        let groups = AccessGroup.ordered(store.entries)
        if let date = groups.first?.date {
            menu.addItem(NSMenuItem(title: accessSummary(date), action: nil, keyEquivalent: ""))
            menu.addItem(.separator())
        }
        if groups.isEmpty {
            menu.addItem(NSMenuItem(title: "No recently accessed items", action: nil, keyEquivalent: ""))
        }

        let now = Date()
        let periods = Dictionary(grouping: groups) { AccessPeriod(date: $0.date, now: now, calendar: .current) }
        var displayedSection = false
        for period in AccessPeriod.allCases {
            guard let groups = periods[period] else { continue }
            if displayedSection { menu.addItem(.separator()) }
            menu.addItem(NSMenuItem(title: period.rawValue, action: nil, keyEquivalent: ""))
            for group in groups { menu.addItem(accessItem(group, now: now)) }
            displayedSection = true
        }

        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit \(Configuration.name)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.target = NSApp
        menu.addItem(quit)
    }

    private func durationItem() -> NSMenuItem {
        let root = NSMenuItem(title: "Cache policy (\(store.duration.title))", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        for duration in Duration.allCases {
            let item = NSMenuItem(title: duration.title, action: #selector(changeDuration(_:)), keyEquivalent: "")
            item.target = self
            item.tag = duration.rawValue
            item.state = duration == store.duration ? .on : .off
            submenu.addItem(item)
        }
        root.submenu = submenu
        return root
    }

    private func accessItem(_ group: AccessGroup, now: Date) -> NSMenuItem {
        if group.entries.count == 1, let entry = group.entries.first {
            return secretItem(entry, now: now)
        }
        let cache = group.cacheStatus(for: store.duration, at: now)
        let root = NSMenuItem(title: group.title, action: nil, keyEquivalent: "")
        root.image = MenuCacheIcon.image(cache.lifetime)
        let submenu = NSMenu()
        submenu.addItem(NSMenuItem(title: accessSummary(group.date), action: nil, keyEquivalent: ""))
        if let expiration = cache.next?.expiration {
            let date = expiration.formatted(date: .abbreviated, time: .shortened)
            let details = cache.lifetime == nil
                ? "\(cache.cachedCount) of \(cache.itemCount) cached. Next expires \(date)"
                : "Group expires \(date)"
            submenu.addItem(NSMenuItem(title: details, action: nil, keyEquivalent: ""))
        } else {
            submenu.addItem(NSMenuItem(title: "No cached values", action: nil, keyEquivalent: ""))
        }
        submenu.addItem(.separator())
        submenu.addItem(clearItem("Clear group cache", ids: group.entries.map(\.secret.id)))
        submenu.addItem(.separator())
        for entry in group.entries { submenu.addItem(secretItem(entry, now: now)) }
        root.submenu = submenu
        return root
    }

    private func secretItem(_ entry: CacheEntry, now: Date) -> NSMenuItem {
        let lifetime = entry.lifetime(for: store.duration, at: now)
        let root = NSMenuItem(title: entry.secret.displayPath, action: nil, keyEquivalent: "")
        root.image = MenuCacheIcon.image(lifetime)
        let submenu = NSMenu()
        submenu.addItem(NSMenuItem(title: accessSummary(entry.lastAccessedAt), action: nil, keyEquivalent: ""))
        let status = lifetime.map(\.expiration).map { "Expires \($0.formatted(date: .abbreviated, time: .shortened))" }
        submenu.addItem(NSMenuItem(title: status ?? "No cached value", action: nil, keyEquivalent: ""))
        submenu.addItem(.separator())
        submenu.addItem(clearItem("Clear cached value", ids: [entry.secret.id]))
        let forget = NSMenuItem(title: "Forget item", action: #selector(forgetItem(_:)), keyEquivalent: "")
        forget.target = self
        forget.representedObject = entry.secret.id
        submenu.addItem(forget)
        root.submenu = submenu
        return root
    }

    @objc private func changeDuration(_ sender: NSMenuItem) {
        guard let duration = Duration(rawValue: sender.tag) else { return }
        store.changeDuration(to: duration)
    }

    private func clearItem(_ title: String, ids: [String]) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: #selector(clearCache(_:)), keyEquivalent: "")
        item.target = self
        item.representedObject = ids
        return item
    }

    @objc private func clearCache(_ sender: NSMenuItem) {
        guard let ids = sender.representedObject as? [String] else { return }
        keychainMessage = store.clear(ids) ? nil : "Couldn’t clear all selected cached values"
    }

    @objc private func forgetItem(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        do {
            try store.forget(id)
            keychainMessage = nil
        } catch {
            keychainMessage = "Couldn’t forget the item"
        }
    }

    private func accessSummary(_ date: Date?) -> String {
        guard let date else { return "No recorded access" }
        return "Last accessed \(date.formatted(date: .abbreviated, time: .standard))"
    }

    private func handle(_ request: Request) -> Reply {
        switch request {
        case .lookup(let secrets, let deferAccess):
            return Reply(entries: store.lookup(secrets, deferAccess: deferAccess ?? false))
        case .store(let values, let hits):
            let saved = store.record(values, hits: hits ?? [])
            if !values.isEmpty { keychainMessage = saved ? nil : "Couldn’t save some values in Keychain" }
            return Reply()
        #if DEMO
        case .demo(let operation, let secret):
            guard !Configuration.testSuffix.isEmpty else { return Reply() }
            let ok = ["ok": Lookup(revision: nil, value: nil)]
            if operation == "status" || operation.hasPrefix("status:") {
                let now = Double(operation.dropFirst("status:".count)).map(Date.init(timeIntervalSince1970:)) ?? Date()
                let entries = AccessGroup.ordered(store.entries).flatMap { group in
                    let period = AccessPeriod(date: group.date, now: now, calendar: .current)
                    let cache = group.cacheStatus(for: store.duration, at: now)
                    func indicator(_ lifetime: CacheLifetime?) -> String {
                        guard let lifetime else { return "unavailable" }
                        return lifetime.isLow ? "low" : "active"
                    }
                    return group.entries.map {
                        DemoEntry(path: $0.secret.displayPath, duration: store.duration, lastAccessedAt: $0.lastAccessedAt,
                                  batchID: $0.lastBatchID, period: period.rawValue,
                                  cacheStatus: indicator($0.lifetime(for: store.duration, at: now)),
                                  groupCacheStatus: indicator(cache.lifetime), nextGroupExpiration: cache.next?.expiration)
                    }
                }
                return Reply(entries: ok, demoEntries: entries)
            }
            do {
                try store.demo(operation, secret: secret)
                return Reply(entries: ok)
            } catch {
                return Reply()
            }
        #endif
        }
    }
}
