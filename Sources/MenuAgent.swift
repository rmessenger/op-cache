import AppKit
import Foundation

private final class PolicyAction: NSObject {
    let id: String
    let duration: Duration?

    init(_ id: String, _ duration: Duration? = nil) {
        self.id = id
        self.duration = duration
    }
}

final class MenuAgent: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let store = PolicyStore()
    private let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private var server: CacheServer?
    private var timer: Timer?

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
            showError("Couldn’t start the cache", details: "Another copy may be running, or the application support folder may be unavailable.")
            NSApp.terminate(nil)
        }
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            self?.store.purgeExpired()
        }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        store.purgeExpired()
        menu.removeAllItems()
        let policies = store.policiesByRecency
        if let latest = policies.first {
            menu.addItem(NSMenuItem(title: accessSummary(latest.lastAccessedAt), action: nil, keyEquivalent: ""))
            menu.addItem(.separator())
        }
        if policies.isEmpty {
            let empty = NSMenuItem(title: "No saved policies", action: nil, keyEquivalent: "")
            menu.addItem(empty)
        }
        for policy in policies {
            let id = policy.secret.id
            let root = NSMenuItem(title: policy.secret.displayPath, action: nil, keyEquivalent: "")
            root.toolTip = policy.secret.account
            let submenu = NSMenu()
            submenu.addItem(NSMenuItem(title: accessSummary(policy.lastAccessedAt), action: nil, keyEquivalent: ""))
            let expiration = policy.expiration.flatMap { $0 > Date() ? $0 : nil }
            let status = expiration.map { "Expires \($0.formatted(date: .abbreviated, time: .shortened))" }
            submenu.addItem(NSMenuItem(title: status ?? "No cached value", action: nil, keyEquivalent: ""))
            submenu.addItem(.separator())
            for duration in Duration.allCases {
                let item = NSMenuItem(title: duration.title, action: #selector(changePolicy(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = PolicyAction(id, duration)
                item.state = duration == policy.duration ? .on : .off
                submenu.addItem(item)
            }
            submenu.addItem(.separator())
            let clear = NSMenuItem(title: "Clear cached value", action: #selector(clearCache(_:)), keyEquivalent: "")
            clear.target = self
            clear.representedObject = PolicyAction(id)
            submenu.addItem(clear)
            let forget = NSMenuItem(title: "Forget Policy", action: #selector(forgetPolicy(_:)), keyEquivalent: "")
            forget.target = self
            forget.representedObject = PolicyAction(id)
            submenu.addItem(forget)
            root.submenu = submenu
            menu.addItem(root)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit \(Configuration.name)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.target = NSApp
        menu.addItem(quit)
    }

    @objc private func changePolicy(_ sender: NSMenuItem) {
        guard let action = sender.representedObject as? PolicyAction, let duration = action.duration else { return }
        do { try store.change(action.id, to: duration) }
        catch { showError("Couldn’t change the policy", details: "Check that your macOS Keychain is unlocked.") }
    }

    @objc private func clearCache(_ sender: NSMenuItem) {
        guard let action = sender.representedObject as? PolicyAction else { return }
        do { try store.clear(action.id) }
        catch { showError("Couldn’t clear the cached value", details: "Check that your macOS Keychain is unlocked.") }
    }

    @objc private func forgetPolicy(_ sender: NSMenuItem) {
        guard let action = sender.representedObject as? PolicyAction else { return }
        do { try store.forget(action.id) }
        catch { showError("Couldn’t forget the policy", details: "Check that your macOS Keychain is unlocked.") }
    }

    private func accessSummary(_ date: Date?) -> String {
        guard let date else { return "No recorded access" }
        return "Last accessed \(date.formatted(date: .abbreviated, time: .standard))"
    }

    private func handle(_ request: Request) -> Reply {
        switch request {
        case .lookup(let secrets):
            return Reply(entries: store.lookup(secrets.filter { Secret.supports($0.reference) }))
        case .store(let values):
            let accepted = values.filter { Secret.supports($0.secret.reference) && store.eligible($0) }
            let newSecrets = accepted.filter { store.policies[$0.secret.id] == nil }.map(\.secret)
            let decisions = choosePolicies(newSecrets)
            var failures = 0
            for submission in accepted {
                let id = submission.secret.id
                guard let duration = store.policies[id]?.duration ?? decisions[id] else { continue }
                do { try store.remember(submission, duration: duration) }
                catch { failures += 1 }
            }
            if failures > 0 {
                // The requesting command already received its fresh data from 1Password.
                DispatchQueue.main.async {
                    self.showError("Couldn’t save \(failures == 1 ? "the secret" : "some secrets") in Keychain",
                                   details: "Check that your macOS Keychain is unlocked.")
                }
            }
            return Reply()
        #if DEMO
        case .demo(let operation, let secret):
            guard !Configuration.testSuffix.isEmpty else { return Reply() }
            if operation == "status" {
                let policies = store.policiesByRecency.map {
                    DemoPolicy(path: $0.secret.displayPath, duration: $0.duration, lastAccessedAt: $0.lastAccessedAt)
                }
                return Reply(entries: ["ok": Lookup(revision: nil, value: nil)], demoPolicies: policies)
            }
            do {
                try store.demo(operation, secret: secret)
                return Reply(entries: ["ok": Lookup(revision: nil, value: nil)])
            } catch {
                return Reply()
            }
        #endif
        }
    }

    private func choosePolicies(_ secrets: [Secret]) -> [String: Duration] {
        guard !secrets.isEmpty else { return [:] }
        #if DEMO
        if !Configuration.testSuffix.isEmpty,
           ProcessInfo.processInfo.environment["OPCACHE_DEMO_AUTOMATIC"] == "1" {
            return Dictionary(uniqueKeysWithValues: secrets.map { ($0.id, Duration.week) })
        }
        #endif
        let alert = NSAlert()
        alert.messageText = secrets.count == 1 ? "Cache this 1Password secret?" : "Cache these 1Password secrets?"
        alert.informativeText = "Cached values are available to commands running as you until they expire or you clear them."
        alert.addButton(withTitle: "Save Policies")
        alert.addButton(withTitle: "Skip This Time").keyEquivalent = "\u{1b}"
        alert.icon = NSImage(systemSymbolName: "key.horizontal", accessibilityDescription: nil)

        let width: CGFloat = 510
        let rowHeight: CGFloat = 33
        let height = rowHeight * CGFloat(secrets.count)
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: width, height: min(260, height)))
        scroll.hasVerticalScroller = height > 260
        let rows = FlippedView(frame: NSRect(x: 0, y: 0, width: width - 17, height: height))
        scroll.documentView = rows
        let choices = secrets.enumerated().map { index, secret in
            let y = CGFloat(index) * rowHeight
            let label = NSTextField(labelWithString: secret.displayPath)
            label.frame = NSRect(x: 2, y: y + 7, width: 361, height: 20)
            label.lineBreakMode = .byTruncatingMiddle
            label.toolTip = secret.displayPath
            rows.addSubview(label)
            let choice = NSPopUpButton(frame: NSRect(x: 365, y: y + 3, width: 127, height: 27))
            choice.setAccessibilityLabel(secret.displayPath)
            choice.addItems(withTitles: Duration.allCases.map(\.title))
            choice.selectItem(withTitle: Duration.week.title)
            rows.addSubview(choice)
            return choice
        }
        alert.accessoryView = scroll
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return [:] }
        var decisions: [String: Duration] = [:]
        for (secret, choice) in zip(secrets, choices) {
            decisions[secret.id] = Duration.allCases[choice.indexOfSelectedItem]
        }
        return decisions
    }

    private func showError(_ title: String, details: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = details
        alert.alertStyle = .warning
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}

private final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}
