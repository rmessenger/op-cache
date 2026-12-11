import AppKit
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())
if URL(fileURLWithPath: CommandLine.arguments[0]).lastPathComponent == "op" {
    CLI.run(arguments)
}
if arguments.first == "__opcache_export" {
    CLI.emitEnvironment(Array(arguments.dropFirst()))
}
#if DEMO
if arguments.count == 3, arguments[0] == "__opcache_demo" {
    let secret = Secret(account: "fixture-account", user: "fixture-user", reference: arguments[2])
    guard let reply = CacheClient().call(.demo(operation: arguments[1], secret: secret)),
          reply.entries["ok"] != nil else { exit(1) }
    if let policies = reply.demoPolicies, let data = try? JSONEncoder().encode(policies) {
        FileHandle.standardOutput.write(data)
    }
    exit(0)
}
#endif

let application = NSApplication.shared
let agent = MenuAgent()
application.setActivationPolicy(.accessory)
application.delegate = agent
application.run()
