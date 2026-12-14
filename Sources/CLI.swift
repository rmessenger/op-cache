import Darwin
import Foundation

private struct Account: Decodable {
    let account_uuid: String
    let user_uuid: String
    let url: String

    func matches(_ selector: String) -> Bool {
        let signInURL = URL(string: url.contains("://") ? url : "https://\(url)")
        let fullAddress = signInURL?.host?.lowercased()
        return [account_uuid.lowercased(), user_uuid.lowercased(), fullAddress].contains(selector.lowercased())
    }

    func secret(_ reference: String) -> Secret {
        Secret(account: account_uuid, user: user_uuid, reference: reference)
    }
}

private enum Operation {
    case read(String, newline: Bool)
    case run(files: [String], child: [String], masking: Bool)
}

private struct Invocation {
    let operation: Operation
    let account: String?

    init?(_ arguments: [String], environment: [String: String]) {
        let allowed = ["OP_ACCOUNT", "OP_CACHE", "OP_BIOMETRIC_UNLOCK_ENABLED"]
        guard environment.keys.allSatisfy({ !$0.hasPrefix("OP_") || allowed.contains($0) }),
              environment["OP_CACHE"].map({ ["true", "1"].contains($0.lowercased()) }) ?? true else { return nil }
        var arguments = arguments[...]
        var command: String?
        var selector = environment["OP_ACCOUNT"]
        var reference: String?
        var newline = true
        var masking = true
        var files: [String] = []
        var child: [String] = []
        while let argument = arguments.popFirst() {
            switch argument {
            case "--account":
                guard let next = arguments.popFirst(), !next.isEmpty, !next.hasPrefix("-") else { return nil }
                selector = next
            case let option where option.hasPrefix("--account="):
                selector = String(option.dropFirst("--account=".count))
                guard selector != "" else { return nil }
            case "read", "run":
                guard command == nil else { return nil }
                command = argument
            case "--no-newline", "-n", "--no-newline=true":
                guard command == "read" else { return nil }
                newline = false
            case "-f", "--force":
                guard command == "read" else { return nil }
            case "--no-masking", "--no-masking=true":
                guard command == "run" else { return nil }
                masking = false
            case "--no-masking=false":
                guard command == "run" else { return nil }
                masking = true
            case "--env-file":
                guard command == "run", let next = arguments.popFirst(), !next.hasPrefix("-"), !next.isEmpty else { return nil }
                files.append(next)
            case let option where option.hasPrefix("--env-file="):
                guard command == "run" else { return nil }
                files.append(String(option.dropFirst("--env-file=".count)))
            case "--":
                guard command == "run" else { return nil }
                child = Array(arguments)
                arguments = arguments.dropFirst(arguments.count)
            case let value where Secret.supports(value):
                guard command == "read", reference == nil else { return nil }
                reference = value
            default:
                return nil
            }
        }
        if command == "read", let reference {
            operation = .read(reference, newline: newline)
        } else if command == "run", !child.isEmpty {
            operation = .run(files: files, child: child, masking: masking)
        } else {
            return nil
        }
        account = selector
    }
}

enum Dotenv {
    // Complex dotenv syntax is delegated to 1Password.
    static func read(_ path: String) -> [String: String]? {
        guard !path.isEmpty, let contents = try? String(contentsOfFile: path, encoding: .utf8),
              !contents.utf8.contains(0), !contents.hasPrefix("\u{feff}") else { return nil }
        var assignments: [String: String] = [:]
        for raw in contents.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let name = parts[0].trimmingCharacters(in: .whitespaces)
            guard name.range(of: #"\A[A-Za-z_][A-Za-z_0-9]*\z"#, options: .regularExpression) != nil,
                  !name.hasPrefix("OP_") else { return nil }
            var value = parts[1].trimmingCharacters(in: .whitespaces)
            if let quote = value.first, quote == "\"" || quote == "'" {
                guard value.count >= 2, value.last == quote else { return nil }
                value = String(value.dropFirst().dropLast())
                guard !value.contains(quote), !value.contains("\\") else { return nil }
            } else {
                guard !value.contains("#"), !value.contains("\""), !value.contains("'") else { return nil }
            }
            guard !value.contains("$") else { return nil }
            assignments[name] = value
        }
        return assignments
    }
}

private struct Result {
    let output: Data
    let status: Int32
}

enum CLI {
    private static var executable: URL {
        Bundle.main.executableURL!.resolvingSymlinksInPath()
    }

    private static var native: String? {
        #if DEMO
        return executable.deletingLastPathComponent()
            .appendingPathComponent("../Resources/demo-op").standardizedFileURL.path
        #else
        return ["/opt/homebrew/bin/op", "/usr/local/bin/op"].first { path in
            FileManager.default.isExecutableFile(atPath: path) &&
                URL(fileURLWithPath: path).resolvingSymlinksInPath() != executable
        }
        #endif
    }

    private static func capture(_ path: String, _ arguments: [String], environment: [String: String],
                                operation: NativeOperation) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = environment
        let pipe = Pipe()
        process.standardOutput = pipe
        let stderr = Pipe()
        process.standardError = stderr
        let started = DispatchTime.now()
        try process.run()
        let diagnostics = NativeStderr()
        let drain = DispatchGroup()
        DispatchQueue.global().async(group: drain) {
            diagnostics.drain(stderr.fileHandleForReading, forwarding: operation != .accountList)
        }
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        drain.wait()
        let status = process.terminationReason == .uncaughtSignal ? 128 + process.terminationStatus : process.terminationStatus
        if status != 0 {
            let durationMS = (DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000
            NativeDiagnostics.record(operation, pid: process.processIdentifier, status: status,
                                     durationMS: durationMS, stderr: diagnostics.tail)
        }
        return Result(output: output, status: status)
    }

    private static func exec(_ path: String, arguments: [String], searchPath: Bool) -> Never {
        var argv = ([path] + arguments).map { strdup($0) }
        argv.append(nil)
        argv.withUnsafeMutableBufferPointer {
            guard let base = $0.baseAddress else { return }
            if searchPath { execvp(path, base) } else { execv(path, base) }
        }
        let code = errno
        fputs("op-cache: \(path): \(String(cString: strerror(code)))\n", stderr)
        exit(code == ENOENT ? 127 : 126)
    }

    static func emitEnvironment(_ names: [String]) -> Never {
        let values = names.reduce(into: [String: Data]()) { values, name in
            if let value = getenv(name) { values[name] = Data(bytes: value, count: strlen(value)) }
        }
        guard values.count == names.count, let data = try? JSONEncoder().encode(values) else { exit(1) }
        FileHandle.standardOutput.write(data)
        exit(0)
    }

    static func run(_ arguments: [String]) -> Never {
        guard let native else {
            fputs("op-cache: Install 1Password CLI in its Homebrew location first.\n", stderr)
            exit(127)
        }
        let environment = ProcessInfo.processInfo.environment
        func passthrough() -> Never { exec(native, arguments: arguments, searchPath: false) }
        guard let invocation = Invocation(arguments, environment: environment) else { passthrough() }

        var assignments: [String: String] = [:]
        let references: [String]
        var secretVariables: [String: String] = [:]
        switch invocation.operation {
        case .read(let reference, _):
            references = [reference]
        case .run(let files, _, _):
            for path in files {
                guard let file = Dotenv.read(path) else { passthrough() }
                assignments.merge(file) { _, new in new }
            }
            let effective = environment.merging(assignments) { _, new in new }
            for (name, value) in effective where value.lowercased().contains("op://") {
                guard !name.hasPrefix("OP_"), Secret.supports(value) else { passthrough() }
                secretVariables[name] = value
            }
            references = Array(Set(secretVariables.values)).sorted()
        }
        guard !references.isEmpty,
              let accounts = try? capture(native, ["account", "list", "--format", "json"],
                                          environment: environment, operation: .accountList),
              accounts.status == 0,
              let configs = try? JSONDecoder().decode([Account].self, from: accounts.output) else { passthrough() }
        let candidates = invocation.account.map { selector in configs.filter { $0.matches(selector) } } ?? configs
        guard candidates.count == 1, let account = candidates.first else { passthrough() }
        let secrets = references.map(account.secret)
        let client = CacheClient()
        guard let entries = client.call(.lookup(secrets, deferAccess: true))?.entries else { passthrough() }
        var values = entries.compactMapValues(\.value)
        var missingIDs = Set<String>()
        let missing = secrets.filter { values[$0.id] == nil && missingIDs.insert($0.id).inserted }
        let fresh: [String: Data]
        if missing.isEmpty {
            fresh = [:]
        } else {
            do {
                switch invocation.operation {
                case .read:
                    let result = try capture(native, ["read", "--account", account.user_uuid, "--no-newline", missing[0].reference],
                                             environment: environment, operation: .read)
                    guard result.status == 0 else { exit(result.status) }
                    fresh = [missing[0].id: result.output]
                case .run:
                    var fetchEnvironment = environment.filter { !$0.value.lowercased().contains("op://") }
                    let names = missing.map { "OPCACHE_FETCH_\($0.id)" }
                    for (name, secret) in zip(names, missing) { fetchEnvironment[name] = secret.reference }
                    let result = try capture(native, ["run", "--account", account.user_uuid, "--no-masking", "--",
                                                      executable.path, "__opcache_export"] + names,
                                             environment: fetchEnvironment, operation: .runPrefetch)
                    guard result.status == 0 else { exit(result.status) }
                    guard let decoded = try? JSONDecoder().decode([String: Data].self, from: result.output),
                          decoded.count == names.count else { passthrough() }
                    fresh = Dictionary(uniqueKeysWithValues: zip(names, missing).compactMap { name, secret in
                        decoded[name].map { (secret.id, $0) }
                    })
                    guard fresh.count == missing.count else { passthrough() }
                }
            } catch {
                passthrough()
            }
            values.merge(fresh) { _, new in new }
        }
        if case .run = invocation.operation {
            for (name, reference) in secretVariables {
                guard let data = values[account.secret(reference).id], !data.contains(0),
                      let string = String(data: data, encoding: .utf8) else { passthrough() }
                assignments[name] = string
            }
        }
        let submissions = missing.compactMap { secret in
            fresh[secret.id].map { Submission(secret: secret, revision: entries[secret.id]?.revision, value: $0) }
        }
        let hits = entries.compactMap { id, entry -> AccessReceipt? in
            guard entry.value != nil, let revision = entry.revision else { return nil }
            return AccessReceipt(id: id, revision: revision)
        }
        _ = client.call(.store(submissions, hits: hits))
        switch invocation.operation {
        case .read(_, let newline):
            guard let secret = secrets.first, let value = values[secret.id] else { passthrough() }
            FileHandle.standardOutput.write(value)
            if newline { FileHandle.standardOutput.write(Data([10])) }
            exit(0)
        case .run(_, let child, let masking):
            for (name, value) in assignments where setenv(name, value, 1) != 0 {
                fputs("op-cache: Could not set the child environment.\n", stderr)
                exit(1)
            }
            if masking {
                do {
                    exit(try MaskedCommand.run(child, secrets: Array(values.values)))
                } catch let error as POSIXError {
                    let code = error.code.rawValue
                    fputs("op-cache: \(child[0]): \(String(cString: strerror(code)))\n", stderr)
                    exit(code == ENOENT ? 127 : 126)
                } catch {
                    fputs("op-cache: Could not run the command with masking.\n", stderr)
                    exit(126)
                }
            }
            exec(child[0], arguments: Array(child.dropFirst()), searchPath: true)
        }
    }
}
