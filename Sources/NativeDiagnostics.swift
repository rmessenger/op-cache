import Darwin
import Foundation

enum NativeOperation: String, Encodable {
    case accountList = "account-list"
    case read
    case runPrefetch = "run-prefetch"
}

// The drain owns the buffer until the caller has waited for the drain to finish.
final class NativeStderr: @unchecked Sendable {
    private(set) var tail = Data()

    func drain(_ input: FileHandle, forwarding: Bool) {
        let limit = 32 * 1024
        while let chunk = try? input.read(upToCount: 8192), !chunk.isEmpty {
            if forwarding { try? FileHandle.standardError.write(contentsOf: chunk) }
            tail.append(chunk)
            if tail.count > limit { tail.removeFirst(tail.count - limit) }
        }
    }
}

enum NativeDiagnostics {
    private struct Failure: Encodable {
        let time = Date()
        let operation: NativeOperation
        let nativePID: Int32
        let exitStatus: Int32
        let durationMS: UInt64
        let stderrPresent: Bool
        let indicators: [String]
    }

    // Persist fixed phrases only. Native stderr can contain item names, references, and URLs.
    private static let indicators = [
        "requestdelegatedsession", "delegated session", "cannot setup session", "cannot set up session",
        "session has expired", "session expired", "session is not valid", "not signed in",
        "sign in", "sign-in", "signin", "sso", "oauth", "identity provider", "google", "biometric",
        "unlock", "authentication", "authenticate", "authorization", "authorize", "approval", "cancel", "dismiss", "denied",
        "timed out", "timeout", "connection reset", "desktop app", "ipc", "xpc",
        "not found", "isn't an item", "isn't a vault", "forbidden", "invalid secret reference",
    ]

    static func record(_ operation: NativeOperation, pid: Int32, status: Int32,
                       durationMS: UInt64, stderr: Data) {
        let text = String(decoding: stderr, as: UTF8.self).lowercased()
        let event = Failure(operation: operation, nativePID: pid, exitStatus: status, durationMS: durationMS,
                            stderrPresent: !stderr.isEmpty, indicators: indicators.filter { text.contains($0) })
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard var line = try? encoder.encode(event) else { return }
        line.append(10)

        let folder = Configuration.socketURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                  attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(folder.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), (info.st_mode & 0o077) == 0 else { return }

        let path = folder.appendingPathComponent("native-errors.jsonl").path
        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0, fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              (info.st_mode & 0o077) == 0 else { return }

        if info.st_size + off_t(line.count) > 64 * 1024, ftruncate(fd, 0) != 0 { return }
        line.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var offset = 0
            while offset < bytes.count {
                let count = write(fd, base.advanced(by: offset), bytes.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return }
                offset += count
            }
        }
    }
}
