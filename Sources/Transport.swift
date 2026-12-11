import Darwin
import Foundation

enum SocketFailure: Error {
    case unavailable, oversized
}

private func withAddress<T>(_ url: URL, _ work: (UnsafePointer<sockaddr>, socklen_t) -> T) throws -> T {
    let path = Array(url.path.utf8CString)
    var address = sockaddr_un()
    guard path.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw SocketFailure.unavailable }
    address.sun_family = sa_family_t(AF_UNIX)
    let length = MemoryLayout.size(ofValue: address)
    address.sun_len = UInt8(length)
    withUnsafeMutableBytes(of: &address.sun_path) { destination in
        path.withUnsafeBytes { destination.copyBytes(from: $0) }
    }
    return withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { work($0, socklen_t(length)) }
    }
}

private func checkOwner(_ fd: Int32) throws {
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else { throw SocketFailure.unavailable }
    var enabled: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
}

private func readPacket<T: Decodable>(_ type: T.Type, from fd: Int32) throws -> T {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 16384)
    while true {
        let count = read(fd, &buffer, buffer.count)
        if count == 0 { return try JSONDecoder().decode(type, from: data) }
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw SocketFailure.unavailable }
        guard data.count + count <= 8 * 1024 * 1024 else { throw SocketFailure.oversized }
        data.append(contentsOf: buffer.prefix(count))
    }
}

private func writePacket<T: Encodable>(_ packet: T, to fd: Int32) throws {
    let data = try JSONEncoder().encode(packet)
    guard data.count <= 8 * 1024 * 1024 else { throw SocketFailure.oversized }
    try data.withUnsafeBytes { bytes in
        var offset = 0
        while offset < bytes.count {
            guard let base = bytes.baseAddress else { throw SocketFailure.unavailable }
            let count = write(fd, base.advanced(by: offset), bytes.count - offset)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw SocketFailure.unavailable }
            offset += count
        }
    }
    shutdown(fd, SHUT_WR)
}

private func timeout(_ fd: Int32, seconds: Int) {
    var limit = timeval(tv_sec: seconds, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
}

struct CacheClient {
    func call(_ request: Request) -> Reply? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        do {
            guard try withAddress(Configuration.socketURL, { connect(fd, $0, $1) }) == 0 else { return nil }
            try checkOwner(fd)
            switch request {
            case .lookup: timeout(fd, seconds: 10)
            case .store: timeout(fd, seconds: 180)
            #if DEMO
            case .demo: timeout(fd, seconds: 10)
            #endif
            }
            try writePacket(request, to: fd)
            return try readPacket(Reply.self, from: fd)
        } catch {
            return nil
        }
    }
}

final class CacheServer {
    private let fd: Int32
    private let lock: Int32
    private let workers = DispatchSemaphore(value: 16)

    init() throws {
        let url = Configuration.socketURL
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(directory.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), (info.st_mode & 0o077) == 0 else { throw SocketFailure.unavailable }

        lock = open(directory.appendingPathComponent("agent.lock").path, O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_RDWR, 0o600)
        guard lock >= 0 else { throw SocketFailure.unavailable }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            close(lock)
            throw SocketFailure.unavailable
        }

        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            close(lock)
            throw SocketFailure.unavailable
        }
        do {
            unlink(url.path)
            guard try withAddress(url, { bind(fd, $0, $1) }) == 0,
                  chmod(url.path, 0o600) == 0, listen(fd, 16) == 0 else { throw SocketFailure.unavailable }
        } catch {
            close(fd)
            close(lock)
            throw error
        }
    }

    func start(handle: @escaping (Request) -> Reply) {
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            while true {
                let connection = accept(fd, nil, nil)
                if connection < 0 && errno == EINTR { continue }
                guard connection >= 0 else { return }
                guard workers.wait(timeout: .now()) == .success else {
                    close(connection)
                    continue
                }
                DispatchQueue.global(qos: .userInitiated).async {
                    defer {
                        close(connection)
                        self.workers.signal()
                    }
                    do {
                        try checkOwner(connection)
                        timeout(connection, seconds: 5)
                        let request = try readPacket(Request.self, from: connection)
                        let reply = DispatchQueue.main.sync { handle(request) }
                        try writePacket(reply, to: connection)
                    } catch {
                        return
                    }
                }
            }
        }
    }
}
