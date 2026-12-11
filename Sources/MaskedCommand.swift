import Darwin
import Foundation

enum MaskedCommand {
    private static let forwardedSignals = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]

    private struct Output {
        let readEnd: FileHandle
        let writeEnd: FileHandle
        let destination: Int32

        init(destination: Int32) throws {
            var descriptors: [Int32] = [-1, -1]
            guard pipe(&descriptors) == 0 else { throw MaskedCommand.error(errno) }
            do {
                for index in descriptors.indices where descriptors[index] <= STDERR_FILENO {
                    let copy = fcntl(descriptors[index], F_DUPFD_CLOEXEC, STDERR_FILENO + 1)
                    guard copy >= 0 else { throw MaskedCommand.error(errno) }
                    close(descriptors[index])
                    descriptors[index] = copy
                }
            } catch {
                descriptors.forEach { close($0) }
                throw error
            }
            readEnd = FileHandle(fileDescriptor: descriptors[0], closeOnDealloc: true)
            writeEnd = FileHandle(fileDescriptor: descriptors[1], closeOnDealloc: true)
            self.destination = destination
        }

        func forward(mask: SecretMask) {
            defer { try? readEnd.close() }
            var redactor = SecretMask.Stream(mask: mask)
            var buffer = [UInt8](repeating: 0, count: 65536)
            while true {
                let count = read(readEnd.fileDescriptor, &buffer, buffer.count)
                if count < 0 && errno == EINTR { continue }
                guard count >= 0 else { return }
                let output = redactor.filter(Data(buffer.prefix(count)), atEnd: count == 0)
                guard writeAll(output), count > 0 else { return }
            }
        }

        private func writeAll(_ data: Data) -> Bool {
            data.withUnsafeBytes { bytes in
                guard let base = bytes.baseAddress else { return true }
                var written = 0
                while written < bytes.count {
                    let count = write(destination, base.advanced(by: written), bytes.count - written)
                    if count < 0 && errno == EINTR { continue }
                    guard count > 0 else { return false }
                    written += count
                }
                return true
            }
        }
    }

    private static func error(_ status: Int32) -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: status) ?? .EIO)
    }

    private static func check(_ status: Int32) throws {
        guard status == 0 else { throw error(status) }
    }

    private static func spawn(_ arguments: [String], outputs: [Output]) throws -> pid_t {
        var actions: posix_spawn_file_actions_t?
        try check(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        for output in outputs {
            try check(posix_spawn_file_actions_adddup2(&actions, output.writeEnd.fileDescriptor, output.destination))
            try check(posix_spawn_file_actions_addclose(&actions, output.readEnd.fileDescriptor))
            try check(posix_spawn_file_actions_addclose(&actions, output.writeEnd.fileDescriptor))
        }

        var attributes: posix_spawnattr_t?
        try check(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        var defaults = sigset_t()
        sigemptyset(&defaults)
        for number in forwardedSignals + [SIGPIPE] { sigaddset(&defaults, number) }
        try check(posix_spawnattr_setsigdefault(&attributes, &defaults))
        try check(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGDEF)))

        var argv: [UnsafeMutablePointer<CChar>?] = []
        defer { argv.forEach { free($0) } }
        for argument in arguments {
            guard let pointer = strdup(argument) else { throw error(errno) }
            argv.append(pointer)
        }
        argv.append(nil)
        var pid: pid_t = 0
        try check(posix_spawnp(&pid, arguments[0], &actions, &attributes, &argv, environ))
        return pid
    }

    static func run(_ arguments: [String], secrets: [Data]) throws -> Int32 {
        let mask = SecretMask(secrets)
        let outputs = try [Output(destination: STDOUT_FILENO), Output(destination: STDERR_FILENO)]
        let pid = try spawn(arguments, outputs: outputs)
        outputs.forEach { try? $0.writeEnd.close() }

        signal(SIGPIPE, SIG_IGN)
        let relays = forwardedSignals.map { number in
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
            source.setEventHandler { kill(pid, number) }
            source.activate()
            return source
        }
        defer { relays.forEach { $0.cancel() } }

        let forwarding = DispatchGroup()
        for output in outputs {
            DispatchQueue.global().async(group: forwarding) { output.forward(mask: mask) }
        }
        var status: Int32 = 0
        var waited: pid_t
        repeat {
            waited = waitpid(pid, &status, 0)
        } while waited < 0 && errno == EINTR
        guard waited == pid else { throw error(errno) }
        forwarding.wait()
        let terminationSignal = status & 0x7f
        return terminationSignal == 0 ? (status >> 8) & 0xff : 128 + terminationSignal
    }
}
