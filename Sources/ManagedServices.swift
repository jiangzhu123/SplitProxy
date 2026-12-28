import Foundation
import Darwin

/// Keep the current segment and its immediate predecessor. The Python log
/// reader and Clear action lock this same inode. Never rename an active file.
struct ServiceLog {
    let url: URL
    let limit: Int

    init(directory: URL, name: String, limit: Int? = nil) {
        self.url = directory.appendingPathComponent(name)
        self.limit = limit ?? ((name == "mihomo.log" ? 8 : 1) * 1024 * 1024)
    }

    func consume(_ pipe: Pipe) {
        try? append(Data())  // Bound logs left behind by earlier versions.
        pipe.fileHandleForReading.readabilityHandler = { handle in
            let bytes = handle.availableData
            if bytes.isEmpty {
                handle.readabilityHandler = nil
            } else {
                // Continue draining even if the volume is full.
                try? self.append(bytes)
            }
        }
    }

    func append(_ data: Data) throws {
        let fd = Darwin.open(url.path, O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteUnknown) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        guard flock(fd, LOCK_EX) == 0 else { throw CocoaError(.fileWriteUnknown) }
        _ = fchmod(fd, 0o600)
        var size = Int(try file.seekToEnd())
        var offset = 0
        while offset < data.count || size > limit {
            if size >= limit {
                try file.seek(toOffset: UInt64(size - limit))
                let tail = try file.read(upToCount: limit) ?? Data()
                let previous = Darwin.open(url.path + ".1", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
                guard previous >= 0 else { throw CocoaError(.fileWriteUnknown) }
                let archive = FileHandle(fileDescriptor: previous, closeOnDealloc: true)
                _ = fchmod(previous, 0o600)
                try archive.write(contentsOf: tail)
                try archive.close()
                try file.truncate(atOffset: 0)
                size = 0
            }
            let count = min(data.count - offset, limit - size)
            if count > 0 {
                try file.write(contentsOf: data[offset..<(offset + count)])
                offset += count
                size += count
            }
        }
    }
}

/// Own only the processes launched by this instance. All child state, restart
/// timers and shutdown are serialized off the AppKit thread.
final class ManagedServices {
    enum Role: String, CaseIterable {
        case mihomo, router, backend

        var title: String {
            switch self {
            case .mihomo: return "代理内核"
            case .router: return "应用分流"
            case .backend: return "管理后台"
            }
        }
    }

    struct Launch {
        let command: [String]
        var environment: [String: String]? = nil
        var ports: [UInt16] = []
    }

    private let queue = DispatchQueue(label: "com.splitproxy.services")
    private let directory: URL
    private let plan: (Role, Bool) -> Launch
    private let onRecovery: (Role, Bool) -> Void
    private let delays: [TimeInterval]
    private var children: [Role: Process] = [:]
    private var attempts: [TimeInterval] = []
    private var pending = false
    private var stopped = false

    init(directory: URL, delays: [TimeInterval] = [0.25, 1, 3],
         plan: @escaping (Role, Bool) -> Launch,
         onRecovery: @escaping (Role, Bool) -> Void) {
        self.directory = directory
        self.delays = delays
        self.plan = plan
        self.onRecovery = onRecovery
    }

    func start() -> Bool {
        queue.sync {
            guard !stopped, children.isEmpty else { return false }
            for role in Role.allCases {
                guard launch(role, recovering: false) else {
                    stopAll()
                    return false
                }
            }
            return true
        }
    }

    func stop() {
        queue.sync { stopAll() }
    }

    private func stopAll() {
        stopped = true
        for role in Role.allCases.reversed() {
            if let process = children.removeValue(forKey: role) { terminate(process) }
        }
    }

    private func launch(_ role: Role, recovering: Bool) -> Bool {
        let spec = plan(role, recovering)
        guard let executable = spec.command.first, !spec.ports.contains(where: Self.portOpen) else { return false }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = Array(spec.command.dropFirst())
        process.environment = spec.environment
        let output = Pipe(), errors = Pipe()
        process.standardOutput = output
        process.standardError = errors
        process.terminationHandler = { [weak self] exited in
            self?.queue.async { [weak self] in
                guard let self = self, self.children[role] === exited else { return }
                self.children[role] = nil
                self.scheduleRecovery(role)
            }
        }
        do { try process.run() } catch { return false }
        ServiceLog(directory: directory, name: role.rawValue + ".log").consume(output)
        ServiceLog(directory: directory, name: role.rawValue + ".err.log").consume(errors)
        let deadline = ProcessInfo.processInfo.systemUptime + (role == .backend && recovering ? 10 : 5)
        while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
            if spec.ports.allSatisfy(Self.portOpen) && process.isRunning {
                children[role] = process
                return true
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        terminate(process)
        return false
    }

    private func scheduleRecovery(_ failed: Role) {
        guard !stopped, !pending else { return }
        let now = ProcessInfo.processInfo.systemUptime
        attempts.removeAll { now - $0 >= 60 }
        guard attempts.count < delays.count else {
            stopAll()
            onRecovery(failed, false)
            return
        }
        pending = true
        let delay = delays[attempts.count]
        attempts.append(now)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self = self, !self.stopped else { return }
            self.pending = false
            // If several children exited together, restore dependencies first.
            for role in Role.allCases where self.children[role]?.isRunning != true {
                self.children[role] = nil
                guard self.launch(role, recovering: true) else {
                    self.scheduleRecovery(role)
                    return
                }
            }
            self.onRecovery(failed, true)
        }
    }

    private func terminate(_ process: Process) {
        guard process.isRunning else { return }
        process.terminate()
        let deadline = ProcessInfo.processInfo.systemUptime + 2
        while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }

    static func portOpen(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        } == 0
    }
}
