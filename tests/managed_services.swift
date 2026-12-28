// swiftc Sources/ManagedServices.swift tests/managed_services.swift -o /tmp/sp-services-test
import Foundation
import Darwin

@main
enum ServiceTests {
    typealias Role = ManagedServices.Role

    static func main() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = ServiceLog(directory: dir, name: "tiny.log", limit: 8)
        let previous = log.url.appendingPathExtension("1")
        try Data("old-record-ABCDEFGH".utf8).write(to: log.url)
        try log.append(Data())
        func contents(_ file: URL) -> String { (try? String(contentsOf: file, encoding: .utf8)) ?? "" }
        precondition(contents(log.url).isEmpty && contents(previous) == "ABCDEFGH")
        try log.append(Data("0123456789abcdefG".utf8))
        precondition(contents(previous) == "89abcdef" && contents(log.url) == "G")
        try Data().write(to: log.url)
        try log.append(Data("next".utf8))
        precondition(contents(log.url) == "next" && contents(previous) == "89abcdef")
        for file in [log.url, previous] {
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            precondition(attributes[.posixPermissions] as? Int == 0o600)
        }
        print("PASS oversized log migration, rotation, clear and file permissions")

        // No SplitProxy ports or real settings. A harmless shell child exits
        // when its marker appears. All control is scoped to this private dir.
        func marker(_ role: Role) -> URL { dir.appendingPathComponent(role.rawValue + ".stop") }
        func lines(_ role: Role) -> [String] {
            contents(dir.appendingPathComponent(role.rawValue + ".log")).split(separator: "\n").map(String.init)
        }
        func waitFor(_ description: String, _ condition: () -> Bool) {
            let deadline = Date().addingTimeInterval(5)
            while !condition() {
                precondition(Date() < deadline, description)
                Thread.sleep(forTimeInterval: 0.02)
            }
        }
        let script = """
        echo "$2"
        while [ ! -f "$1" ]; do /bin/sleep 0.04; done
        /bin/rm "$1"
        exit 1
        """
        func plan(_ role: Role, _ retry: Bool) -> ManagedServices.Launch {
            .init(command: ["/bin/sh", "-c", script, "test", marker(role).path, retry ? "recovered" : "started"])
        }
        let events = DispatchSemaphore(value: 0)
        var reports: [String] = []
        func report(_ role: Role, _ ok: Bool) {
            reports.append(role.rawValue + (ok ? "+" : "-"))
            events.signal()
        }
        let group = ManagedServices(directory: dir, delays: [0.05, 0.1, 0.15], plan: plan, onRecovery: report)
        precondition(group.start())
        defer { group.stop() }
        waitFor("startup logs") { Role.allCases.allSatisfy { lines($0) == ["started"] } }
        for role in Role.allCases {
            try Data().write(to: marker(role))
            precondition(events.wait(timeout: .now() + 5) == .success && reports.last == role.rawValue + "+")
            waitFor("replacement logs") { lines(role) == ["started", "recovered"] }
        }
        try Data().write(to: marker(.router))
        precondition(events.wait(timeout: .now() + 5) == .success)
        precondition(reports == ["mihomo+", "router+", "backend+", "router-"])
        precondition(Role.allCases.allSatisfy { lines($0) == ["started", "recovered"] })
        group.stop()
        print("PASS individual recovery and crash budget")

        let pending = ManagedServices(directory: dir, delays: [0.6], plan: plan, onRecovery: report)
        precondition(pending.start())
        waitFor("second start") { Role.allCases.allSatisfy { lines($0).count == 3 } }
        try Data().write(to: marker(.mihomo))
        waitFor("child exited") { !FileManager.default.fileExists(atPath: marker(.mihomo).path) }
        Thread.sleep(forTimeInterval: 0.1)
        pending.stop()
        precondition(events.wait(timeout: .now() + 0.8) == .timedOut)
        precondition(Role.allCases.allSatisfy { lines($0).count == 3 })
        print("PASS deliberate quit cancels pending restart")
    }
}
