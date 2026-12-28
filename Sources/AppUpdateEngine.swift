import Foundation
import CryptoKit
import SystemConfiguration
import Darwin

struct UpdateFailure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// Only stable vX.Y.Z releases are eligible. Never compare version strings lexically.
struct AppVersion: Comparable, CustomStringConvertible {
    private let parts: [Int]
    var description: String { parts.map(String.init).joined(separator: ".") }

    init?(_ text: String) {
        guard text.utf8.count <= 24 else { return nil }
        let fields = text.split(separator: ".", omittingEmptySubsequences: false)
        let values = fields.compactMap { Int($0) }
        guard fields.count == 3, values.count == 3, values.allSatisfy({ $0 >= 0 }),
              values.map(String.init).joined(separator: ".") == text else { return nil }
        parts = values
    }
    static func < (lhs: Self, rhs: Self) -> Bool { lhs.parts.lexicographicallyPrecedes(rhs.parts) }
}

struct UpdateRelease: Decodable {
    struct Asset: Decodable {
        let name: String
        let size: Int
        let state: String
    }
    let tag_name: String
    let draft: Bool
    let prerelease: Bool
    let assets: [Asset]

    func candidate(after installed: AppVersion) throws -> (version: AppVersion, name: String, size: Int)? {
        guard !draft, !prerelease, tag_name.hasPrefix("v"),
              let version = AppVersion(String(tag_name.dropFirst())), version > installed else { return nil }
        let name = "SplitProxy-\(tag_name)-arm64.zip"
        let uploaded = assets.filter { $0.state == "uploaded" }
        guard let zip = uploaded.first(where: { $0.name == name }),
              (1...128 * 1024 * 1024).contains(zip.size),
              uploaded.contains(where: { $0.name == name + ".sig" && $0.size == 64 })
        else { throw UpdateFailure("正式版缺少可用的 Apple 芯片更新包或签名。") }
        return (version, name, zip.size)
    }
}

// The app holds no GitHub credential. gh handles private release access using
// the login of the current macOS user. Never execute commands from a release.
struct GitHubReleases {
    static let repository = "jiangzhu123/SplitProxy"
    let cli: URL

    init() throws {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let paths = [home.appendingPathComponent(".local/bin/gh").path, "/opt/homebrew/bin/gh", "/usr/local/bin/gh"]
        guard let path = paths.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            throw UpdateFailure("需要安装 GitHub CLI（gh），并登录可访问私有仓库的账号。")
        }
        cli = URL(fileURLWithPath: path)
    }

    private var environment: [String: String] {
        var env = ["HOME": FileManager.default.homeDirectoryForCurrentUser.path, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                   "GH_HOST": "github.com", "GH_NO_UPDATE_NOTIFIER": "1", "GH_PROMPT_DISABLED": "1",
                   "GH_PAGER": "cat", "GIT_TERMINAL_PROMPT": "0"]
        // Go's HTTP client does not inherit the macOS proxy by default. Follow
        // the active loopback proxy; never send this request to an internal core port.
        if let proxies = SCDynamicStoreCopyProxies(nil) as? [String: Any],
           (proxies["HTTPSEnable"] as? NSNumber)?.boolValue == true,
           let host = proxies["HTTPSProxy"] as? String, ["127.0.0.1", "localhost"].contains(host),
           let port = proxies["HTTPSPort"] as? Int, (1...65535).contains(port) {
            env["HTTPS_PROXY"] = "http://127.0.0.1:\(port)"
        }
        return env
    }

    func latest() throws -> UpdateRelease {
        let json = try updateCommand(cli, ["api", "--hostname", "github.com", "repos/\(Self.repository)/releases/latest"],
                                     environment: environment, timeout: 35,
                                     failure: "无法查询私有发布版，请检查网络和 gh 的 GitHub 登录状态。")
        return try JSONDecoder().decode(UpdateRelease.self, from: json)
    }

    func download(tag: String, name: String, to folder: URL) throws {
        try updateCommand(cli, ["release", "download", tag, "--repo", "github.com/\(Self.repository)",
                                "--pattern", name, "--pattern", name + ".sig", "--dir", folder.path],
                          environment: environment, timeout: 300, failure: "下载更新失败，请稍后重试。")
    }
}

// Avoid shell interpolation, interactive prompts and exposing gh diagnostics to the UI.
@discardableResult
private func updateCommand(_ executable: URL, _ args: [String], environment: [String: String]? = nil,
                           timeout: TimeInterval, failure: String) throws -> Data {
    let task = Process(), output = Pipe()
    task.executableURL = executable
    task.arguments = args
    task.standardInput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice
    task.standardOutput = output
    if let environment { task.environment = environment }
    try task.run()
    let timer = DispatchWorkItem { if task.isRunning { task.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
    defer { timer.cancel() }
    let result = output.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw UpdateFailure(failure) }
    return result
}

struct AppUpdateEngine {
    struct Identity: Equatable {
        let version: AppVersion
        let build: Int

        init(plist: Data) throws {
            guard let meta = try PropertyListSerialization.propertyList(from: plist, format: nil) as? [String: Any],
                  meta["CFBundleIdentifier"] as? String == "com.splitproxy.macos",
                  meta["CFBundleExecutable"] as? String == "SplitProxy",
                  let text = meta["CFBundleShortVersionString"] as? String, let version = AppVersion(text),
                  let buildText = meta["CFBundleVersion"] as? String, let build = Int(buildText), build > 0
            else { throw UpdateFailure("更新包的应用标识或版本无效。") }
            if let minimum = meta["LSMinimumSystemVersion"] as? String {
                // LSMinimumSystemVersion commonly uses two fields (e.g. 13.0).
                let fields = minimum.split(separator: ".", omittingEmptySubsequences: false)
                let normalized = minimum + String(repeating: ".0", count: max(0, 3 - fields.count))
                guard let required = AppVersion(normalized) else { throw UpdateFailure("无法判断系统版本要求。") }
                let os = ProcessInfo.processInfo.operatingSystemVersion
                guard let system = AppVersion("\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"), system >= required
                else { throw UpdateFailure("当前 macOS 版本低于新版本的要求。") }
            }
            self.version = version
            self.build = build
        }

        init(app: URL) throws {
            try self.init(plist: Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")))
        }
    }

    // Own just the downloaded files until quit. An interrupted check never arms an install.
    final class Pending {
        let archive: URL
        let identity: Identity
        fileprivate init(archive: URL, identity: Identity) {
            self.archive = archive
            self.identity = identity
        }
        deinit { try? FileManager.default.removeItem(at: archive.deletingLastPathComponent()) }
    }

    let app: URL
    let backups: URL
    let installed: Identity
    private let key: Curve25519.Signing.PublicKey
    private let originalFileID: UInt64

    init(app: URL, backups: URL) throws {
        self.app = app
        self.backups = backups
        installed = try Identity(app: app)
        key = try Self.key(in: app)
        originalFileID = try Self.fileID(app)
    }

    private static func fileID(_ app: URL) throws -> UInt64 {
        let attrs = try FileManager.default.attributesOfItem(atPath: app.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory, let id = attrs[.systemFileNumber] as? NSNumber
        else { throw UpdateFailure("无法确认当前应用位置。") }
        return id.uint64Value
    }

    private static func key(in app: URL) throws -> Curve25519.Signing.PublicKey {
        let text = try String(contentsOf: app.appendingPathComponent("Contents/Resources/UpdatePublicKey"), encoding: .utf8)
        guard let data = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines))
        else { throw UpdateFailure("缺少有效的更新公钥。") }
        return try Curve25519.Signing.PublicKey(rawRepresentation: data)
    }

    func check() throws -> Pending? {
        let github = try GitHubReleases()
        return try prepare(try github.latest(), download: github.download)
    }

    func prepare(_ release: UpdateRelease, download: (String, String, URL) throws -> Void) throws -> Pending? {
        guard let update = try release.candidate(after: installed.version) else { return nil }
        let files = FileManager.default
        let dir = files.temporaryDirectory.appendingPathComponent("SplitProxy-update-" + UUID().uuidString)
        try files.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            try download(release.tag_name, update.name, dir)
            let zip = dir.appendingPathComponent(update.name)
            try verify(zip, expectedSize: update.size)
            let plist = try updateCommand(URL(fileURLWithPath: "/usr/bin/unzip"),
                ["-p", zip.path, "SplitProxy.app/Contents/Info.plist"], timeout: 10, failure: "更新包缺少应用信息。")
            let identity = try Identity(plist: plist)
            guard identity.version == update.version, identity.build > installed.build else {
                throw UpdateFailure("更新包与发布版本不符，或构建号没有增加。")
            }
            return Pending(archive: zip, identity: identity)
        } catch {
            try? files.removeItem(at: dir)
            throw error
        }
    }

    private func verify(_ zip: URL, expectedSize: Int? = nil) throws {
        let signature = zip.appendingPathExtension("sig")
        let info = try zip.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
        let sig = try signature.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true,
              sig.isRegularFile == true, sig.isSymbolicLink != true, sig.fileSize == 64,
              let size = info.fileSize, (1...128 * 1024 * 1024).contains(size),
              expectedSize == nil || size == expectedSize,
              try key.isValidSignature(Data(contentsOf: signature), for: Data(contentsOf: zip, options: .mappedIfSafe))
        else { throw UpdateFailure("更新包签名或大小不符，已拒绝安装。") }
    }

    // Only called for a normal exit, after the proxy workers have stopped.
    // Stage on the same volume, then swap in one filesystem operation. The
    // old app becomes the backup. A failed swap leaves the live path intact.
    @discardableResult
    func install(_ pending: Pending) throws -> URL {
        let files = FileManager.default
        try verify(pending.archive)
        let dir = backups.appendingPathComponent("before-update-\(pending.identity.version)-" + UUID().uuidString)
        try files.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let replacement = dir.appendingPathComponent("SplitProxy.app")
        do {
            try updateCommand(URL(fileURLWithPath: "/usr/bin/ditto"), ["-x", "-k", pending.archive.path, dir.path],
                              timeout: 20, failure: "无法解包更新。")
            try updateCommand(URL(fileURLWithPath: "/usr/bin/codesign"),
                              ["--verify", "--strict", "--deep", replacement.path], timeout: 10, failure: "应用签名验证失败。")
            guard try Identity(app: replacement) == pending.identity,
                  try Self.key(in: replacement).rawRepresentation == key.rawRepresentation,
                  try Self.fileID(app) == originalFileID, try Identity(app: app) == installed,
                  pending.identity.version > installed.version, pending.identity.build > installed.build
            else { throw UpdateFailure("应用或更新公钥发生变化，已停止安装。") }
            guard renamex_np(app.path, replacement.path, UInt32(RENAME_SWAP)) == 0 else {
                throw UpdateFailure("无法替换应用，请检查「应用程序」的写入权限和磁盘空间。")
            }
        } catch {
            try? files.removeItem(at: dir)
            throw error
        }
        return replacement
    }
}
