import Foundation
import CryptoKit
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

// The client never reads gh configuration, browser cookies or login credentials.
// Build URLs from the pinned repository and the validated release tag, not
// arbitrary links in release notes. The signed ZIP remains the root of trust.
struct GitHubReleases {
    static let repository = "jiangzhu123/SplitProxy"
    static let latestURL = URL(string: "https://github.com/\(repository)/releases/latest/download/SplitProxy-update.json")!
    static let apiURL = URL(string: "https://api.github.com/repos/\(repository)/releases/latest")!
    let configuration: URLSessionConfiguration

    init(configuration: URLSessionConfiguration = .ephemeral) {
        self.configuration = configuration
    }

    func latest() throws -> UpdateRelease {
        // Avoid sharing the anonymous REST quota with every user on the same exit IP.
        // Fall back to the API for older releases or a temporarily unavailable asset.
        if let data = try? PublicTransfer(limit: 32 * 1024).fetch(Self.latestURL, configuration: configuration),
           let release = try? JSONDecoder().decode(UpdateRelease.self, from: data) {
            return release
        }
        let bytes = try PublicTransfer(limit: 2 * 1024 * 1024).fetch(Self.apiURL, configuration: configuration)
        do { return try JSONDecoder().decode(UpdateRelease.self, from: bytes) }
        catch { throw UpdateFailure("无法读取 GitHub 正式版信息，请稍后重试。") }
    }

    func download(tag: String, name: String, to folder: URL) throws {
        guard tag.first == "v", AppVersion(String(tag.dropFirst())) != nil,
              name == "SplitProxy-\(tag)-arm64.zip" else { throw UpdateFailure("发布文件名不正确。") }
        for file in [name + ".sig", name] {
            let url = URL(string: "https://github.com/\(Self.repository)/releases/download/\(tag)/\(file)")!
            let transfer = PublicTransfer(limit: file == name ? 128 * 1024 * 1024 : 64)
            try transfer.fetch(url, configuration: configuration, destination: folder.appendingPathComponent(file))
        }
    }
}

// One transfer per delegate. URLSession serializes callbacks; the updater's
// background worker waits for completion without blocking AppKit.
final class PublicTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let done = DispatchSemaphore(value: 0)
    private var output: FileHandle?
    private var body = Data()
    private var received = 0
    private var failure: Error?

    init(limit: Int) { self.limit = limit }

    static func allowed(_ url: URL) -> Bool {
        guard url.scheme == "https", url.user == nil, url.password == nil,
              url.port == nil || url.port == 443, let host = url.host?.lowercased() else { return false }
        return ["api.github.com", "github.com", "release-assets.githubusercontent.com",
                "objects.githubusercontent.com", "github-releases.githubusercontent.com"].contains(host)
    }

    @discardableResult
    func fetch(_ url: URL, configuration: URLSessionConfiguration, destination: URL? = nil) throws -> Data {
        guard Self.allowed(url) else { throw UpdateFailure("更新地址不受信任。") }
        if let destination {
            try Data().write(to: destination, options: .withoutOverwriting)
            output = try FileHandle(forWritingTo: destination)
        }
        defer { try? output?.close() }
        let config = configuration.copy() as! URLSessionConfiguration
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpAdditionalHeaders = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = destination == nil ? 40 : 300
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.setValue("SplitProxy-macOS", forHTTPHeaderField: "User-Agent")
        request.setValue(url.host == "api.github.com" ? "application/vnd.github+json" : "application/octet-stream", forHTTPHeaderField: "Accept")
        session.dataTask(with: request).resume()
        done.wait()
        if let failure { throw failure }
        return body
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard let url = request.url, Self.allowed(url) else {
            failure = UpdateFailure("GitHub 返回了不受信任的下载地址。")
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse, let url = http.url, Self.allowed(url), http.statusCode == 200 else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            if failure == nil {
                failure = UpdateFailure([403, 429].contains(code)
                    ? "GitHub 暂时限制访问，请稍后再检查。"
                    : "无法获取 GitHub 正式版（HTTP \(code)），请检查网络或稍后重试。")
            }
            completionHandler(.cancel)
            return
        }
        guard response.expectedContentLength <= Int64(limit) else {
            failure = UpdateFailure("更新文件超出大小限制。")
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil else { return }
        received += data.count
        guard received <= limit else {
            failure = UpdateFailure("更新文件超出大小限制。")
            dataTask.cancel()
            return
        }
        do {
            if let output { try output.write(contentsOf: data) }
            else { body.append(data) }
        } catch {
            failure = error
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if failure == nil && error != nil { failure = UpdateFailure("无法连接 GitHub，请检查网络后重试。") }
        done.signal()
    }
}

@discardableResult
private func updateCommand(_ executable: URL, _ args: [String],
                           timeout: TimeInterval, failure: String) throws -> Data {
    let task = Process(), output = Pipe()
    task.executableURL = executable
    task.arguments = args
    task.standardInput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice
    task.standardOutput = output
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

    func check(using github: GitHubReleases = GitHubReleases()) throws -> Pending? {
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
