// Offline. Generate a disposable test key, or pass the actual ZIP as the
// only argument to exercise the publisher's signature. Never open the live app.
import Foundation
import CryptoKit

// Intercept every URL during these tests, including the fallback and errors.
final class ReleaseFixture: URLProtocol, @unchecked Sendable {
    static var replies: [URL: (Int, Data)] = [:]
    static var requests: [URL] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let url = request.url!
        Self.requests.append(url)
        let anonymous = request.value(forHTTPHeaderField: "Authorization") == nil &&
            request.value(forHTTPHeaderField: "Cookie") == nil && request.httpMethod == "GET"
        let (code, bytes) = anonymous ? Self.replies[url] ?? (404, Data()) : (401, Data())
        let response = HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: bytes)
        client?.urlProtocolDidFinishLoading(self)
    }
}

@main
enum AppUpdateTests {
    static let files = FileManager.default

    static func expect(_ test: @autoclosure () throws -> Bool, _ reason: String) throws {
        guard try test() else { throw UpdateFailure(reason) }
    }

    static func rejected(_ name: String, _ action: () throws -> Void) throws {
        do { try action() } catch is UpdateFailure { return }
        throw UpdateFailure("Unexpected acceptance: " + name)
    }

    static func run(_ path: String, _ args: [String]) throws {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = args
        try task.run()
        task.waitUntilExit()
        try expect(task.terminationStatus == 0, "command failed: " + path)
    }

    static func main() {
        do { try test() } catch {
            print("FAIL", error.localizedDescription)
            exit(1)
        }
    }

    static func test() throws {
        let dir = files.temporaryDirectory.appendingPathComponent("sp-update-test-" + UUID().uuidString)
        try files.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: dir) }
        let current = dir.appendingPathComponent("Installed/SplitProxy.app")
        let backups = dir.appendingPathComponent("Backups")
        let publicFile = "Contents/Resources/UpdatePublicKey"
        let plist = "Contents/Info.plist"
        let source = URL(fileURLWithPath: "build/SplitProxy.app")
        let key = Curve25519.Signing.PrivateKey()
        let actual = CommandLine.arguments.count == 2
        let archive = actual ? URL(fileURLWithPath: CommandLine.arguments[1]) : dir.appendingPathComponent("test.zip")
        let pub = actual ? try Data(contentsOf: source.appendingPathComponent(publicFile))
            : Data(key.publicKey.rawRepresentation.base64EncodedString().utf8)
        let target = try AppUpdateEngine.Identity(app: source)
        let tag = "v\(target.version)"
        let name = "SplitProxy-\(tag)-arm64.zip"
        let candidate = dir.appendingPathComponent("Package/SplitProxy.app")

        func info(_ version: String, _ build: Int, id: String = "com.splitproxy.macos", minimum: String = "13.0") throws -> Data {
            try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id, "CFBundleExecutable": "SplitProxy",
                "CFBundlePackageType": "APPL", "CFBundleVersion": String(build), "CFBundleShortVersionString": version,
                "LSMinimumSystemVersion": minimum], format: .xml, options: 0)
        }
        func write(_ url: URL, _ data: Data) throws {
            try files.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
        }
        func package() throws {
            try run("/usr/bin/ditto", ["-c", "-k", "--norsrc", "--keepParent", candidate.path, archive.path])
            let signature = try key.signature(for: Data(contentsOf: archive))
            try signature.write(to: archive.appendingPathExtension("sig"))
        }
        if !actual {
            try write(candidate.appendingPathComponent(publicFile), pub)
            try write(candidate.appendingPathComponent(plist), info(target.version.description, target.build))
            let bin = candidate.appendingPathComponent("Contents/MacOS/SplitProxy")
            try files.createDirectory(at: bin.deletingLastPathComponent(), withIntermediateDirectories: true)
            try files.copyItem(at: URL(fileURLWithPath: CommandLine.arguments[0]), to: bin)
            try run("/usr/bin/codesign", ["--force", "--sign", "-", candidate.path])
            try package()
        }
        try write(current.appendingPathComponent(publicFile), pub)
        try write(current.appendingPathComponent(plist), info("1.3.1", 9))
        let engine = try AppUpdateEngine(app: current, backups: backups)
        let settings = dir.appendingPathComponent("settings.json")
        try Data("example".utf8).write(to: settings)

        typealias Release = UpdateRelease
        func release(_ label: String, draft: Bool = false, prerelease: Bool = false, signed: Bool = true) throws -> Release {
            let asset = "SplitProxy-\(label)-arm64.zip"
            let size = try archive.resourceValues(forKeys: [.fileSizeKey]).fileSize!
            var assets = [Release.Asset(name: asset, size: size, state: "uploaded")]
            if signed { assets.append(.init(name: asset + ".sig", size: 64, state: "uploaded")) }
            return Release(tag_name: label, draft: draft, prerelease: prerelease, assets: assets)
        }
        func load(_ label: String, damaged: Bool = false) throws -> AppUpdateEngine.Pending {
            let result = try engine.prepare(release(label)) { requested, file, folder in
                try expect(requested == label && file == "SplitProxy-\(label)-arm64.zip", "asset selection")
                let copy = folder.appendingPathComponent(file)
                try files.copyItem(at: archive, to: copy)
                if damaged { try Data(repeating: 1, count: 64).write(to: copy.appendingPathExtension("sig")) }
                else { try files.copyItem(at: archive.appendingPathExtension("sig"), to: copy.appendingPathExtension("sig")) }
            }
            guard let result else { throw UpdateFailure("missing update") }
            return result
        }
        try expect(AppVersion("1.10.0")! > AppVersion("1.9.9")!, "numeric ordering")
        for invalid in ["1.3", "1.03.1", "-1.2.3", "v1.2.3", "1.3.3-rc1", "1.3.3/..", "1..2", "1.2.3.4"] {
            try expect(AppVersion(invalid) == nil, "non-stable version")
        }
        for item in try [release("v1.2.1"), release("v1.3.1"), release(tag, draft: true),
                         release(tag, prerelease: true), release("v9.0.0-rc.1")] {
            try expect(item.candidate(after: engine.installed.version) == nil, "unexpected update")
        }
        try rejected("unsigned") { _ = try release(tag, signed: false).candidate(after: engine.installed.version) }
        try rejected("bundle ID") { _ = try AppUpdateEngine.Identity(plist: info("2.0.0", 11, id: "other")) }
        try rejected("system") { _ = try AppUpdateEngine.Identity(plist: info("2.0.0", 11, minimum: "999.0")) }
        try rejected("wrong tag") { _ = try load("v99.0.0") }
        try rejected("signature") { _ = try load(tag, damaged: true) }
        let damaged = try load(tag)
        try Data("damaged".utf8).write(to: damaged.archive)
        try rejected("tamper after download") { try engine.install(damaged) }
        try expect(try AppUpdateEngine.Identity(app: current) == engine.installed, "changed before quit")
        print("PASS version ordering, stable releases, bundle ID, minimum OS, tag, signature and tamper checks")
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ReleaseFixture.self]
        config.httpAdditionalHeaders = ["Authorization": "test", "Cookie": "test"]
        let github = GitHubReleases(configuration: config)
        let manifest: Data
        if actual {
            manifest = try Data(contentsOf: archive.deletingLastPathComponent().appendingPathComponent("SplitProxy-update.json"))
        } else {
            let meta = try release(tag)
            manifest = try JSONSerialization.data(withJSONObject: [
                "tag_name": tag, "draft": false, "prerelease": false,
                "assets": meta.assets.map { ["name": $0.name, "size": $0.size, "state": $0.state] as [String: Any] }
            ])
        }
        let link = URL(string: "https://github.com/jiangzhu123/SplitProxy/releases/download/\(tag)/\(name)")!
        let feed = GitHubReleases.latestURL, fallback = GitHubReleases.apiURL
        ReleaseFixture.replies = [feed: (404, Data()), fallback: (200, manifest)]
        try expect(try github.latest().tag_name == tag && ReleaseFixture.requests == [feed, fallback], "REST fallback")
        ReleaseFixture.replies[fallback] = (429, Data())
        try rejected("rate limit") { _ = try github.latest() }
        for url in ["http://github.com/file", "https://github.com.example.org/zip", "https://user@github.com/zip",
                    "https://github.com:444/zip", "https://example.org"] {
            try expect(!PublicTransfer.allowed(URL(string: url)!), "unsafe redirect")
        }
        try expect(PublicTransfer.allowed(URL(string: "https://release-assets.githubusercontent.com/file")!), "asset redirect")
        try rejected("unsafe filename") { try github.download(tag: tag, name: "../test", to: dir) }
        ReleaseFixture.replies[feed] = (200, manifest)
        try rejected("response size") { _ = try PublicTransfer(limit: 4).fetch(feed, configuration: config) }
        ReleaseFixture.replies[link] = (200, try Data(contentsOf: archive))
        ReleaseFixture.replies[link.appendingPathExtension("sig")] = (200, try Data(contentsOf: archive.appendingPathExtension("sig")))
        ReleaseFixture.requests = []
        guard let update = try engine.check(using: github) else { throw UpdateFailure("missing public update") }
        try expect(ReleaseFixture.requests == [feed, link.appendingPathExtension("sig"), link],
                   "public checking should use only the manifest and signed assets")
        print("PASS anonymous HTTP, direct manifest without REST, fallback, rate limit, allowed redirects, transfer limits")
        let backup = try engine.install(update)
        try expect(try AppUpdateEngine.Identity(app: current) == target, "failed installation")
        try expect(try AppUpdateEngine.Identity(app: backup) == engine.installed, "failed backup")
        try expect(try Data(contentsOf: settings) == Data("example".utf8), "changed configuration")
        try rejected("another install since download") { try engine.install(update) }
        if actual {
            try expect(archive.lastPathComponent == name, "unexpected ZIP name")
            try run("/usr/bin/diff", ["-qr", source.path, current.path])
            print("PASS signed distribution ZIP exactly matches built app")
        } else {
            let old = try AppUpdateEngine(app: backup, backups: backups)
            try write(candidate.appendingPathComponent(plist), info(target.version.description, 9))
            try package()
            func prepareAgain() throws -> AppUpdateEngine.Pending? {
                try old.prepare(release(tag)) { _, file, folder in
                    let zip = folder.appendingPathComponent(file)
                    try files.copyItem(at: archive, to: zip)
                    try files.copyItem(at: archive.appendingPathExtension("sig"), to: zip.appendingPathExtension("sig"))
                }
            }
            try rejected("reused build number") { _ = try prepareAgain() }
            try write(candidate.appendingPathComponent(plist), info(target.version.description, target.build))
            try write(candidate.appendingPathComponent("Contents/Resources/extra"), Data([0]))
            try package()
            guard let invalid = try prepareAgain() else { throw UpdateFailure("missing candidate") }
            try rejected("invalid application seal") { try old.install(invalid) }
            try expect(try AppUpdateEngine.Identity(app: backup) == old.installed, "damaged original")
            print("PASS reused build and invalid app signature leave original in place")
        }
        print("PASS atomic replacement, backup, manual replacement guard and unchanged settings")
    }
}
