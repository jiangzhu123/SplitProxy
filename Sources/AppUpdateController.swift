import Cocoa

// Keep AppKit and the installation decision on the main thread. Only network
// access and signature checks during download run on the background queue.
final class AppUpdateController: NSObject {
    enum Choice { case onExit, now, later }

    private let automaticKey = "automaticAppUpdates"
    private let failureKey = "lastAppUpdateFailure"
    private let defaults: UserDefaults
    private let engine: AppUpdateEngine?
    private let github: GitHubReleases
    private let prompt: (AppVersion) -> Choice
    private var checks = [NSMenuItem]()
    private var switches = [NSMenuItem]()
    private var timer: Timer?
    private var reminder: Timer?
    private var checking = false
    private var notify = false
    private var stopped = false
    private var pending: AppUpdateEngine.Pending?
    private var installOnExit = false
    private var restart = false
    private var announce = false
    private var errorMessage: String?

    convenience init(backups: URL) {
        // A DMG or a development build must never update the installed copy.
        let app = Bundle.main.bundleURL
        let installed = app.path == "/Applications/SplitProxy.app"
        self.init(engine: installed ? try? AppUpdateEngine(app: app, backups: backups) : nil, defaults: .standard)
    }

    init(engine: AppUpdateEngine?, defaults: UserDefaults, github: GitHubReleases = GitHubReleases(),
         prompt: @escaping (AppVersion) -> Choice = AppUpdateController.ask) {
        self.engine = engine
        self.defaults = defaults
        self.github = github
        self.prompt = prompt
        super.init()
        defaults.register(defaults: [automaticKey: true])
        errorMessage = defaults.string(forKey: failureKey)
    }

    func addItems(to menu: NSMenu) {
        let check = menu.addItem(withTitle: "", action: #selector(manualCheck), keyEquivalent: "")
        let toggle = menu.addItem(withTitle: "自动更新 SplitProxy", action: #selector(toggleAutomatic), keyEquivalent: "")
        check.target = self
        toggle.target = self
        checks.append(check)
        switches.append(toggle)
        updateMenus()
    }

    private var automatic: Bool { defaults.bool(forKey: automaticKey) }

    func start() {
        guard engine != nil, automatic, timer == nil, !stopped else { return }
        let timer = Timer(fire: Date(timeIntervalSinceNow: 45), interval: 6 * 3600, repeats: true) { [weak self] _ in
            self?.check(manual: false)
        }
        timer.tolerance = 15
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func updateMenus() {
        let title: String
        if let pending {
            title = installOnExit ? "v\(pending.identity.version) 将在退出时安装…" : "可更新至 v\(pending.identity.version)…"
        } else if checking { title = "正在检查或下载更新…" }
        else if errorMessage != nil { title = "更新失败，重新检查…" }
        else { title = "检查更新…" }
        for item in checks {
            item.title = title
            item.toolTip = errorMessage ?? "从 GitHub 获取正式版，无需登录。"
        }
        for item in switches {
            item.state = automatic ? .on : .off
            item.toolTip = "自动下载并验证更新，默认在正常退出时安装。"
        }
    }

    @objc private func toggleAutomatic() {
        defaults.set(!automatic, forKey: automaticKey)
        if automatic {
            start()
        } else {
            timer?.invalidate()
            timer = nil
            reminder?.invalidate()
            pending = nil
            installOnExit = false
            announce = false
        }
        updateMenus()
    }

    @objc private func manualCheck() {
        if let message = defaults.string(forKey: failureKey) {
            defaults.removeObject(forKey: failureKey)
            alert("上次未能安装更新", message)
        }
        check(manual: true)
    }

    private func check(manual: Bool) {
        guard !stopped else { return }
        guard let engine else {
            if manual { alert("无法更新", "请将完整的 SplitProxy.app 安装到「应用程序」文件夹后再检查更新。") }
            return
        }
        if pending != nil {
            if manual { confirm() }
            return
        }
        if checking {
            if manual { notify = true }
            return
        }
        checking = true
        notify = manual
        errorMessage = nil
        updateMenus()
        DispatchQueue.global(qos: .utility).async { [weak self, github] in
            let result = Result { try engine.check(using: github) }
            DispatchQueue.main.async { [weak self] in self?.complete(result) }
        }
    }

    private func complete(_ result: Result<AppUpdateEngine.Pending?, Error>) {
        checking = false
        guard !stopped, automatic || notify else { updateMenus(); return }
        switch result {
        case .success(let next):
            if let next {
                pending = next
                installOnExit = automatic
                if notify {
                    confirm()
                } else {
                    announce = true
                    offerWhenActive()
                }
            } else if notify, let engine {
                alert("已是最新版本", "当前版本 v\(engine.installed.version)，没有更高的正式发布版。")
            }
        case .failure(let error):
            errorMessage = error.localizedDescription
            if notify { alert("检查更新失败", error.localizedDescription) }
        }
        updateMenus()
    }

    // Don't bring an inactive application forward for a scheduled check.
    func offerWhenActive() {
        guard !stopped, announce, NSApp.isActive, NSApp.keyWindow != nil, NSApp.modalWindow == nil else { return }
        confirm()
    }

    private func confirm() {
        guard let pending else { return }
        announce = false
        reminder?.invalidate()
        switch prompt(pending.identity.version) {
        case .onExit: installOnExit = true
        case .later:
            installOnExit = false
            reminder = Timer.scheduledTimer(withTimeInterval: 6 * 3600, repeats: false) { [weak self] _ in
                self?.announce = true
                self?.offerWhenActive()
            }
        case .now:
            installOnExit = true
            restart = true
            NSApp.terminate(nil)
        }
        updateMenus()
    }

    private static func ask(version: AppVersion) -> Choice {
        let modal = NSAlert()
        modal.messageText = "SplitProxy v\(version) 已下载并验证"
        modal.informativeText = "退出时更新可保留当前连接。立即更新会关闭代理并重启应用，请先保存更改。"
        modal.addButton(withTitle: "退出时更新")
        modal.addButton(withTitle: "立即更新并重启")
        modal.addButton(withTitle: "稍后提醒").keyEquivalent = "\u{1b}"
        switch modal.runModal() {
        case .alertFirstButtonReturn: return .onExit
        case .alertSecondButtonReturn: return .now
        default: return .later
        }
    }

    private func alert(_ title: String, _ message: String) {
        let modal = NSAlert()
        modal.messageText = title
        modal.informativeText = message
        modal.runModal()
    }

    func finish(normalExit: Bool) {
        stopped = true
        timer?.invalidate()
        reminder?.invalidate()
        defer { pending = nil }
        guard normalExit, installOnExit, let engine, let pending else { return }
        do {
            try engine.install(pending)
            defaults.removeObject(forKey: failureKey)
        } catch {
            defaults.set(error.localizedDescription, forKey: failureKey)
        }
        // On failure the original is still installed. Reopen it as well if
        // the user explicitly asked to restart, so the proxy can resume.
        if restart {
            do { try Self.relaunchAfterExit(app: engine.app) }
            catch { defaults.set("无法自动重新打开应用，请手动启动。", forKey: failureKey) }
        }
    }

    private static func relaunchAfterExit(app: URL) throws {
        // Wait for this PID to disappear before the single-instance check in
        // the next launch. No command text, URLs or options come from the feed.
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = ["-c", """
            while kill -0 "$1" 2>/dev/null; do /bin/sleep 0.2; done
            exec /usr/bin/open "$2"
            """, "splitproxy-relaunch", String(ProcessInfo.processInfo.processIdentifier), app.path]
        helper.standardInput = FileHandle.nullDevice
        helper.standardOutput = FileHandle.nullDevice
        helper.standardError = FileHandle.nullDevice
        try helper.run()
    }
}
