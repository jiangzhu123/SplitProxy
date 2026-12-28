import Cocoa

// Own UI state on the main thread. Release queries and downloads run off it.
final class AppUpdateController: NSObject {
    private let automaticKey = "automaticAppUpdates"
    private let failureKey = "lastAppUpdateFailure"
    private let defaults: UserDefaults
    private let engine: AppUpdateEngine?
    private var checks = [NSMenuItem]()
    private var switches = [NSMenuItem]()
    private var timer: Timer?
    private var checking = false
    private var notify = false
    private var stopped = false
    private var pending: AppUpdateEngine.Pending?
    private var errorMessage: String?

    convenience init(backups: URL) {
        // A DMG or a development build must never update the installed copy.
        let app = Bundle.main.bundleURL
        let installed = app.path == "/Applications/SplitProxy.app"
        self.init(engine: installed ? try? AppUpdateEngine(app: app, backups: backups) : nil, defaults: .standard)
    }

    init(engine: AppUpdateEngine?, defaults: UserDefaults) {
        self.engine = engine
        self.defaults = defaults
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
        if let pending { title = "v\(pending.identity.version) 将在退出时安装…" }
        else if checking { title = "正在检查或下载更新…" }
        else if errorMessage != nil { title = "更新失败，重新检查…" }
        else { title = "检查更新…" }
        for item in checks {
            item.title = title
            item.toolTip = errorMessage ?? "仅检查 SplitProxy 私有正式发布版"
        }
        for item in switches {
            item.state = automatic ? .on : .off
            item.toolTip = "在后台下载并验证更新，正常退出后安装，不会主动重启。"
        }
    }

    @objc private func toggleAutomatic() {
        defaults.set(!automatic, forKey: automaticKey)
        if automatic {
            start()
        } else {
            timer?.invalidate()
            timer = nil
            pending = nil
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
        if let pending {
            if manual { confirm(pending) }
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
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let result = Result { try engine.check() }
            DispatchQueue.main.async { [weak self] in self?.complete(result) }
        }
    }

    private func complete(_ result: Result<AppUpdateEngine.Pending?, Error>) {
        checking = false
        guard !stopped, automatic || notify else { updateMenus(); return }
        switch result {
        case .success(let next):
            if let next {
                if notify { confirm(next) } else { pending = next }
            } else if notify, let engine {
                alert("已是最新版本", "当前版本 v\(engine.installed.version)，没有更高的正式发布版。")
            }
        case .failure(let error):
            errorMessage = error.localizedDescription
            if notify { alert("检查更新失败", error.localizedDescription) }
        }
        updateMenus()
    }

    private func confirm(_ next: AppUpdateEngine.Pending) {
        let modal = NSAlert()
        modal.messageText = "SplitProxy v\(next.identity.version) 已下载并验证"
        modal.informativeText = "更新会在正常退出时安装，下次启动生效。现在的代理连接会保持不变。"
        modal.addButton(withTitle: "退出时安装")
        modal.addButton(withTitle: "取消本次更新")
        pending = modal.runModal() == .alertFirstButtonReturn ? next : nil
        updateMenus()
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
        defer { pending = nil }
        guard normalExit, let engine, let pending else { return }
        do {
            try engine.install(pending)
            defaults.removeObject(forKey: failureKey)
        } catch {
            defaults.set(error.localizedDescription, forKey: failureKey)
        }
    }
}
