import Cocoa
import WebKit
import ServiceManagement

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var statusItem: NSStatusItem!
    private var statusMenu: NSMenu!

    private var exitMenuItem: NSMenuItem!
    private var modeMenuItem: NSMenuItem!
    private var modeSubmenuItems: [String: NSMenuItem] = [:]
    private var sysProxyMenuItem: NSMenuItem!
    private var launchAtLoginMenuItem: NSMenuItem!

    private var currentMixedPort: Int = 7897
    private var currentCliPort: Int = 7898

    private var backendProc: Process?
    private var mihomoProc: Process?
    private var routerProc: Process?
    private var shuttingDown = false

    private let panelPort: UInt16 = 9098
    private let mihomoPort: UInt16 = 9097
    private let panelURL = URL(string: "http://127.0.0.1:9098/")!
    private let mainProxyGroup = "代理出口"
    private let failoverGroup = "故障转移"

    private lazy var dataDir: URL = {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("SplitProxy", isDirectory: true)
    }()

    private var mihomoBinPath: String {
        Bundle.main.resourceURL!.appendingPathComponent("bin/mihomo").path
    }

    private var routerBinPath: String {
        Bundle.main.resourceURL!.appendingPathComponent("bin/splitproxy-router").path
    }

    private var backendScriptPath: String {
        Bundle.main.resourceURL!.appendingPathComponent("backend/server.py").path
    }

    private var uiHtmlPath: String {
        Bundle.main.resourceURL!.appendingPathComponent("ui/index.html").path
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let bundleId = Bundle.main.bundleIdentifier {
            let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
            if let other = running.first(where: { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }) {
                other.activate(options: [.activateAllWindows])
                NSApp.terminate(nil)
                return
            }
        }

        NSApp.setActivationPolicy(.regular)
        setupMainMenu()
        setupStatusBar()
        setupWindow()

        if !startManagedServices() {
            showFatalAlert(
                title: "SplitProxy 启动失败",
                message: "无法启动本地代理内核或监听端口已被占用（默认 7897 / 9097 / 9098）。请检查端口占用情况后重试。"
            )
            NSApp.terminate(nil)
            return
        }

        if UserDefaults.standard.object(forKey: "autoEnableSysproxy") == nil {
            UserDefaults.standard.set(true, forKey: "autoEnableSysproxy")
        }
        if UserDefaults.standard.bool(forKey: "autoEnableSysproxy") {
            _ = postJSON(path: "/api/sysproxy", body: ["enabled": true])
        }

        webView.load(URLRequest(url: panelURL))
        showMainWindow()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls where url.isFileURL {
            guard let text = try? String(contentsOf: url, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                continue
            }
            let name = url.deletingPathExtension().lastPathComponent
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                let ok = self.postJSON(path: "/api/profiles/import-text", body: ["name": name, "content": text])
                DispatchQueue.main.async {
                    self.showMainWindow()
                    self.webView.reload()
                    if !ok {
                        let alert = NSAlert()
                        alert.messageText = "导入失败"
                        alert.informativeText = "文件 \(url.lastPathComponent) 未包含有效的 Clash proxies 或节点链接。"
                        alert.alertStyle = .warning
                        alert.runModal()
                    }
                }
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        shuttingDown = true
        disableSysproxyIfOwned()
        terminateProcess(routerProc)
        terminateProcess(mihomoProc)
        terminateProcess(backendProc)
        try? FileManager.default.removeItem(at: dataDir.appendingPathComponent("router.sock"))
    }

    // MARK: - Window & Menu Setup

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 SplitProxy", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "偏好设置…", action: #selector(openSettingsAction), keyEquivalent: ",")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏窗口", action: #selector(hideWindowAction), keyEquivalent: "w")
        appMenu.addItem(withTitle: "退出 SplitProxy", action: #selector(quitAppAction), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        let viewMenuItem = NSMenuItem()
        mainMenu.addItem(viewMenuItem)
        let viewMenu = NSMenu(title: "视图")
        viewMenu.addItem(withTitle: "刷新界面", action: #selector(reloadWebViewAction), keyEquivalent: "r")
        viewMenuItem.submenu = viewMenu

        let helpMenuItem = NSMenuItem()
        mainMenu.addItem(helpMenuItem)
        let helpMenu = NSMenu(title: "帮助")
        helpMenu.addItem(withTitle: "SplitProxy 帮助文档", action: #selector(openHelpAction), keyEquivalent: "?")
        helpMenuItem.submenu = helpMenu

        NSApp.mainMenu = mainMenu
    }

    private func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            if let img = NSImage(systemSymbolName: "network.badge.shield.half.filled", accessibilityDescription: "SplitProxy")
                ?? NSImage(systemSymbolName: "network", accessibilityDescription: "SplitProxy") {
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "SP"
            }
        }

        statusMenu = NSMenu()
        statusMenu.delegate = self

        exitMenuItem = NSMenuItem(title: "当前节点：加载中...", action: nil, keyEquivalent: "")
        exitMenuItem.isEnabled = false
        statusMenu.addItem(exitMenuItem)

        modeMenuItem = NSMenuItem(title: "代理模式：应用白名单", action: nil, keyEquivalent: "")
        let modeSub = NSMenu()
        let modeDefs: [(String, String)] = [
            ("whitelist", "应用白名单（推荐）"),
            ("smart", "智能分流"),
            ("global", "全局代理"),
            ("direct", "全局直连"),
        ]
        for (key, label) in modeDefs {
            let item = NSMenuItem(title: label, action: #selector(selectModeAction(_:)), keyEquivalent: "")
            item.representedObject = key
            item.target = self
            modeSub.addItem(item)
            modeSubmenuItems[key] = item
        }
        modeMenuItem.submenu = modeSub
        statusMenu.addItem(modeMenuItem)
        statusMenu.addItem(.separator())

        statusMenu.addItem(withTitle: "打开 SplitProxy", action: #selector(showMainWindowAction), keyEquivalent: "")
        sysProxyMenuItem = NSMenuItem(title: "系统代理 (127.0.0.1:7897)", action: #selector(toggleSysProxyAction), keyEquivalent: "")
        statusMenu.addItem(sysProxyMenuItem)
        statusMenu.addItem(withTitle: "切换至故障转移", action: #selector(switchToFailoverAction), keyEquivalent: "")
        statusMenu.addItem(withTitle: "复制终端代理命令", action: #selector(copyCliProxyAction), keyEquivalent: "")
        statusMenu.addItem(.separator())

        launchAtLoginMenuItem = NSMenuItem(title: "登录时启动", action: #selector(toggleLaunchAtLoginAction), keyEquivalent: "")
        statusMenu.addItem(launchAtLoginMenuItem)
        statusMenu.addItem(withTitle: "帮助文档", action: #selector(openHelpAction), keyEquivalent: "")
        statusMenu.addItem(.separator())
        statusMenu.addItem(withTitle: "退出 SplitProxy", action: #selector(quitAppAction), keyEquivalent: "")

        statusItem.menu = statusMenu
    }

    private func setupWindow() {
        let rect = NSRect(x: 0, y: 0, width: 1180, height: 790)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "SplitProxy"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isOpaque = false
        window.backgroundColor = .clear
        window.isMovableByWindowBackground = false
        window.minSize = NSSize(width: 900, height: 620)
        window.center()
        window.setFrameAutosaveName("SplitProxyMainWindow")
        window.isReleasedWhenClosed = false
        window.delegate = self

        let vibrancy = NSVisualEffectView(frame: rect)
        vibrancy.material = .sidebar
        vibrancy.blendingMode = .behindWindow
        vibrancy.state = .followsWindowActiveState
        vibrancy.autoresizingMask = [.width, .height]

        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")
        config.userContentController.add(self, name: "windowDrag")
        webView = WKWebView(frame: rect, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.setValue(false, forKey: "drawsBackground")
        webView.navigationDelegate = self
        webView.uiDelegate = self

        vibrancy.addSubview(webView)
        window.contentView = vibrancy
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "windowDrag", let event = NSApp.currentEvent {
            window.performDrag(with: event)
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        window.orderOut(nil)
        return false
    }

    func windowDidBecomeKey(_ notification: Notification) {
        webView?.evaluateJavaScript("window.onNativeFocus && window.onNativeFocus()", completionHandler: nil)
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { response in
            completionHandler(response == .OK ? panel.urls : nil)
        }
    }

    // MARK: - Status Menu Delegate & Actions

    func menuWillOpen(_ menu: NSMenu) {
        if #available(macOS 13.0, *) {
            launchAtLoginMenuItem.state = (SMAppService.mainApp.status == .enabled) ? .on : .off
        } else {
            launchAtLoginMenuItem.isEnabled = false
        }

        if let settingsResp = getJSON(path: "/api/settings")?["settings"] as? [String: Any] {
            if let mp = settingsResp["mixedPort"] as? Int { currentMixedPort = mp }
            if let cp = settingsResp["cliPort"] as? Int { currentCliPort = cp }
            let mode = (settingsResp["routingMode"] as? String) ?? "whitelist"
            let labels = ["whitelist": "应用白名单", "smart": "智能分流", "global": "全局代理", "direct": "全局直连"]
            modeMenuItem.title = "代理模式：\(labels[mode] ?? "应用白名单")"
            for (k, item) in modeSubmenuItems {
                item.state = (k == mode) ? .on : .off
            }
        }
        var sysSvc = ""
        if let st = getJSON(path: "/api/sysproxy")?["sysproxy"] as? [String: Any] {
            if let enabled = st["enabled"] as? Bool {
                sysProxyMenuItem.state = enabled ? .on : .off
            }
            if let svc = st["service"] as? String, !svc.isEmpty {
                sysSvc = svc
            }
        }
        sysProxyMenuItem.title = sysSvc.isEmpty
            ? "系统代理 (127.0.0.1:\(currentMixedPort))"
            : "系统代理 · \(sysSvc) (127.0.0.1:\(currentMixedPort))"

        if let proxiesResp = getJSON(path: "/api/mihomo/proxies")?["proxies"] as? [String: Any],
           let main = proxiesResp[mainProxyGroup] as? [String: Any],
           let now = main["now"] as? String {
            var resolved = now
            var seen = Set<String>()
            while !seen.contains(resolved),
                  let sub = proxiesResp[resolved] as? [String: Any],
                  let next = sub["now"] as? String, !next.isEmpty {
                seen.insert(resolved)
                resolved = next
            }
            exitMenuItem.title = (resolved == now) ? "当前节点：\(now)" : "当前节点：\(resolved)（\(now)）"
        } else {
            exitMenuItem.title = "当前节点：连接中..."
        }
    }

    @objc private func showMainWindowAction() { showMainWindow() }
    @objc private func hideWindowAction() { window.orderOut(nil) }
    @objc private func reloadWebViewAction() { webView.reload() }
    @objc private func quitAppAction() { NSApp.terminate(nil) }

    @objc private func openSettingsAction() {
        showMainWindow()
        webView.evaluateJavaScript("switchTab('settings')", completionHandler: nil)
    }

    @objc private func openHelpAction() {
        showMainWindow()
        webView.evaluateJavaScript("switchTab('help')", completionHandler: nil)
    }

    private func showMainWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func selectModeAction(_ sender: NSMenuItem) {
        guard let mode = sender.representedObject as? String else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = self?.postJSON(path: "/api/mode", body: ["mode": mode])
            DispatchQueue.main.async { self?.webView.reload() }
        }
    }

    @objc private func copyCliProxyAction() {
        let port = currentCliPort
        let cmd = "export https_proxy=http://127.0.0.1:\(port) http_proxy=http://127.0.0.1:\(port) all_proxy=socks5://127.0.0.1:\(port) NO_PROXY=localhost,127.0.0.1,::1,.local"
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(cmd, forType: .string)
    }

    @objc private func toggleSysProxyAction() {
        let current = (sysProxyMenuItem.state == .on)
        let target = !current
        UserDefaults.standard.set(target, forKey: "autoEnableSysproxy")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = self?.postJSON(path: "/api/sysproxy", body: ["enabled": target])
            DispatchQueue.main.async { self?.webView.reload() }
        }
    }

    @objc private func switchToFailoverAction() {
        let encoded = mainProxyGroup.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = self?.requestJSON(method: "PUT", path: "/api/mihomo/proxies/\(encoded)", body: ["name": self?.failoverGroup ?? "故障转移"])
            DispatchQueue.main.async { self?.webView.reload() }
        }
    }

    @objc private func toggleLaunchAtLoginAction() {
        if #available(macOS 13.0, *) {
            do {
                if SMAppService.mainApp.status == .enabled {
                    try SMAppService.mainApp.unregister()
                } else {
                    try SMAppService.mainApp.register()
                }
            } catch {
                let alert = NSAlert()
                alert.messageText = "设置开机自启失败"
                alert.informativeText = error.localizedDescription
                alert.runModal()
            }
        }
    }

    // MARK: - Child Processes Lifecycle

    private func startManagedServices() -> Bool {
        do {
            try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return false
        }

        if isPortOpen(panelPort) || isPortOpen(mihomoPort) {
            return false
        }

        var env = ProcessInfo.processInfo.environment
        env["SPLITPROXY_DATA_DIR"] = dataDir.path
        env["SPLITPROXY_MIHOMO_BIN"] = mihomoBinPath
        env["SPLITPROXY_UI_HTML"] = uiHtmlPath

        // 1. Initialize runtime.yaml and router.conf synchronously before starting daemons
        let initProc = Process()
        initProc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        initProc.arguments = [backendScriptPath, "--init-only"]
        initProc.environment = env
        do {
            try initProc.run()
            initProc.waitUntilExit()
            if initProc.terminationStatus != 0 { return false }
        } catch {
            return false
        }

        let mixedPort = UInt16(readMixedPortFromDisk())
        currentMixedPort = Int(mixedPort)
        if isPortOpen(mixedPort) {
            return false
        }

        // 2. Start backend HTTP server (127.0.0.1:9098)
        let bp = Process()
        bp.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        bp.arguments = [backendScriptPath]
        bp.environment = env
        bp.standardOutput = openLogHandle(name: "backend.log")
        bp.standardError = openLogHandle(name: "backend.err.log")
        do {
            try bp.run()
            backendProc = bp
        } catch {
            return false
        }

        if !waitForPort(panelPort, timeoutSeconds: 5.0) {
            terminateProcess(backendProc)
            return false
        }

        // 3. Start bundled mihomo core (127.0.0.1:7898 / 17897 / 17898 / 9097)
        let runtimeCfg = dataDir.appendingPathComponent("runtime.yaml").path
        let mp = Process()
        mp.executableURL = URL(fileURLWithPath: mihomoBinPath)
        mp.arguments = ["-d", dataDir.path, "-f", runtimeCfg]
        mp.standardOutput = openLogHandle(name: "mihomo.log")
        mp.standardError = openLogHandle(name: "mihomo.err.log")
        do {
            try mp.run()
            mihomoProc = mp
        } catch {
            terminateProcess(backendProc)
            return false
        }

        if !waitForPort(mihomoPort, timeoutSeconds: 5.0) {
            terminateProcess(mihomoProc)
            terminateProcess(backendProc)
            return false
        }

        // 4. Start native libproc front-router (127.0.0.1:7897 -> mihomo listeners)
        let routerCfg = dataDir.appendingPathComponent("router.conf").path
        let routerSock = dataDir.appendingPathComponent("router.sock").path
        let rp = Process()
        rp.executableURL = URL(fileURLWithPath: routerBinPath)
        rp.arguments = ["--config", routerCfg, "--sock", routerSock]
        rp.standardOutput = openLogHandle(name: "router.log")
        rp.standardError = openLogHandle(name: "router.err.log")
        do {
            try rp.run()
            routerProc = rp
        } catch {
            terminateProcess(mihomoProc)
            terminateProcess(backendProc)
            return false
        }

        if !waitForPort(mixedPort, timeoutSeconds: 5.0) {
            terminateProcess(routerProc)
            terminateProcess(mihomoProc)
            terminateProcess(backendProc)
            return false
        }

        return true
    }

    private func openLogHandle(name: String) -> FileHandle {
        let logURL = dataDir.appendingPathComponent(name)
        let fd = Darwin.open(logURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o600)
        if fd >= 0 {
            return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }
        return FileHandle.nullDevice
    }

    private func terminateProcess(_ proc: Process?) {
        guard let proc = proc, proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(2.0)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
    }

    private func readMixedPortFromDisk() -> Int {
        let settingsURL = dataDir.appendingPathComponent("settings.json")
        guard let data = try? Data(contentsOf: settingsURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let mp = obj["mixedPort"] as? Int else {
            return currentMixedPort
        }
        return mp
    }

    private func listActivePhysicalServices() -> [String] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        p.arguments = ["-listnetworkserviceorder"]
        let pipe = Pipe()
        p.standardOutput = pipe
        try? p.run()
        p.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        var services: [String] = []
        var pendingService: String?
        for rawLine in out.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("(*)") {
                pendingService = nil
                continue
            }
            if line.hasPrefix("("), !line.hasPrefix("(Hardware Port:"),
               let closeIdx = line.firstIndex(of: ")") {
                let prefix = line[line.index(after: line.startIndex)..<closeIdx]
                if !prefix.isEmpty, prefix.allSatisfy(\.isNumber) {
                    pendingService = line[line.index(after: closeIdx)...].trimmingCharacters(in: .whitespaces)
                    continue
                }
            }
            if line.hasPrefix("(Hardware Port:"), let svc = pendingService,
               let range = line.range(of: "Device:") {
                let devPart = line[range.upperBound...].replacingOccurrences(of: ")", with: "").trimmingCharacters(in: .whitespaces)
                if !devPart.isEmpty && !devPart.hasPrefix("utun") {
                    services.append(svc)
                }
                pendingService = nil
            }
        }
        return services.isEmpty ? ["Wi-Fi"] : services
    }

    private func ownsSysproxy(flag: String, service: String, mixedPort: Int) -> Bool {
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        check.arguments = [flag, service]
        let pipe = Pipe()
        check.standardOutput = pipe
        try? check.run()
        check.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return out.contains("Enabled: Yes") && out.contains("Server: 127.0.0.1") && out.contains("Port: \(mixedPort)")
    }

    private func disableSysproxyIfOwned() {
        let mixedPort = readMixedPortFromDisk()
        for service in listActivePhysicalServices() {
            let ownsAny = ["-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"].contains {
                ownsSysproxy(flag: $0, service: service, mixedPort: mixedPort)
            }
            guard ownsAny else { continue }
            for flag in ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"] {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
                p.arguments = [flag, service, "off"]
                try? p.run()
                p.waitUntilExit()
            }
        }
    }

    // MARK: - Localhost HTTP & TCP Helpers

    private func isPortOpen(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return res == 0
    }

    private func waitForPort(_ port: UInt16, timeoutSeconds: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if isPortOpen(port) { return true }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return false
    }

    private func noProxySession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 4
        return URLSession(configuration: cfg)
    }

    private func getJSON(path: String) -> [String: Any]? {
        requestJSON(method: "GET", path: path, body: nil)
    }

    @discardableResult
    private func postJSON(path: String, body: [String: Any]) -> Bool {
        requestJSON(method: "POST", path: path, body: body) != nil
    }

    @discardableResult
    private func requestJSON(method: String, path: String, body: [String: Any]?) -> [String: Any]? {
        guard let url = URL(string: "http://127.0.0.1:\(panelPort)\(path)") else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if let body = body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        let sem = DispatchSemaphore(value: 0)
        var result: [String: Any]?
        noProxySession().dataTask(with: req) { data, resp, _ in
            defer { sem.signal() }
            if let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let data = data,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                result = obj
            }
        }.resume()
        _ = sem.wait(timeout: .now() + 5)
        return result
    }

    private func showFatalAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = .critical
        alert.runModal()
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
