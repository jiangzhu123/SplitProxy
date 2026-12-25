# SplitProxy

面向 macOS 的原生分流代理客户端，基于 **AppKit + WKWebView + Mihomo (Clash Meta)** 构建。采用用户态（零管理员提权、无 TUN 虚拟网卡）架构，支持按应用进程精细分流与企业 VPN 和谐共存。

---

## 核心特性

- **原生 macOS 体验**：Cocoa 状态栏快速切换出口节点/路由模式、`NSVisualEffectView` 边栏毛玻璃、深浅色自适应主题、支持双击或拖拽 `.yaml` / `.yml` 导入。
- **四种代理模式**：
  - **应用白名单 (`whitelist`)**：仅已勾选应用与终端代理端口走代理出口，其余应用直连，最适合办公与内网共存场景。
  - **智能分流 (`smart`)**：本地回环、私网保留网段、旁路域名与常见国内域名直连，海外与未匹配流量走代理。
  - **全局代理 (`global`)**：除本地回环、私网地址与旁路域名外，其余经过代理端口的流量全部走 `代理出口`。
  - **全局直连 (`direct`)**：所有流量直接连接，保留配置与节点列表状态。
- **完整 Clash 常见能力**：
  - 策略组：`代理出口`（手动主选择）、`故障转移`（Fallback）、`自动优选`（URL-Test）及按地区聚合的自动测速组。
  - 自定义分流规则：支持 `DOMAIN-SUFFIX`、`DOMAIN`、`DOMAIN-KEYWORD`、`IP-CIDR` / `IP-CIDR6` 映射到 `PROXY` / `DIRECT` / `REJECT`，内置本地与私网基线，并自动将「偏好设置 → 系统代理旁路域名」同步为直连规则与 DNS 策略。
  - 订阅管理：支持 Clash YAML/Base64 订阅链接、节点分享链接、本地文件拖拽及只读同步本地 Shadowrocket 订阅；支持 `Subscription-Userinfo` 流量/到期显示与定时后台自动更新。
  - 节点收藏、批量/单节点延迟测速、实时连接监控、内核运行日志筛选、Allow LAN 局域网共享及脱敏配置备份导出。

---

## 独立使用节点域名映射（1.2.3）

有些订阅同时提供节点列表和入口域名模块。进入「订阅配置 → 域名映射」，选择服务商提供的本地 `.sgmodule`、`.conf`、`.txt` 文件，或粘贴 [Host] 内容。请只使用可信来源的模块，映射会改变代理服务器的连接地址。

```ini
[Host]
node.example.com = entry.example.net
```

- 支持普通 Shadowsocks 和 obfs 节点。仅保存与该订阅节点精确匹配的域名对，忽略脚本、规则和模块地址。通配符、IP 和端口不能用作入口别名。
- 每次启动或热加载时仅替换内核运行配置里的节点域名，保留原始订阅、端口、混淆参数和凭证。别名对应的 IP 由 DNS 解析。独立运行无须启动 Shadowrocket。
- 映射生效时，该配置的节点使用指定的非系统 DNS。仅设置了 `system` 时，节点使用内置 DNS，直连和内网仍按原设置解析。
- 保存会替换当前配置的映射。更新同一订阅会保留映射。若服务商更换入口域名，请重新导入模块并核对匹配数量。清空文本并保存即可恢复原始地址。

运行离线测试可用 `python3 -B -m unittest discover -s tests -v`。

## 架构概览

| 组件 | 路径 | 职责 |
|---|---|---|
| 原生外壳与菜单栏 | `Sources/main.swift` | Cocoa 状态栏菜单、主窗口生命周期、子进程托管、登录时启动 |
| 面板与配置服务 | `Resources/backend/server.py` | 订阅/节点解析、配置校验 (`mihomo -t`)、热重载调度、macOS 系统代理控制 |
| 前端控制面板 | `Resources/ui/index.html` | 原生风格 8 视图控制面板（含内置「帮助文档」） |
| 代理内核 | `Resources/bin/mihomo` (构建时打包) | 本地混合监听端口（默认 `7897`）、独立终端端口（默认 `7898`）与内部控制端（`9097`） |

运行时数据保存在当前用户的应用支持目录：

```text
~/Library/Application Support/SplitProxy/
├── app-whitelist.json     # 应用白名单列表
├── custom-rules.json      # 自定义分流规则
├── settings.json          # 端口、路由模式、DNS、旁路域名等偏好设置
├── runtime.yaml           # 动态生成的 Mihomo 运行时配置
├── mihomo.log             # 内核运行日志
└── profiles/              # 已导入的订阅配置索引与节点缓存
```

---

## 下载与安装（面向技术用户）

### 环境要求
- **macOS 13.0+（Apple Silicon / M 系列芯片）**
- 已安装 **Xcode Command Line Tools**（提供 `/usr/bin/python3` 运行环境；若未安装，可执行 `xcode-select --install`）

### 安装 `.dmg` 成品包
1. 下载 `SplitProxy-vX.Y.Z-arm64.dmg` 并双击打开，将 `SplitProxy.app` 拖入右侧 `Applications` 文件夹。
2. 因应用使用本地 Ad-Hoc 签名且未经过 Apple 公证，首次从网络下载安装时需执行一次以下命令移除隔离属性后再打开：
   ```bash
   xattr -cr /Applications/SplitProxy.app
   open -a SplitProxy
   ```
3. 启动后进入 **「订阅配置 → + 导入配置」** 导入你自己的订阅链接、YAML 或节点链接；开启左下角 **「系统代理」** 会自动识别当前活跃物理网口（支持 Wi-Fi 与 USB/有线以太网）。

---

## 从源码构建与打包

系统要求：**macOS 13.0+ (Apple Silicon)**、Xcode Command Line Tools（`swiftc`）及可执行的 `mihomo`（Mihomo / Clash Meta）二进制。

```bash
# 如 mihomo 不在默认探测路径，可通过环境变量指定
export MIHOMO_SRC="/path/to/mihomo"

# 编译并签名生成 build/SplitProxy.app
./build.sh

# 打包带 Applications 快捷方式的 DMG 安装镜像（输出至 dist/）
./package-dmg.sh

# 安装到本机 /Applications
ditto build/SplitProxy.app /Applications/SplitProxy.app
```

---

## 键盘快捷键

| 快捷键 | 功能 |
|---|---|
| `⌘1` ~ `⌘6` | 依次切换：应用代理 / 节点选择 / 分流规则 / 订阅配置 / 连接监控 / 运行日志 |
| `⌘,` | 打开偏好设置 |
| `⌘/` | 打开内置帮助文档 |
| `⌘F` | 聚焦当前页面搜索框 |
| `⌘S` | 保存白名单或偏好设置更改 |
| `⌘I` | 打开导入配置弹窗 |
| `Esc` | 关闭当前弹窗 |

---

## 隐私与安全说明

1. 应用与内核均以当前普通用户权限运行，不申请管理员提权，不安装系统网络扩展或虚拟网卡。
2. 订阅配置与运行时文件均以 `0700` / `0600` 权限仅保存在本地应用支持目录中。
3. 执行 **偏好设置 → 导出配置备份** 时，会自动过滤订阅 URL 与节点凭据，仅导出规则、白名单与常规设置结构。
