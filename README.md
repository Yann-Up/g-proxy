<div align="center">
  <img src="crates/app/assets/gpui-proxy-logo.png" width="96" height="96" alt="GProxy Logo" />
  <h1>GProxy</h1>
  <p>面向 Windows 10 / 11 的纯 Rust + GPUI 原生 GPU 加速代理客户端，基于 mihomo 内核构建。</p>
  <p><strong>告别 Electron / WebView2 后台常驻开销 · 为开发者与 AI Agent 工作流优化 · 系统级安全隔离</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=flat-square" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Rust-2024%20(1.100.1)-DEA584?style=flat-square" alt="Rust 1.100.1" />
    <img src="https://img.shields.io/badge/UI-GPUI-2563EB?style=flat-square" alt="GPUI" />
    <img src="https://img.shields.io/badge/Core-mihomo%20v1.19.35-10B981?style=flat-square" alt="mihomo v1.19.35" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
  </p>
</div>

---

## 核心特性

- **纯原生 GPU 加速与轻量驻留**：基于 Rust + GPUI 原生渲染，无 Electron / WebView2 负担；支持**关闭窗口销毁界面并释放显存/内存**（点击托盘图标秒级重建窗口）、多套深浅主题、中英双语切换、开机静默启动与全局快捷键。
- **高频日用体验**：支持托盘右键直接切换代理模式与策略组节点、延迟测速与「仅重测超时节点」、AI/常用测速 URL 快捷预设、Proxy / Rule Providers 管理、3,000+ 连接虚拟列表、60 样本实时流量图与脱敏诊断导出。
- **为 AI Agent 与终端开发者优化**：
  - 一键复制 PowerShell / CMD / Bash / `.env` 代理环境变量，**默认附带 `NO_PROXY=localhost,127.0.0.1,::1`**（保护本地 MCP Server、Ollama 与本地回调）；
  - YAML Merge 内置 **「AI / Agent 分流」** 快捷模板（Anthropic / OpenAI / Gemini / Cursor / Copilot / HuggingFace）；
  - 连接页一键 **「仅看终端 / AI」** 进程筛选；
  - 原子写入脱敏只读状态文件 `runtime/agent-status.json`（仅含端口、模式、运行状态与 `no_proxy`，不含任何密钥），供终端脚本或 AI Agent 自动识别本地代理状态。
- **完整协议与覆写**：支持剪贴板一键识别导入、本地 YAML 导入，以及 `ss` / `trojan` / `vmess` / `vless` / `hysteria2` / `tuic` / `socks5` / `wireguard` 分享链接；提供全局与单订阅 YAML Merge 覆写、脱敏预览与原子配置事务回滚。
- **系统级安全与隐私**：
  - 独立 Windows SYSTEM 服务（`5 MB`）+ 轻量原生提权安装器（`1 MB`）实现零 UAC 切换 TUN（与系统代理严格互斥），服务侧内核 secret 绝不下发 UI；
  - 控制面仅绑 `127.0.0.1`，订阅下载内建 SSRF 防护，**默认绝不自动联网检查更新**（仅手动触发 GitHub Releases 校验）；
  - 隐私脱敏配置备份导入导出，内核与 GeoIP / GeoSite 均基于不可变 commit 与 SHA-256 校验。

---

## 为什么选择 GProxy？（架构对比）

| 维度 | **GProxy** | 主流 Tauri / WebView2 客户端 | 主流 Electron 客户端 |
| :--- | :--- | :--- | :--- |
| **渲染架构** | **纯 Rust + GPUI 原生渲染** | WebView2 (`msedgewebview2.exe`) | Chromium + Node.js |
| **关闭窗口驻留** | **销毁窗口释放 GPU 表面与视图树** | 常驻 WebView2 进程 | 常驻 Chromium 进程 |
| **自动外连更新** | **默认零外连（仅手动检查 Releases）** | 部分默认开启自动外连 | 部分默认开启自动外连 |
| **特权 TUN 隔离** | **独立 1 MB 原生安装器 + ACL / 重解析点校验 + secret 零下发** | 通用服务模式 | 通用服务模式 |

> **如何自测性能对比**：使用 Windows 任务管理器 / Process Explorer 记录「打开主窗口 1 分钟空闲」与「关闭窗口驻留托盘 1 分钟」的 Private Working Set 内存与 GPU 占用，以及开启连接页 3,000+ 连接时的滚动流畅度。

---

## 安装与校验

### 方式一：GitHub Releases（推荐）

前往 [Releases](https://github.com/Yann-Up/g-proxy/releases) 下载 `gpui-proxy-<version>-win-x64.exe` 安装包或便携版压缩包，并核对 `SHA256SUMS.txt`：

```powershell
Get-FileHash .\gpui-proxy-0.1.0-win-x64.exe -Algorithm SHA256
```

### 方式二：包管理器清单（Winget / Scoop）

仓库已提供可直接提交或本地使用的标准清单与同步脚本（详见 [`packaging/SIGNING.md`](packaging/SIGNING.md)）：
- Winget 清单：[`packaging/winget/`](packaging/winget/)（支持 `/S /KEEP_SERVICE` 静默升级）
- Scoop 清单：[`packaging/scoop/gproxy.json`](packaging/scoop/gproxy.json)

---

## 从源码构建

### 环境要求

- Windows 10 / 11（`x86_64`）
- Visual Studio Build Tools（MSVC C++ 工具链与 Windows SDK）
- Rust `1.100.1`（由 [`rust-toolchain.toml`](rust-toolchain.toml) 自动固定）
- Windows PowerShell 5.1+（请在 PowerShell / CMD 中运行 `cargo`，避免在 Git Bash 中编译）

### 运行与打包

```powershell
# 1. 拉取固定版本并校验 SHA-256 的 mihomo 内核与 Geo 资源
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-core.ps1

# 2. 启动客户端（debug 模式默认自动进入隔离沙箱，不干扰已安装版本）
cargo run -p gpui-proxy --locked

# 3. 构建 Release 可执行文件并生成 NSIS 安装包与 SHA256SUMS.txt（输出至 target/package/Release/）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Configuration Release
```

---

## 项目结构

```text
crates/
├── app            # GPUI 桌面 UI、托盘、主题、双语 i18n 与轻量驻留窗口宿主
├── app-service    # 异步运行时、AppActor 状态协调、实时流与只读 agent-status.json
├── core-api       # mihomo 直连 loopback HTTP/1.1 与 WebSocket 客户端
├── core-manager   # 配置合并事务、原子存储、Geo 管理与本地进程托管
├── subscription   # 订阅下载（SSRF 防护）、协议解析、Profile 管理与手动更新检查
├── platform       # Windows 平台适配（系统代理、自启、快捷键、深链、提权）
├── service        # Windows SYSTEM 服务（TUN 托管与受保护目录隔离）
├── service-setup  # 轻量原生提权服务安装器
└── service-ipc    # UI 与服务间长度前缀 JSON 帧通信协议
```

## 开发与验证

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1
```

> 日常验证请勿附加 `--ignored`。完整架构规范、安全红线与进阶测试命令请参阅 [`AGENTS.md`](AGENTS.md)。

## 安全与许可

- **安全策略**：漏洞报告渠道与安全边界详见 [`SECURITY.md`](SECURITY.md)。
- **代码签名与校验**：详见 [`packaging/SIGNING.md`](packaging/SIGNING.md)。
- **开源许可**：基于 [MIT License](LICENSE) 开源。
