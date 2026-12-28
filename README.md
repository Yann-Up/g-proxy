<div align="center">
  <img src="crates/app/assets/gpui-proxy-logo.png" width="96" height="96" alt="GProxy Logo" />
  <h1>GProxy</h1>
  <p>面向 Windows 10 / 11 的原生 GPU 加速代理客户端，基于 Rust + GPUI 与 mihomo 内核构建。</p>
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

- **原生体验**：基于 GPUI 的 GPU 加速桌面界面，支持多套主题配色、系统托盘驻留、开机自启与全局快捷键。
- **节点与监控**：节点搜索、测速与筛选，支持 Proxy / Rule Providers 管理、3,000+ 连接虚拟列表、实时流量图与脱敏诊断日志导出。
- **订阅与覆写**：支持 `ss` / `trojan` / `vmess` / `vless` / `hysteria2` / `tuic` / `socks5` 分享链接与本地 YAML 导入；提供全局与单订阅 YAML Merge 覆写、脱敏预览与原子配置切换。
- **系统代理与 TUN**：支持普通模式与独立 Windows SYSTEM 服务 TUN 模式（与系统代理严格互斥），内置 Fake-IP / DNS 配置、UWP 回环豁免与 `clash://` 深链。
- **安全与隐私**：内核控制面仅绑本地回环，服务模式不向 UI 暴露 secret；订阅下载内建 SSRF 防护；支持隐私脱敏的配置备份导入导出，以及基于 SHA-256 校验的内核与 GeoIP / GeoSite 更新。

## 快速开始

### 环境要求

- Windows 10 / 11（`x86_64`）
- Visual Studio Build Tools（MSVC C++ 工具链与 Windows SDK）
- Rust `1.100.1`（由 [`rust-toolchain.toml`](rust-toolchain.toml) 自动固定）
- Windows PowerShell 5.1+（请在 PowerShell / CMD 中运行 `cargo`，避免在 Git Bash 中编译）

### 从源码运行

```powershell
# 1. 拉取固定版本并校验 SHA-256 的 mihomo 内核与 Geo 资源
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-core.ps1

# 2. 启动客户端
cargo run -p gpui-proxy --locked
```

### 构建安装包

```powershell
# 构建 Release 可执行文件并生成 NSIS 安装包与 SHA256SUMS.txt（输出至 target/package/Release/）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Configuration Release
```

## 项目结构

```text
crates/
├── app            # GPUI 桌面 UI、托盘、主题与单实例入口
├── app-service    # 异步运行时、AppActor 状态协调与实时事件流
├── core-api       # mihomo 直连 loopback HTTP/1.1 与 WebSocket 客户端
├── core-manager   # 配置合并事务、原子存储、Geo 管理与本地进程托管
├── subscription   # 订阅下载（SSRF 防护）、协议解析与 Profile 管理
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
- **开源许可**：基于 [MIT License](LICENSE) 开源。
