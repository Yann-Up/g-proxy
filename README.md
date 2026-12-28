# GProxy

GProxy 是面向 Windows 10 / Windows 11（`x86_64-pc-windows-msvc`）的原生代理客户端：使用 Rust 2024、`gpui-kit = "=1.1.0"`（内部绑定 `gpui = "=0.3.0"`）构建原生 GPU 加速界面，配合独立 mihomo sidecar 内核（固定 `v1.19.35`）提供系统代理与 TUN 代理能力。

- **对外品牌**：GProxy（窗口标题、托盘提示、安装向导、快捷方式、`Add/Remove Programs` DisplayName、PE `ProductName`）。
- **内部技术标识（保持不变以保证平滑升级）**：`gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe`、服务名 `gpui-proxy-service`、注册表键 `HKCU\Software\gpui-proxy`、数据目录 `gpui-proxy`。
- **开源许可**：[MIT License](LICENSE)。安全漏洞报告见 [SECURITY.md](SECURITY.md)。

## 功能特性

- **原生界面与交互**：GPUI 原生渲染、简体中文界面与无障碍标签、托盘驻留（含代理模式切换与复制终端代理命令）、开机静默启动到托盘、系统代理与规则/全局/直连模式切换、节点搜索/延迟排序/超时过滤/延迟测试、Proxy & Rule Providers 管理、3,000+ 连接虚拟列表/进程筛选/详情抽屉/实时流量图、实时日志与脱敏诊断包导出、多套主题配色（`crates/app/theme-colors.json`）、分页签设置中心。
- **订阅、协议与覆写**：订阅下载（固定直连 `.no_proxy()`、大小/深度上限、SSRF 防护）、`ss://` / `trojan://` / `vmess://` / `vless://` / `hysteria2://` / `hy2://` / `tuic://` / `socks5://` 分享链接解析与预览、本地 `.yaml`/`.yml` 导入与订阅编辑、基于 `serde_norway` 的全局/单订阅 YAML Merge 覆写与脱敏生效预览、候选配置事务（失败不破坏当前 active 配置）、同目录临时文件 flush 后原子替换。
- **单实例、工具与快捷键**：单实例互斥锁与本地命名管道命令（支持 `--exit`、`--show-window`）、`clash://` 深链处理、允许局域网时展示本机 IP 与复制终端代理环境变量命令（PowerShell / CMD / Bash）、Windows UWP AppContainer 回环豁免、版本化配置备份导入导出（schema v1 + 隐私脱敏）、全局快捷键（切换系统代理 / 循环代理模式）。
- **普通模式、SYSTEM 服务模式与 TUN/DNS**：普通模式由 UI 托管 mihomo 子进程并加入 Win32 Job Object（进程退出自动清理）；TUN 模式通过原生提权安装器 `gpui-proxy-service-setup.exe` 安装 SYSTEM 服务 `gpui-proxy-service`，内核 secret 不下发 UI；TUN 与系统代理严格互斥，TUN 仅在宿主切换 `Committed` 后显示激活；支持 `strict-route`、DNS IPv6、`fake-ip`/`redir-host`、Windows 默认 `fake-ip-filter` 基线、自定义过滤/上游 DNS 与清空 Fake-IP 缓存。
- **供应链固定、Geo 安全更新与打包**：唯一清单 `packaging/core-pins.json` 固定 mihomo zip/exe SHA-256、meta-rules-dat 不可变 commit SHA 与各 Geo SHA-256+size、便携 NSIS 版本与 SHA-256；支持运行期基于 GitHub API asset digest 与不可变 commit 的安全手动 GeoIP/GeoSite 更新（Local/Service 原子提交与结构化回滚）；可选 Authenticode 代码签名流水线。

## 架构与 Workspace 模块（共 9 个 crate）

所有共享状态变更经唯一 `AppActor` 串行提交；channel、日志缓冲和连接快照有界；异步结果与内核事件校验 `core_generation`（节点切换校验 `selection_seq`）。

| 目录 | Package | 职责 |
| --- | --- | --- |
| `crates/app` | `gpui-proxy` | GPUI 桌面 UI、托盘、主题、单实例命令入口；仅通过 `AppActor` 交互 |
| `crates/app-service` | `gpui-proxy-app-service` | tokio runtime（2 worker）、唯一 `AppActor`、有界事件总线、Local ↔ Service 宿主切换与实时流 |
| `crates/core-api` | `gpui-proxy-core-api` | mihomo REST/WS 客户端与 `LocalTransport` / `ServiceTransport`；直连 loopback HTTP/1.1 与自有 RFC 6455 WebSocket |
| `crates/core-manager` | `gpui-proxy-core-manager` | YAML Merge、候选配置事务、`settings`/`state` 原子存储、普通模式 Supervisor + Job Object |
| `crates/platform` | `gpui-proxy-platform` | Windows 平台层：系统代理安全备份/恢复、自启、深链、单实例管道、提权/ACL/SCM |
| `crates/service` | `gpui-proxy-service` | P3 SYSTEM 服务 `gpui-proxy-service.exe`：受保护目录与 TUN 内核托管、命名管道授权与幂等控制面 |
| `crates/service-ipc` | `gpui-proxy-service-ipc` | 长度前缀 JSON 帧协议、严格反序列化、幂等与脱敏 |
| `crates/service-setup` | `gpui-proxy-service-setup` | 同步轻量原生提权安装器；普通依赖无 `tokio`/`reqwest`/`rustls`/`serde_norway` |
| `crates/subscription` | `gpui-proxy-subscription` | 订阅下载与 SSRF 防护、分享链接解析、归一化、预览与 `ProfileStore`/`ProfileService` |

## 开发环境要求

- Windows 10 / 11 x86_64，Visual Studio Build Tools / Visual Studio（MSVC C++ 工具链与 Windows SDK）。
- 工具链固定为 **Rust `1.100.1`**（见 `rust-toolchain.toml`，含 `rustfmt`、`clippy` 组件与 `x86_64-pc-windows-msvc` target）。
- Windows PowerShell 5.1 或 PowerShell 7（**必须在 PowerShell / CMD 中执行 `cargo`**，不要在 Git Bash 中直接编译，避免 GNU `link.exe` 覆盖 MSVC `link.exe`）。
- 本地可选：`cargo-deny`（用于本地手动运行 `deny.toml` 许可证与依赖重复策略检查；CI 会固定安装 `0.22.3` 并强制执行，本地默认不要求安装）。

## 常用开发、质量检查与测试命令

以下命令均在 **PowerShell** 中执行。执行前清除测试内核环境变量；日常验证**禁止加 `--ignored`**（`live_registry` / `live_sysproxy` 等 ignored 测试会修改真实 HKCU 与系统代理）。

```powershell
Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue

# 拉取固定版本与哈希的内核与 Geo 资源（写入 resources/core/，不进 git）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-core.ps1

# 格式与编译检查
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo check --workspace --release --locked

# Clippy：全目标严格 -D warnings（含 unwrap_used；测试豁免仅在集成测试根/fake-mihomo 的 #[allow] 中）
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --features gpui-proxy-core-manager/test-support --locked -- -D warnings

# 工作区测试与 fake-mihomo Supervisor/恢复回归测试
cargo test --workspace --locked
cargo test -p gpui-proxy-core-manager --features test-support --locked
# 若 crates/app 并发测试偶发竞争：
cargo test -p gpui-proxy --locked -- --test-threads=1

# 打包脚本隔离测试（仅写临时目录，不安装/不卸载、不弹 UAC、不触碰真实注册表）
# 若本机未安装 NSIS，传 -MakensisPath 指向按 packaging/core-pins.json 校验 SHA-256 后解压的便携 makensis.exe
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1 [-MakensisPath <makensis.exe 路径>]

# 本机手动审计（本机已自行安装 cargo-deny 时可用；本地验证不会自动安装 cargo-deny）
cargo deny check licenses bans sources
```

## 构建与打包发行

`scripts/package.ps1` 构建并打包 3 个 Release 可执行文件（均嵌入版本号、`ProductName = GProxy`、图标与 `asInvoker` 清单）：

```powershell
# 构建 NSIS 安装包（版本默认对齐 Cargo.toml [workspace.package] version；自动使用 core-pins.json 固定资源与便携 NSIS）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -Configuration Release

# 输出目录 target/package/Release/ 包含 6 个被 SHA256SUMS.txt 覆盖的产物与校验清单：
# gpui-proxy-<version>-win-x64.exe, gpui-proxy-service-setup.exe, gpui-proxy-service.exe,
# core-manifest.json, service-manifest.json, build-info.json 以及 SHA256SUMS.txt

# 发布级元数据与哈希校验（VerifyOnly 不会运行安装器）：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -VerifyOnly -InstallerPath target/package/Release/gpui-proxy-<version>-win-x64.exe
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -VerifyOnly -InstallerPath target/package/Release/gpui-proxy-service-setup.exe
```

可选 Authenticode 签名参数：`-SignToolPath`、`-SignCertThumbprint`（40 位十六进制）、`-TimestampUrl` 与 `-RequireSigned`；依次签名 3 个内部 exe、NSIS `!uninstfinalize` Uninstall 与最终安装包，并在 `-VerifyOnly` / `-RequireSigned` 阶段验签。

## CI 与 Release 工作流

- `.github/workflows/ci.yml`：`windows-latest` + Rust `1.100.1` MSVC，执行 `cargo fmt --all -- --check`、`check --locked`（含 `--release`）、两条全目标严格 Clippy `-D warnings`、服务依赖树边界检查、`cargo test --workspace --locked`（外加 `test-support` Supervisor 回归测试）与隔离打包测试 `test-packaging.ps1`；并通过 `cargo install --locked --version 0.22.3 cargo-deny` 固定安装 cargo-deny（上游 `0.22.3`、MSRV `1.95.0`，兼容 Rust `1.100.1`）后**无条件**运行 `cargo deny check licenses bans sources`（安装失败或审计失败均使 CI 失败）。GitHub Actions 均固定到上游完整 commit SHA（`actions/checkout` `11d5960...` v4.4.0、`actions/upload-artifact` `ea165f8...` v4.6.2）。
- `.github/workflows/release.yml`：tag `v*` 推送或手动 `workflow_dispatch` 触发；固定 Rust `1.100.1` 与 `Cargo.lock`，通过 `fetch-core.ps1` 拉取 SHA-256 固定内核/Geo，调用 `package.ps1` 打包，执行 `VerifyOnly`、6 个产物 `SHA256SUMS.txt` 哈希核对与 PE `ProductName` 校验。默认不签名；手动触发且 `inputs.sign = true` 且配置了 `SIGN_CERT_THUMBPRINT` 时启用 `-RequireSigned` 签名。测试绝不使用真实证书签名。

## 文档索引

- `design.md`：原始设计蓝图（顶部附章节现行有效 / 已演进状态索引）。
- `AGENTS.md`：AI 代理与开发者约束、模块边界、安全红线与标准验证命令。
- `_docs/`：历史评审、演进规划与归档文档目录（均仅作历史背景参考，现行实现以代码、`AGENTS.md` 与 `README.md` 为准）：
  - `_docs/archive/VERIFICATION.md`：早期界面与接口验证记录归档。
  - `_docs/PRODUCTION_REVIEW_AND_PLAN.md`、`PRODUCT_GAP_ANALYSIS.md`、`WAVE0_KIMI_DISPATCH.md`、`WAVE1_FIXUP_SPEC*.md`、`WAVE1_KIMI_DISPATCH.md`：历史架构重构与产品能力演进规划/评审记录。
- `packaging/core-pins.json`：内核、Geo 与便携 NSIS 版本及 SHA-256 唯一真源。
