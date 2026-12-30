# AGENTS.md

## 1. 项目目标与工程基线

- **项目定位**：**GProxy**（Cargo 根包与内部系统标识 `gpui-proxy`）是面向 Windows 10/11（`x86_64-pc-windows-msvc`）的纯 Rust + GPUI 原生 GPU 加速代理客户端，以独立进程托管 mihomo sidecar（`v1.19.35`）。
- **核心目标**：
  - **原生低开销与轻量驻留**：零 Electron / WebView2 依赖；支持关闭主窗口销毁视图释放 GPU/内存并自动停后台实时流，点击托盘秒级重建。
  - **系统级安全与特权隔离**：日常零 UAC 切换 TUN（独立 SYSTEM 服务托管受保护目录与内核 secret）与系统代理；客户端默认零自动联网外连。
  - **开发者与 AI Agent 友好**：内置带 `NO_PROXY=localhost,127.0.0.1,::1` 的终端环境变量复制、AI 分流 Merge 模板与只读脱敏状态快照 `runtime/agent-status.json`。
- **明确非目标**：
  - 当前仅构建与交付 Windows（平台能力经 trait 隔离以预留未来 macOS 扩展，不提前编写非 Windows 逻辑）。
  - 不自研代理协议栈、不经 FFI 内嵌 Go 内核、不做多内核抽象、不做内嵌 JS 脚本覆写引擎、不做云端同步或后台静默自动更新。
- **工具链与代码质量基线**：
  - 固定 Rust `1.100.1`（`rust-toolchain.toml`，Edition 2024）与 `gpui-kit = "=1.1.0"`（绑定 `gpui = "=0.3.0"`），保留根 `Cargo.toml` 中 `[profile.dev.package.gpui*]` 的 `opt-level = 3` 与默认 `panic = "unwind"`。
  - **必须在 PowerShell / CMD 执行 `cargo`**（禁 Git Bash 直编，防 GNU `link.exe` 覆盖 MSVC `link.exe`），检查与测试默认加 `--locked`；除非明确要求，严禁升级依赖或改动 `Cargo.lock` 第三方版本（受 `deny.toml` 许可证与多版本门禁约束）。
  - **零告警底线**：全 workspace 强制 `-D warnings`；生产代码禁新增 `.unwrap()`（严禁命令行全局 `-A clippy::unwrap_used`，仅集成测试辅助根与 `fake-mihomo.rs` 允许窄范围 `#![allow]`）；新增或修改 `unsafe` 必须附精确 `// SAFETY:`；YAML 统一用 `serde_norway`（禁 `serde_yaml`）；换行遵循 `.gitattributes`（代码/配置/文档 LF，`.ps1`/`.nsi` CRLF）。

## 2. Workspace 模块与依赖边界

| 目录 | Package / Lib | 职责与依赖硬边界 |
| --- | --- | --- |
| `crates/app` | `gpui-proxy` | GPUI 界面、托盘、主题（`theme-colors.json`）、中英双语（`i18n.rs`，默认 `ZhCn`）、单实例入口；**共享状态变更只经 `AppActor`，不直接持内核句柄或 secret** |
| `crates/app-service` | `gpui-proxy-app-service` | 2-worker tokio runtime、唯一 `AppActor`、Local ↔ Service 宿主切换、实时流、`runtime/agent-status.json`；**严禁依赖 `windows-sys`** |
| `crates/core-api` | `gpui-proxy-core-api`（`core_api`） | mihomo REST/WS 客户端、自有直连 loopback `http1`/`ws_client` 与 `Local`/`Service` 传输；**普通依赖禁 `reqwest`/`tokio-tungstenite`** |
| `crates/core-manager` | `gpui-proxy-core-manager`（`core_manager`） | YAML Merge、候选配置事务、原子写盘、配置备份、Local Supervisor + Job Object、本地 Geo 校验与原子提交；**禁依赖 `reqwest`/`base64`/`percent-encoding`/`subscription`**（对账经回调注入，`fake-mihomo` 由 `test-support` 门控） |
| `crates/subscription` | `gpui-proxy-subscription`（`subscription`） | 受限下载器（SSRF 防护）、8 类分享链接解析、本地 YAML 导入、Profile 管理、手动 Geo 与版本更新检查；单向依赖 `core-manager` |
| `crates/platform` | `gpui-proxy-platform` | Windows 系统代理、自启、`clash://` 深链、全局热键 `hotkey`、单实例管道、UWP 回环、提权/ACL/SCM、沙箱后端 `sandbox`（`async-pipe` 控制 `tokio`） |
| `crates/service` | `gpui-proxy-service`（`service_host`） | SYSTEM 特权服务（`gpui-proxy-service.exe`），托管受保护目录与 TUN 内核，绝不联网下载；**完整 normal+build 树禁 `base64`/`subscription`，普通依赖禁 `reqwest`** |
| `crates/service-setup` | `gpui-proxy-service-setup`（`service_setup`） | 同步轻量原生提权安装器（`gpui-proxy-service-setup.exe`）；**完整 normal+build 树禁 `tokio`/`reqwest`/`rustls`/`serde_norway`** |
| `crates/service-ipc` | `gpui-proxy-service-ipc`（`service_ipc`） | UI ↔ Service 长度前缀 JSON 帧协议、幂等、严格反序列化与脱敏（`async-io` 控制 `tokio`）；**严禁依赖 `windows-sys`** |
| `scripts/` `packaging/` | PowerShell / NSIS | 唯一哈希固定清单 `packaging/core-pins.json`、`fetch-core.ps1`、`package.ps1`、`service-uninstall.ps1`、Winget/Scoop 清单及隔离测试 `packaging/tests/test-packaging.ps1` |

## 3. 核心架构与安全红线

- **单 Actor、有界流与代次隔离**：UI 线程零阻塞 I/O、零网络、零同步 UAC；共享状态串行经 `AppActor` 提交；通道、日志缓冲、连接快照必须有界；异步结果与内核事件必须校验 `core_generation`（节点切换校验 `selection_seq`），丢弃过期消息。
- **控制面与受限外连**：`external-controller` 仅绑 `127.0.0.1:<port>`，loopback 控制面走直连 TCP（无系统代理、不跟 3xx、Bearer 认证、大小与超时上限）。客户端默认零自动外连；订阅、手动 Geo 更新与版本检查统一复用受限 `SubscriptionDownloader`（`.no_proxy()` 或显式本地代理、DNS pin/SSRF 防护、HTTPS/host 限制与体积上限）。
- **互斥与状态诚实**：TUN 与系统代理严格互斥；TUN 开关仅在 `host_switch` 达 `Committed` 后显示激活；`ShellExecuteW("runas")` 成功仅代表拉起进程，服务安装、平台副作用与故障回滚恢复必须以真实回读/逐项校验为准，绝不谎报生效或已恢复。
- **特权服务与单一原生安装栈**：服务模式 secret 绝不下发 UI；SYSTEM 服务仅运行管理员受保护目录，拒绝用户可写路径、任意路径与重解析点（ReparsePoint），不操作用户 `HKCU`。服务安装/修复/升级/卸载唯一经原生 `gpui-proxy-service-setup.exe`（严禁恢复旧 PS/NSIS 安装栈；提权执行写受保护审计日志 `last-service-setup.json`，`EXIT_NOT_ELEVATED`(70) 等未提权早期拒绝绝不触碰生产审计目录或 ACL）。
- **原子持久化与不可变供应链**：配置、备份、Geo bundle 与状态落盘一律同目录临时文件 flush 后原子替换，候选验证失败不破坏 active 版本；本地备份与受保护文件操作须拒绝非本机常规盘符路径（UNC/verbatim/设备路径）与符号链接/重解析点。`packaging/core-pins.json` 为内核、Geo 与便携 NSIS 唯一哈希真源，严禁使用可变 `latest` URL 或在线 `.sha256sum`，运行期绝不回写源 pin 文件。
- **全链路敏感脱敏**：日志、错误文案、`Debug` 输出、UI 预览、配置备份、诊断导出及 `runtime/agent-status.json` 严禁泄露 `Authorization`、secret、节点密码/UUID/WireGuard `psk`、订阅 URL query/凭据路径或宿主机敏感原始路径。
- **跨平台隔离与构建产物**：平台细节（`windows-sys`、注册表、SCM、`RegisterHotKey`、反斜杠路径硬编码）严格收敛在 `platform`、`service`、`service-setup` 及边界模块（`core-manager/src/job.rs`、`app/src/platform_window/`）。默认 Release 严格只产出 `gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe` 三个可执行文件（均嵌 `ProductName = "GProxy"` 版本信息与 `asInvoker` 清单；`crates/app/build.rs` 严禁重复嵌入 `RT_MANIFEST` id 1，防 `CVT1100`）。

## 4. 验证门禁与宿主机保护

- **宿主机零污染红线**：未经用户明确许可，**严禁附加 `--ignored`**（会修改真实 HKCU 注册表和系统代理），严禁运行真实安装/卸载器、触发真实 UAC、写 `ProgramData`/SCM、调真实 `RegisterHotKey` 或使用真实证书签名；所有测试统一走 mock、loopback 与隔离临时目录。
- **沙箱开发与目录约定**：
  - **Debug 默认沙箱**：`cargo run -p gpui-proxy`（及 `dev-watch.ps1`）默认开启沙箱（`GPUI_PROXY_SANDBOX=1`；设 `0`/`false`/`off` 退出，Release 恒关闭），使用独立 `sandbox` 单实例命名空间、默认数据目录 `<workspace>/target/dev-home`（`GPUI_PROXY_HOME` 可覆盖）及内存/沙箱平台后端，拦截真实 UAC 并与已安装版完全隔离。
  - **生产目录与安全卸载**：未设 `GPUI_PROXY_HOME` 时，生产数据根目录为 `<程序所在目录>`，内核/Geo 目录为 `<程序所在目录>\core`；对外品牌为 `GProxy`，内部标识 `gpui-proxy` 不变；卸载清理数据仅按白名单逐项校验非重解析点，严禁 `RMDir /r` 整个安装目录。
- **核心验证命令**（在 **PowerShell** 执行，禁加 `--ignored`）：

```powershell
Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --features gpui-proxy-core-manager/test-support --locked -- -D warnings
cargo test --workspace --locked
cargo test -p gpui-proxy-core-manager --features test-support --locked
# 特权依赖树边界核对（完整 normal+build 树，禁止用 --depth 1 代替）：
$setupTree = cargo tree -p gpui-proxy-service-setup -e normal,build --locked | Out-String
$svcTree = cargo tree -p gpui-proxy-service -e normal,build --locked | Out-String
if ($setupTree -match 'tokio|reqwest|rustls|serde_norway') { throw 'service-setup full tree leaked' }
if ($svcTree -match 'base64|subscription') { throw 'service full tree leaked' }
# 涉及打包/安装器脚本时运行隔离打包测试（仅写临时目录）：
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1
```

## 5. 文档真源与按需查阅

- **代码与测试为唯一细则真源**：单模块内部状态机与实现细则（如 Geo 更新回滚、配置备份事务、全局热键线程、服务安装器审计、CI/Release 流程）直接以对应 crate 源码、集成测试及 `.github/workflows/` 为准；**保持本文件精简，勿将单模块实现流水账追加至 `AGENTS.md`**。
- **常驻有效文档**：仓库仅维护 `AGENTS.md`、`README.md`、`packaging/SIGNING.md`、`SECURITY.md` 四份常驻文档，禁止在仓库根目录散落设计草稿或历史归档。
- **临时功能文档与 Git 隔离**：开发期的单次功能方案、任务拆解、评审与派单草稿统一写入本地 `_docs/` 目录（已由 `.gitignore` 忽略，**严禁 `git add -f` 提交入库**）；`_docs/` 仅作当前任务临时草稿，**绝不作为跨会话的事实真源**，功能合入后应及时清理以免干扰后续 AI 检索记忆。
