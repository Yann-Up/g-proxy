# `GProxy`（`gpui-proxy`）生产级全项目 Review 报告与重构工作方针（Leader Master Plan）

> **角色分工**：本文档由 Tech Lead 制定，面向执行方 **Kimi Code**。包含全仓现状诊断、生产级工程红线、分包与模块重构蓝图，以及 **6 个波次（Wave 0–5）/ 18 个原子工单（WP-01 ~ WP-18）** 的精确实施规格与验收标准。
>
> **基线快照**：分支 `main`（`046d8cf`），Rust `1.100.1`（edition 2024），`gpui-kit = "=1.1.0"`，mihomo `v1.19.35`。

---

## 一、全仓量化基线与总体诊断

### 1.1 生产代码规模与健康度基线（已剔除独立测试文件与文件尾 `#[cfg(test)] mod tests`）

| Crate（Cargo Package） | 生产文件 | 生产 LOC | 测试 LOC（含内联） | 生产 `unsafe` | 生产 `unwrap` | 生产 `expect` | 生产 `windows_sys` | 核心结构痛点 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `gpui-proxy` (`crates/app`) | 11 | 13,967 | 3,807 | 12 | 0 | 9 | 3 | `AppView` 115 字段上帝对象；84% 代码挤在 4 文件；`tun.rs` 越界直调 Win32 |
| `gpui-proxy-app-service` (`crates/app-service`) | 11 | 13,595 | 9,630 | 2 | 19 | 1 | 0 | `actor.rs` 6,106L + `actor_host.rs` 2,862L；`backend.rs` 含原生 `advapi32` FFI |
| `gpui-proxy-service` (`crates/service`) | 18 | 9,191 | 5,368 | 42 | 0 | 4 | 32 | `setup.rs` 2,161L + `core.rs` 1,989L；安装器被迫链接重型异步网络栈 |
| `gpui-proxy-core-manager` (`crates/core-manager`) | 18 | 8,801 | 7,579 | 6 | 12 | 10 | 2 | 4 个领域混装 + `fake-mihomo.rs` 进生产 bin；`supervisor.rs` 3,230L |
| `gpui-proxy-platform` (`crates/platform`) | 15 | 6,088 | 5,116 | 117 | 0 | 5 | 59 | 0 处 `#[cfg(windows)]` 隔离；Win32 句柄/注册表类型穿透公开 trait |
| `gpui-proxy-core-api` (`crates/core-api`) | 8 | 4,757 | 5,574 | 1 | 0 | 0 | 0 | `transport/service.rs` 2,293L 含 Win32 管道与 `unsafe`；`error.rs` 重复脱敏器 |
| `gpui-proxy-service-ipc` (`crates/service-ipc`) | 10 | 4,456 | 3,483 | 0 | 3 | 0 | 0 | 64 KiB 响应帧上限打爆真实 `/proxies`/`/rules`；无协议版本协商 |
| **Rust 合计** | **91** | **60,855** | **40,557** | **180**（含测试 222） | **34** | **29** | **96** | **222 处 `unsafe` 中 `// SAFETY:` 注释数量 = 0；≥150L 生产函数 33 个** |
| **Packaging & Scripts** | 10 | ~4,800 | ~1,661 | — | — | — | — | 两套并存服务安装栈；3 个 P0 安装/升级 bug；无代码签名与 CI |

> [!CAUTION]
> **当前构建基线已红**：`cargo fmt --all -- --check` 通过，但 `cargo clippy --workspace --all-targets --locked -- -D warnings` **在 `main` 上失败**（[p2_views.rs](../crates/app/src/p2_views.rs#L2481) `clippy::useless_format`）。

### 1.2 六大生产级维度综合评分与核心判断

| 评估维度 | 当前状态 | 评级 | 核心诊断结论 |
| --- | --- | --- | --- |
| **1. 安全与特权边界** | 有强安全意识，但存在可利用回归 | **C+** | 6+ 个 P0 安全隐患：提权安装器 `--result-path` 符号链接覆写、`ProgramData` 先建目录后查重解析点、`Authorization: Basic/Token` 脱敏泄漏、YAML 别名炸弹 OOM、SSRF 重定向经代理绕过、UI 绕过 `platform` 允许 UNC 路径提权、`RevertToSelf` 失败未中止进程、`core.rs` 静默丢弃 `.no_proxy()`。 |
| **2. 分包与依赖拓扑** | 7 crate 骨架合理，内部边界严重渗透 | **B-** | `gpui-proxy-service-setup` 被绑死在 `crates/service` 拖入全量 `tokio`/`reqwest`/`rustls`/`core-manager`；`core-manager` 混装订阅解析/配置存储/进程托管/测试假体 `fake-mihomo`；两套服务安装器并存（Rust 原生 vs 遗留 PowerShell+NSIS）；存在隐式 Cargo feature unification 侥幸编译。 |
| **3. 结构与代码可读性** | 里程碑式堆叠，巨型单体文件泛滥 | **C** | Top 10 生产文件超 30,000 行；`actor.rs`（6,106L）、`ui.rs`（5,449L，115 字段）、`p2_views.rs`（3,500L）、`supervisor.rs`（3,230L）、`actor_host.rs`（2,862L）；`p2`/`p3` 里程碑命名渗入生产模块；大面积复制粘贴导致安全修复飘移（2 套脱敏器、2 套 ACL 引擎、2 套内核托管、4 套 JSON 存储、7 份 `wide_null`）。 |
| **4. 健壮性与性能** | 主路径测试丰富，边界与并发存在硬伤 | **C+** | `profiles.json` 绕锁并发写竞争；2-worker Tokio 线程运行同步 SCM RPC / `std::thread::sleep(15ms)` / 同步磁盘和 5MiB YAML；`set_tun_enabled(false)` 在 `host_ownership_unconfirmed` 时假成功；64 KiB IPC 响应帧限制击穿真实大配置；每次 `publish()` 深拷贝全量快照（最多 65k 规则+16k 连接）；空闲日志泵每秒 6.7 次全量克隆 2,000 行；UI `render()` 内调 `current_exe()`；Release 编入测试故障注入钩子。 |
| **5. 扩展性与跨平台预留** | 离 macOS 预留目标差距明显 | **C-** | `app-service` 内写原生 `advapi32` 注册表 FFI；`app` 内直调 `ShellExecuteExW` / `explorer.exe` / `APPDATA`；`core-api` 内直写 Win32 命名管道与 `unsafe`；`platform` 无任何 `#[cfg(windows)]` 且对外暴露 `HANDLE`/`REG_SZ`/`reg_type: u32`；IPC 无协议版本协商 + 响应全量 `deny_unknown_fields` 阻断滚动升级。 |
| **6. 工程化与发布交付** | 隔离测试扎实，发布治理缺位 | **C** | 缺 `.github/workflows` CI、缺 `[workspace.lints]`/`rustfmt.toml`/`clippy.toml`/`deny.toml`；Geo 数据拉取可变 `latest` 标签且非原子覆盖；零 Authenticode 代码签名；`gpui-proxy.exe` 与 `crates/service` 缺 PE `VS_VERSION_INFO`/清单；测试硬编码 `D:\Work\g-proxy\` 路径；`AGENTS.md` 包名表漂移。 |

---

## 二、Leader 工作方针与生产级铁律（Kimi Code 必须严格遵守）

Kimi Code 执行以下任意工单时，必须将本节作为硬性审查门禁：

1. **零外部依赖升级原则**：严禁升级 `gpui-kit`/`gpui` 或新增任何第三方 crate。仅允许在明确批准的波次中调整工作区内部 crate 边（`WP-07` `platform` 复用已有 `sha2 = "0.10"`、`WP-12` 独立拆出 `crates/service-setup` 与 `crates/subscription`），变更后必须验证 `Cargo.lock` 中**零第三方版本漂移**，且全量 `--locked` 检查通过。
2. **安全与红线零妥协**：
   - 任何特权路径操作必须使用 `platform::privilege::path` 句柄钉扎（pinned-handle）原语，禁止新增“先 `create_dir_all` 再验重解析点”或路径态 `SetNamedSecurityInfoW`。
   - 控制面 HTTP 必须强制 `.no_proxy()` 且禁止 fallback 到 `reqwest::Client::new()`；所有脱敏必须统一收敛到 `service_ipc::redact`，禁止任何 crate 自建脱敏副本。
   - Release 构建严禁编入测试故障注入钩子（`ServiceFaultHooks`、`SetupFaultPoint`、`SupervisorFaultHooks`、`fail_next_settings_save`、`GPUI_PROXY_SCM_ERROR_LOG_DIR`、`GPUI_PROXY_FRAME_PROBE`）及调试路径覆盖（`GPUI_PROXY_SERVICE_INSTALLER`、`GPUI_PROXY_SERVICE_PIPE`、`CARGO_MANIFEST_DIR`）。
3. **FFI 与 Panic 铁律**：
   - 每一处 `unsafe` 块必须具备清晰准确的 `// SAFETY:` 不变量说明；Win32 句柄必须即时封装进 RAII `Drop` 守卫（`HandleGuard` / `LocalFreeGuard` / `ScHandleGuard`）。
   - 生产库/二进制代码零 `.unwrap()`，非启动/编译期静态不变量零 `.expect()`；禁止在 2-worker Tokio 线程中执行 `std::thread::sleep`、同步 SCM RPC、注册表 I/O、大文件同步复制或 5 MiB YAML 解析（必须经 `tokio::task::spawn_blocking` 或异步化）。
4. **单源真值与分层铁律**：
   - UI（`crates/app`）严格只通过 `AppActorHandle` 与 `crates/platform` 交互，严禁直接读取 HKCU 注册表、直接拼装 `resolve_core_path` 或原地修改 `self.snapshot`。
   - 严禁在 `app-service`、`core-api`、`service-ipc` 及 `app` 业务页面中出现 `windows_sys`、`extern "system"`、注册表键名、SCM 句柄、`explorer.exe`、`APPDATA` 或 `\\.\pipe\` 硬编码。
5. **模块规模与命名规范**：
   - 彻底消灭 `p2`/`p3` 等里程碑命名，全部按业务域命名。
   - 重构后的单个生产源文件原则上不超过 **500–650 行**，单个函数不超过 **120 行**（渲染组装函数按卡片/区块拆分为纯子函数）。
6. **宿主机保护与单 PR 门禁**：
   - 严禁运行 `--ignored`（`live_registry` / `live_sysproxy`）或真实安装/卸载器。
   - 每个工单交付前必须在 Windows PowerShell 中跑完：
     ```powershell
     cargo fmt --all -- --check
     cargo check --workspace --all-targets --locked
     cargo clippy --workspace --all-targets --locked -- -D warnings
     cargo test --workspace --locked
     # app 并发偶发竞争时补充：
     cargo test -p gpui-proxy --locked -- --test-threads=1
     # 涉及 packaging/scripts 时补充：
     powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1
     ```

---

## 三、目标分包与模块架构蓝图

### 3.1 目标 Workspace 分包依赖拓扑（9 Crates，严格无环 DAG）

```mermaid
flowchart TD
    APP["gpui-proxy (crates/app)\n纯 GPUI 展示层: shell / pages / tun / components / theme / platform_window"]
    APPSVC["gpui-proxy-app-service (crates/app-service)\n唯一 AppActor + Streams + UiStateStore + OS 无关后台编排"]
    SUB["gpui-proxy-subscription (crates/subscription) [新增独立订阅域 crate]\n订阅下载(SSRF) / 分享链接解析 / 元数据 / 标准化 / ProfileStore / ProfileService"]
    COREAPI["gpui-proxy-core-api (crates/core-api)\nMihomo REST/WS 客户端 + LocalTransport / ServiceTransport(经抽象连接器)"]
    COREMGR["gpui-proxy-core-manager (crates/core-manager)\n配置与运行时内核管理: storage / config(yaml_bounds+merge) / runtime(共享进程原语+supervisor)"]
    SVC["gpui-proxy-service (crates/service)\nSYSTEM 服务进程: host / core / pipe / scm / candidate / streams (零订阅/分享链接依赖)"]
    SETUP["gpui-proxy-service-setup (crates/service-setup) [新增轻量同步 crate]\n纯同步特权安装器: cli / manifest / elevate / tx_install / rollback / uninstall"]
    IPC["gpui-proxy-service-ipc (crates/service-ipc)\n纯线协议 / 帧编解码 / 幂等日志 / 唯一权威 redact / ServiceConfigFile DTO"]
    PLAT["gpui-proxy-platform (crates/platform)\nOS 无关 Trait 门面 + #[cfg(windows)] windows/ 实现层"]

    APP --> APPSVC
    APP --> PLAT
    APPSVC --> COREAPI
    APPSVC --> COREMGR
    APPSVC --> SUB
    APPSVC --> IPC
    APPSVC --> PLAT
    SUB --> COREMGR
    COREAPI --> IPC
    COREMGR --> COREAPI
    COREMGR --> IPC
    COREMGR --> PLAT
    SVC --> COREAPI
    SVC --> COREMGR
    SVC --> IPC
    SVC --> PLAT
    SETUP --> IPC
    SETUP --> PLAT
```

### 3.2 关键分包决策（Architecture Decision Records）

1. **ADR-1：独立拆出 `crates/service-setup`（同步轻量特权安装器 crate）**
   - **现状**：[crates/service/Cargo.toml](../crates/service/Cargo.toml) 同时产出 `gpui-proxy-service` 与 `gpui-proxy-service-setup`，导致安装器被迫静态链接 `tokio`（全量多线程）、`reqwest`（`rustls`+`gzip`/`brotli`/`zstd`）、`core-api`、`core-manager`、`serde_norway`、`tokio-tungstenite`。实际 `setup.rs` 仅需要 `platform`、`serde`/`serde_json`、`uuid`、`windows-sys`、`service_ipc::redact` 和 4 字段 `ServiceConfigFile`。
   - **方案**：将 `ServiceConfigFile` DTO 下沉到 `service-ipc`（或 `platform::privilege`），新建 `crates/service-setup`（零 `tokio`/`reqwest`/`core-*` 依赖），迁移 `setup.rs`、`bin/gpui-proxy-service-setup.rs` 和 `tests/setup_installer.rs`，并同步更新 [scripts/package.ps1](../scripts/package.ps1#L766)。大幅缩小提权二进制体积、攻击面与编译时间。
2. **ADR-2：独立拆出 `crates/subscription` + 精简 `crates/core-manager` + 驱逐 `fake-mihomo` 生产构建**
   - **现状**：[crates/core-manager/src/bin/fake-mihomo.rs](../crates/core-manager/src/bin/fake-mihomo.rs) 作为默认 `[[bin]]` 在每次 `cargo build --workspace --release` 时产出到 `target/release/fake-mihomo.exe`。同时 `core-manager` 混装了订阅下载/分享链接解析、`ProfileStore`、配置合并/事务与 mihomo 进程托管，而 `crates/service` 实际只用到 `merge`/`yaml_bounds`/`atomic_write`/`logs`/`settings`/`transaction`/`job`/`ports`。
   - **方案（严格无环 DAG）**：
     - 将 `fake-mihomo` 移出默认生产二进制（通过 `[[bin]] required-features = ["test-support"]` + 集成测试 feature 门控，禁止出现在默认 `cargo build --release` 产物中）。
     - `crates/core-manager` 专注**配置存储与内核运行时**，内部重组为 `storage/`（统一泛型 `BackedJsonStore<T>` + `atomic_write` + `paths` + `hex_lower` + `settings` + `transaction`，其中 `reconcile_committed_metadata` 改为接收 `FnOnce(&str, &str) -> Result<...>` 回调解耦 `ProfileStore`）、`config/`（`yaml_bounds` 含 `ParseLimits`/`ParseError`/`parse_yaml_value_bounded`/`direct_only_template` + `merge` 含统一敏感字段净化与迁回的 TUN/DNS 覆写）、`runtime/`（`logs` + `ports` + `job`/`ProcessGuard` + 供 `crates/service` 复用的共享 `process` 原语 + `supervisor/`，去掉 `CoreSupervisor` 对 `ProfileStore`/`ProfileService` 的直接耦合）。`crates/core-manager` 彻底摘除 `reqwest`、`base64`、`percent-encoding` 依赖！
     - 新建独立 **`crates/subscription`**（package `gpui-proxy-subscription`，lib `subscription`），单向依赖 `core-manager`（复用 `yaml_bounds`、`atomic_write`、`paths`、`BackedJsonStore`），专职承载 `download`、`link_parse/{mod,common,ss,trojan,vmess,vless}`、`metadata`、`normalize`（原 `subscription.rs`）、`profile`（`ProfileStore`/`ProfileEntry`/`ProfilesFile`）、`service`（`ProfileService`）与 `preview`（面向 UI 的脱敏分享链接预览），并在 `reconcile` 中桥接 `core_manager::transaction::reconcile_committed_metadata`。
     - 由此 `crates/service` 编译图彻底剔除订阅下载、分享链接解析与 `ProfileStore`。
3. **ADR-3：彻底废止旧 PowerShell/NSIS 服务安装栈，收口单一 Rust 原生安装栈**
   - 将旧 `packaging/service-setup.ps1` 中优于现行 Rust 版的 3 项能力（OTS UAC 交互用户 SID 解析、持久化 `last-service-setup.json` 审计日志、PE `VS_VERSION_INFO`/清单/图标）补齐到 `crates/service-setup`，然后**删除**未发版的 `packaging/service-setup.ps1` 和 `packaging/nsis/gpui-proxy-service-setup.nsi`，并把 `packaging/tests/test-packaging.ps1` 转向验证真实原生二进制契约（保留仍在 `gpui-proxy.nsi` 中使用的 `packaging/service-uninstall.ps1`）。
4. **ADR-4：`crates/platform` 建立“OS 无关门面 + `#[cfg(windows)]` 实现”边界**
   - 将 `windows-sys` 挪入 `[target.'cfg(windows)'.dependencies]`，并在根 `Cargo.toml` 精简 `[workspace.dependencies]` 默认 feature（消除跨 crate feature 泄漏）。
   - 收敛全局唯一 Win32 基础库 `platform/src/windows/`（`HandleGuard`、`LocalFreeGuard`、`ScHandleGuard`、校验嵌入式 NUL 的 `wide_null`、动态扩容的 `final_path_for_handle`、原子替换、注册表、提权 `elevate_runas_and_wait`、Shell 打开目录 `shell::open_directory`、命名管道异步连接器与客户端身份校验）。
   - 对上层暴露 OS 无关 trait/工厂（`default_proxy_backend`、`default_auto_launch_backend`、`default_deep_link_backend`、`default_service_manager`、`default_app_data_dir`、`CORE_BINARY_NAME`、`APP_BINARY_NAME`），为未来 macOS 接入留出干净接缝。

---

## 四、分波次工单实施计划（Kimi Code 完整修改方案）

> 下面共 **6 个波次、18 个原子工单**。**严格按波次推进**；同一波次内标注 `[可并行]` 的工单互不冲突，可由 Kimi Code 按序或分分支并行完成。

---

### Wave 0：止血与构建/发布 P0 紧急修复（极小改动面，立即变绿）

> Wave 0 完整可执行派单书见：[WAVE0_KIMI_DISPATCH.md](./WAVE0_KIMI_DISPATCH.md)。

#### `WP-01` 修复基线 Clippy 失败与测试环境卫生 `[P0 · 阻塞基线]`
- **修改范围**：
  - [crates/app/src/p2_views.rs](../crates/app/src/p2_views.rs#L2481)
  - [.gitignore](../.gitignore)、[AGENTS.md](../AGENTS.md#L15-L55)
  - [crates/app/src/tests_tun.rs](../crates/app/src/tests_tun.rs#L1112-L1131)、[crates/app-service/tests/real_service_switch.rs](../crates/app-service/tests/real_service_switch.rs#L59)、[crates/core-api/tests/service_transport_host.rs](../crates/core-api/tests/service_transport_host.rs#L30)、[crates/service/tests/common/mod.rs](../crates/service/tests/common/mod.rs#L56)
  - [crates/core-manager/tests/supervisor_real_core.rs](../crates/core-manager/tests/supervisor_real_core.rs#L808)
  - 仓库清理：删除重复文件 `generated-images/gpui-proxy-logo.png`（与 `crates/app/assets/gpui-proxy-logo.png` SHA-256 完全一致，并移除 [scripts/package.ps1](../scripts/package.ps1#L364) 回退）、停止追踪 `.openidea/.gitignore`、清理遗留目录 `crates/core-manager/target/`。
- **具体规格**：
  1. 修复 `p2_views.rs:2481` `format!("（仅展示前 10 个）")` → `"（仅展示前 10 个）".to_string()`。
  2. 移除 4 个测试文件中的开发者绝对路径 `D:\Work\g-proxy\...`，统一环境变量查找顺序为 `GPUI_PROXY_TEST_CORE` → `GPUI_PROXY_TEST_CORE_PATH`（向后兼容别名）→ `CARGO_MANIFEST_DIR/../../resources/core/mihomo.exe`。
  3. 修复 `supervisor_real_core.rs:808` 使用 `tempfile::tempdir()` 或工作区根 `target/live-test`，杜绝污染 `crates/core-manager/target/`。
  4. 完善 `.gitignore`：加入 `/resources/core/geo-provenance.json`、`/.openidea/`、`/.tower/`。
  5. 修正 `AGENTS.md` 包名表为真实 Cargo package 名（`gpui-proxy-core-api` 等），并同步说明 `GPUI_PROXY_TEST_CORE` 与 `ShellExecuteExW`。
- **验收标准**：`cargo clippy --workspace --all-targets --locked -- -D warnings` 与 `cargo test --workspace --locked` 全绿；`git status` 无追踪残留或运行后脏文件。

#### `WP-02` 修复已发版打包/安装器 3 个 P0 缺陷 `[P0 · 可与 WP-01 并行]`
- **修改范围**：
  - [packaging/process-control.ps1](../packaging/process-control.ps1#L84-L90)
  - [packaging/nsis/gpui-proxy.nsi](../packaging/nsis/gpui-proxy.nsi#L149-L198)、[L367-L377](../packaging/nsis/gpui-proxy.nsi#L367-L377)、[L604](../packaging/nsis/gpui-proxy.nsi#L604)
  - [crates/service/src/setup.rs](../crates/service/src/setup.rs#L1446-L1452)、[crates/app/src/tun.rs](../crates/app/src/tun.rs#L58-L60)、[packaging/service-uninstall.ps1](../packaging/service-uninstall.ps1#L264)
  - [packaging/tests/test-packaging.ps1](../packaging/tests/test-packaging.ps1)
- **具体规格**：
  1. `process-control.ps1:86` 修正为 `[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy', 'InstallDir', $null)`（原代码误把值名当子键，恒返回 `$null`）。
  2. `gpui-proxy.nsi` `.onInit` 中回读 `HKCU\Software\Classes\clash\shell\open\command`：若属于 `$OldAppExePath` 或 `$AppExePath`，则默认将 `$OptRegisterClash` 置为 `${BST_CHECKED}`，避免每次交互/静默升级静默清空用户的 `clash://` 注册；同时将 `CleanOwnedClashRegistration` 的递归 `DeleteRegKey` 改为按自有值清理 + `DeleteRegKey /ifempty`，对齐友好名 `"URL:clash subscription protocol"`，移除无用键 `ClashProtocolRegistered`，并在 `RMDir /r "$AppHome"` 前校验非重解析点。
  3. 解决 Over-The-Shoulder (OTS) UAC 锁死普通用户问题：非提权调用方（`tun.rs` 与 `service-uninstall.ps1`）显式传递 `--authorized-user-sid <current_user_sid>`；`setup.rs` 对该 SID 严格做 SDDL/SID 格式校验（仅允许非特权标准用户/本地账户有效 SID），并在未传参的新装场景回退查询活跃控制台会话 `explorer.exe` 属主 SID（再回退 `current_user_sid()`）。
- **验收标准**：在 `packaging/tests/test-packaging.ps1` 增加上述 3 项回归用例并全部通过（严禁触碰真实 HKCU）。

---

### Wave 1：P0/P1 安全边界、特权加固与协议正确性（最高优先级）

#### `WP-03` 权威脱敏统一修复 + IPC 响应帧上限重构 `[P0 · 跨 crate 协议基础]`
- **修改范围**：
  - [crates/service-ipc/src/redact.rs](../crates/service-ipc/src/redact.rs#L42-L60)、[L210-L298](../crates/service-ipc/src/redact.rs#L210-L298)
  - [crates/core-api/src/error.rs](../crates/core-api/src/error.rs#L144-L428)
  - [crates/service-ipc/src/framing.rs](../crates/service-ipc/src/framing.rs#L32)、[L297-L325](../crates/service-ipc/src/framing.rs#L297-L325)、[L914](../crates/service-ipc/src/framing.rs#L914)
  - [crates/service-ipc/src/idempotency.rs](../crates/service-ipc/src/idempotency.rs#L26)、[L248-L277](../crates/service-ipc/src/idempotency.rs#L248-L277)、[L344-L354](../crates/service-ipc/src/idempotency.rs#L344-L354)
  - [crates/service-ipc/src/envelope.rs](../crates/service-ipc/src/envelope.rs#L235-L296)、[crates/service-ipc/src/types.rs](../crates/service-ipc/src/types.rs)
  - [crates/service/src/core.rs](../crates/service/src/core.rs#L36)、[L418-L468](../crates/service/src/core.rs#L418-L468)
  - [crates/core-api/src/transport/service.rs](../crates/core-api/src/transport/service.rs#L290)、[crates/app-service/src/snapshot.rs](../crates/app-service/src/snapshot.rs#L110)
- **具体规格**：
  1. **脱敏修复**：
     - `service-ipc/src/redact.rs`：遇到 `authorization` / `proxy-authorization` 值以认证方案（`basic`/`bearer`/`digest`/`token`/`negotiate`/`ntlm`/`aws4-hmac-sha256`）开头时，必须连同其后的凭据载荷一起脱敏（解决 `Authorization: Basic dXNlcjpwYXNz` 泄露）；`CREDENTIAL_KEYS` 补充 `uuid`、`psk`、`secret_key`、`shared_secret`、`x-api-key`；`URL_SCHEMES` 补充 `hysteria://`、`wireguard://`、`socks4://`、`socks4a://`、`socks5h://`、`anytls://`；消除 3 处 `.unwrap()`。
     - **删除** `core-api/src/error.rs:144-428` 过时分叉脱敏实现，改为薄封装调用 `service_ipc::redact::redact_text`。
     - 修复 `app-service/src/snapshot.rs:110`（`from_service_status`）和 `service/src/host.rs:593-608` 漏脱敏路径。
  2. **修复 64 KiB 响应帧上限打爆大配置**：
     - 在 `service-ipc/src/framing.rs` 新增 `MAX_RESPONSE_FRAME_BYTES = 8 * 1024 * 1024`（8 MiB，或与上限常量对齐），普通请求仍保持 `MAX_NORMAL_FRAME_BYTES = 64 KiB`、事件帧 `MAX_EVENT_FRAME_BYTES = 64 KiB`、配置写入请求 `MAX_CONFIG_FRAME_BYTES = 32 MiB`。
     - `service/src/core.rs` 读取 mihomo HTTP 响应体时即按 `MAX_RESPONSE_FRAME_BYTES` 扣减封装开销提前截断拒绝（不再先读满 16 MiB 再因 64 KiB 失败）；确保 `MAX_STORED_RESULT_BYTES`（1 MiB）完全可被响应帧回放。
     - `OperationJournal::from_snapshot` 增加 `operation_id` 去重校验；`admit` 淘汰策略优先淘汰终态记录（`state.is_terminal()`）而非 `Interrupted`。
  3. **协议版本预留与性能**：
     - 在 `ServiceStatus` 增加 `#[serde(default = "default_protocol_version")] pub protocol_version: u32`（当前 `1`），明确请求端维持严格反序列化而响应端保留未来版本协商能力。
     - 消除 `ServiceRequest` 编码期 `serde_json::to_value` 整树克隆与解码期重复 `validate()`（将 3 趟解析缩减为单趟或最小化中间分配）。
- **验收标准**：新增针对 `Authorization: Basic/Token`、`uuid=`、Unicode 空白、>64 KiB `/proxies` 与 `/rules` 经 `ServiceTransport` 端到端往返、1 MiB 幂等重放、以及重复 `operation_id` 快照拒绝的单元测试与集成测试。

#### `WP-04` 订阅下载 SSRF 加固 + 流式有界 YAML 解析器 + 普通/服务模式配置净化对齐 `[P0 · 可与 WP-03 并行]`
- **修改范围**：
  - [crates/core-manager/src/subscription.rs](../crates/core-manager/src/subscription.rs#L124-L220)、[L376](../crates/core-manager/src/subscription.rs#L376)
  - [crates/core-manager/src/merge.rs](../crates/core-manager/src/merge.rs#L20-L64)、[L394-L570](../crates/core-manager/src/merge.rs#L394-L570)
  - [crates/core-manager/src/profile.rs](../crates/core-manager/src/profile.rs#L306)
  - [crates/core-manager/src/download.rs](../crates/core-manager/src/download.rs#L184-L205)、[L281-L485](../crates/core-manager/src/download.rs#L281-L485)
  - [crates/service/src/candidate.rs](../crates/service/src/candidate.rs#L44-L50)、[L146-L178](../crates/service/src/candidate.rs#L146-L178)、[L321-L387](../crates/service/src/candidate.rs#L321-L387)
  - [crates/service/src/core.rs](../crates/service/src/core.rs#L1909-L1938)
- **具体规格**：
  1. **流式防 YAML 别名炸弹**：实现统一函数 `core_manager::merge::parse_yaml_value_bounded(text, limits)`，通过自定义 `serde::de::DeserializeSeed` 驱动 `serde_norway::Deserializer::from_str`，在反序列化过程中实时累计 `(depth, node_count, total_scalar_bytes)`（例如 `total_scalar_bytes <= max_normalized_bytes * 2`），超限立即中止，绝不等待整树物化后 OOM。全仓替换 `subscription.rs`、`merge.rs`、`profile.rs`、`service/src/candidate.rs` 中的裸 `serde_norway::from_str::<Value>`。
  2. **修复 SSRF 代理回退绕过**：
     - `download_with_fallback` 对 `DownloadError::Redirect`、`TooManyRedirects`、`BodyTooLarge`（以及新增的 `RedirectBlocked` / `BlockedAddress`）强制短路，绝不回退到 `via_local_proxy`。
     - `is_blocked_ipv6` 补齐 NAT64（`64:ff9b::/96`、`64:ff9b:1::/48`）、6to4（`2002::/16`）、Teredo（`2001::/32`）、废弃站点本地（`fec0::/10`）、丢弃段（`100::/64`）；压缩响应预检 `Content-Length` 上限（如 `> max_body_bytes * 2`）。
  3. **统一普通模式与服务模式危险字段净化**：
     - 将 `script`、`tunnels`、`tuic-server`、`geox-url`、`geo-update-interval`、`external-controller-cors`、`external-controller-tls` 的剥离及 `geo-auto-update: false` 收敛到 `core_manager::merge` 统一函数，普通模式与服务模式共享基线策略。
     - `service/src/candidate.rs` 额外补充：`ca`、`custom-certificates`、`tls-opts` 文件路径拒绝；对 `type: http` 的 `proxy-providers`/`rule-providers` `url` 做 scheme（仅 http/https）与非回环/非元数据地址校验。
     - `service/src/core.rs::rehost_final_yaml` 改为复用 `core_manager::merge::inject_host_runtime`。
- **验收标准**：新增 500 KiB 锚点 × 2,000 别名 YAML 炸弹回归测试（证明 O(1) 内存内被拒绝）；新增重定向至 `127.0.0.1` 不触发代理回退测试；新增 `ca: /path` 与 provider SSRF 拒绝测试。

#### `WP-05` SYSTEM 服务与特权安装器 P0/P1 安全加固（Pipe / Core / Setup / Config / ACL）`[P0 · 依赖 WP-03]`
- **修改范围**：
  - [crates/service/src/pipe.rs](../crates/service/src/pipe.rs#L195-L272)、[L440-L707](../crates/service/src/pipe.rs#L440-L707)
  - [crates/service/src/core.rs](../crates/service/src/core.rs#L146-L151)、[L1098-L1109](../crates/service/src/core.rs#L1098-L1109)、[L1247-L1250](../crates/service/src/core.rs#L1247-L1250)、[L1451-L1462](../crates/service/src/core.rs#L1451-L1462)、[L1713-L1716](../crates/service/src/core.rs#L1713-L1716)
  - [crates/service/src/setup.rs](../crates/service/src/setup.rs#L212-L215)、[L315-L365](../crates/service/src/setup.rs#L315-L365)、[L505-L521](../crates/service/src/setup.rs#L505-L521)、[L744-L821](../crates/service/src/setup.rs#L744-L821)、[L978-L1046](../crates/service/src/setup.rs#L978-L1046)、[L1460-L1928](../crates/service/src/setup.rs#L1460-L1928)
  - [crates/service/src/config.rs](../crates/service/src/config.rs#L116-L399)、[L688-L725](../crates/service/src/config.rs#L688-L725)
  - [crates/service/src/boundary.rs](../crates/service/src/boundary.rs#L76-L122)、[crates/service/src/host.rs](../crates/service/src/host.rs#L61-L76)、[crates/service/src/state.rs](../crates/service/src/state.rs#L111-L116)、[crates/service/src/scm.rs](../crates/service/src/scm.rs#L102-L127)、[L284-L292](../crates/service/src/scm.rs#L284-L292)
  - [crates/platform/src/privilege/acl.rs](../crates/platform/src/privilege/acl.rs#L193-L284)
- **具体规格**：
  1. **`service/src/pipe.rs` 命名管道安全与 soundness**：
     - `RevertToSelfGuard::drop` 在 `RevertToSelf()` 失败时立即调用 `std::process::abort()`，绝不让 Tokio worker 带着客户端模拟令牌继续调度。
     - 在读取首帧 **4 字节长度前缀之后、分配/解析请求体之前** 立即完成 `verify_pipe_client_sid`（杜绝未授权连接发送 32 MiB 帧或无限滞留）。
     - 修复 `token_user_sid` / `token_groups_have_enabled_admin` 的 1 字节对齐 `Vec<u8>` UB：改为 `Vec<usize>` 缓冲 + `MAX_TOKEN_INFO_BYTES` 上限 + 校验 SID 指针落在缓冲范围内；删除局部无界 `sid_to_string`，直接复用 `platform::privilege::acl::sid_to_string`。
     - 修正 accept 循环：`listener.connect()` 先行，再分配替换管道实例，避免瞬时 `ERROR_PIPE_BUSY` 导致 2s 假死。
  2. **`service/src/core.rs` 健壮性与 `SAFE_PATHS` 隔离**：
     - `CoreHandle::spawn` 改为返回 `Result`，彻底移除 `.unwrap_or_else(|_| reqwest::Client::new())`。
     - `client_for` 改为返回 `Result<LocalTransport, ServiceError>`（或复用共享 `no_proxy` 客户端），彻底消除 `L1247/L1250` `.expect()` 导致 SYSTEM 服务 Actor 崩溃风险。
     - 将 `secret` 与 `service-state.json` 迁至独立同级目录 `control/`（兼容迁移已有路径），把 `SAFE_PATHS` 严格收窄为 `<providers_dir>;<runtime_dir>\generations;<runtime_dir>\launch`，使 `mihomo.exe` 无法读到 secret 与状态文件；`stop_core`/`shutdown` 清理临时 `runtime/launch/<uuid>.yaml`；`state.rs` 为 `.bak` 同样施加受保护 DACL；`recover_failed_apply` 使用 `verify_generation` 校验 SHA-256。
  3. **`setup.rs` / `config.rs` / `boundary.rs` / `acl.rs` 杜绝 TOCTOU 与目录劫持**：
     - `--result-path`：严格用 `validate_absolute_disk_path` + 逐级祖先重解析点校验 + 拒绝写入 `Windows`/`Program Files`/`ProgramData\gpui-proxy\service`，并用 `FILE_FLAG_OPEN_REPARSE_POINT` 句柄钉扎方式写入。
     - 删除 `config.rs:116-399` 重复且削弱了 `C:\ProgramData\gpui-proxy` ACL 的自研代码，与 `setup.rs` 一并改用 `platform::privilege::path::{validate_ancestor_chain_by_handle, apply_protected_acl_by_handle, read_verified_protected_file}` 逐级安全建目录；移除 `HostOptions::verify_core_boundary` 重复校验（让启动期 `mihomo.exe` 仅做 1 次句柄钉扎哈希而非 3 次）。
     - `acl.rs` 对未知 ACE 类型改为 fail-closed（仅白名单放行已知 SACL/审计类型，对齐 `privilege/pipe.rs:212`）。
     - `setup.rs`：强制要求/修复带引号的 SCM `binary_path`；`Global\` 安装互斥锁加 SYSTEM+Admins DACL；自提权重入时剥离 `--elevate` 防止死循环，区分 `ERROR_ACCESS_DENIED (5)` 与用户取消 `ERROR_CANCELLED (1223)`；清理 `.commit-*`/`.restore-*` 残余；`--remove-service-data` 补清 `core-home/` 与 `logs/` 且删除 `settings.json` 前验重解析点；在 `scm.rs` 停机 25s 期间每 2s 上报递增 `checkpoint` 心跳并修复 `scm-stop-error.log` `strict_acl = true`；`host.rs:76` 对损坏 `runtime/state.json` 显式记录诊断或 fail-closed。
  4. **Release 零故障注入钩子**：将 `ServiceFaultHooks`、`SetupFaultPoint`、`SupervisorFaultHooks`、`GPUI_PROXY_SCM_ERROR_LOG_DIR` 全部收进 `#[cfg(any(test, feature = "test-faults"))]`，在 `crates/app-service/src/actor.rs:128` 为 `fail_next_settings_save` 补上 `#[cfg(test)]`，在 `crates/app` 为 `frame_probe` 加上 `#[cfg(feature = "frame-probe")]`。
- **验收标准**：`crates/service` 与 `crates/platform` 全量测试通过；新增测试覆盖：`--result-path` 拒绝符号链接/受保护目录、未授权管道客户端首帧 4B 即拒、`C:\ProgramData\gpui-proxy` 严格 ACL、`acl.rs` 拒绝未知 ACE、`cargo check --workspace --release` 不编入任何 fault hook。

#### `WP-06` `app-service` 并发数据竞争、状态机 Bug 与通道有界修复 `[P0 · 可与 WP-05 并行]`
- **修改范围**：
  - [crates/core-manager/src/profile.rs](../crates/core-manager/src/profile.rs#L130)
  - [crates/app-service/src/actor.rs](../crates/app-service/src/actor.rs#L1851-L1910)、[L3637](../crates/app-service/src/actor.rs#L3637)、[L5124-L5196](../crates/app-service/src/actor.rs#L5124-L5196)、[L5696-L5775](../crates/app-service/src/actor.rs#L5696-L5775)
  - [crates/app-service/src/actor_host.rs](../crates/app-service/src/actor_host.rs#L815)、[L1343-L1359](../crates/app-service/src/actor_host.rs#L1343-L1359)
  - [crates/app-service/src/streams.rs](../crates/app-service/src/streams.rs#L113)、[L1072-L1174](../crates/app-service/src/streams.rs#L1072-L1174)
  - [crates/app-service/src/backend.rs](../crates/app-service/src/backend.rs#L451-L575)、[L752-L754](../crates/app-service/src/backend.rs#L752-L754)
  - [crates/core-api/src/rest.rs](../crates/core-api/src/rest.rs#L44-L49)、[crates/core-api/src/transport/service.rs](../crates/core-api/src/transport/service.rs#L704-L756)、[L893-L907](../crates/core-api/src/transport/service.rs#L893-L907)、[L1260-L1279](../crates/core-api/src/transport/service.rs#L1260-L1279)、[L2040-L2209](../crates/core-api/src/transport/service.rs#L2040-L2209)
- **具体规格**：
  1. **消除 `profiles.json` 写竞争**：在 `ProfileStore` 内加锁实现 `delete_profile` 与 `set_auto_update`，删除 `actor.rs::write_profiles_file_atomic`。
  2. **修复 `set_tun_enabled(false)` 假成功**：`actor_host.rs:1343` 的 no-op 快速路径必须加条件 `&& !self.host_ownership_unconfirmed && !service_running_or_desired`，未确认宿主管辖权时强制先确认服务已停再清 `recoverable_error`。
  3. **修复 `coalesce_pending` 乱序丢新 `selection_seq`**：对 `SelectNode` 按最大 `selection_seq` 择优保留，而非无脑取队列末位。
  4. **修复 `StreamsRuntime` 无界通道与空闲日志泵空转**：`streams.rs:113` `unbounded()` 改 `bounded(16)`；`run_logs_pump` 加 `dirty` 标志（结合 `LogBuffer` 原子写入代次）避免空闲期每秒 6.7 次全量克隆 2,000 行，并去除 `L1143` 重复发布。
  5. **修复 Shutdown 序与 `unwrap()`**：`join_core_supervisor()` 移到写 `last_exit_clean = true` 之前；停机拒单不再覆盖/递增 `op_seq`；消除 `actor_host.rs:815` `Uuid::parse_str().unwrap()` 与 `actor.rs` 16 处 `self.core.as_ref().unwrap()`（`ensure_core_backend` 直接返回 `Result<Arc<dyn CoreBackend>, AppError>`）。
  6. **修复 `backend.rs` 与 `core-api` 错误归类**：移除 `SupervisorCoreBackend::transport` 凭空 `Uuid::new_v4()` 与 `ServiceCoreBackend` `Uuid::nil()` 兜底（返回明确未运行错误）；`ServiceCoreBackend` 透传 `input.op_seq` 并正确映射 `CoreConfigRejected`；`core-api/src/rest.rs` 拒绝空路径段 `""`；修复 `ServiceTransport` `read_timeout` 误报 `Transport`、`execute_query` 吞真实错误、`run_ipc_stream` 重连对不可重试错误死循环、以及 `restart_core` 后续 `status()` 瞬断误报错。
  7. **启用 `app-service` 结构化日志**：将原先静默 `let _ = ...` 吞错的关键恢复/写盘/SCM 分支全部补齐脱敏后的 `tracing::warn!` / `tracing::error!`（让 `Cargo.toml` 已有的 `tracing` 发挥应有可观测性价值）。
- **验收标准**：针对并发删订阅+自动刷新、`host_ownership_unconfirmed` 调用 `set_tun_enabled(false)`、`selection_seq` 乱序合并、日志泵空闲零通知、空路径段拒绝新增单测并全部通过。

---

### Wave 2：跨平台边界收口、Win32 FFI 规范化与 UI 越界治理

#### `WP-07` `crates/platform` Win32 底层收口、RAII 化与 `// SAFETY:` 全覆盖 `[P1 · 跨平台基座]`
- **修改范围**：
  - [crates/platform/Cargo.toml](../crates/platform/Cargo.toml) + `crates/platform/src/` 全模块
  - [crates/service/src/secret.rs](../crates/service/src/secret.rs)、[crates/service/src/scm.rs](../crates/service/src/scm.rs)、[crates/service/src/setup.rs](../crates/service/src/setup.rs)
  - [crates/core-manager/src/job.rs](../crates/core-manager/src/job.rs)
- **具体规格**：
  1. 在 `crates/platform` 内建立 `src/windows/`（统一 `#[cfg(windows)]`），收敛唯一一份 `HandleGuard`、`LocalFreeGuard`、`ScHandleGuard`、校验拒绝嵌入式 `\0` 的 `wide_null`（替换全仓 7 份副本）、动态扩容的 `final_path_for_handle`（替换 1024 固定缓冲）、以及统一 `atomic_replace_file`。
  2. 删除 `platform/src/privilege/path.rs:403-499` ~90 行 `unsafe` BCrypt SHA-256 与 3 处 `.expect()`，改用工作区已有 `sha2::Sha256`（零 `unsafe`、零 panic、跨平台；仅更新 `Cargo.lock` 本地 workspace 边，严禁升级外部依赖）。
  3. 在 `platform` 补齐上层所需的受控平台能力：
     - `privilege::elevation::elevate_runas_and_wait(...)`（使用 `ShellExecuteExW` + `validate_absolute_disk_path` + 重解析点校验 + 可选父 `HWND` + 独立 `ElevationError::TimedOut`），供 `crates/app` 与 `crates/service-setup` 共用；合并重复的 2 套 `quote_windows_arg`。
     - `autolaunch::AutoLaunchBackend::restore_entry(&mut self, value_name, entry)`（内部按 `win_reg` 精确恢复类型，准备取代 `app-service` 原生 FFI）。
     - `shell::open_directory(&Path)`（Windows 走安全 `ShellExecuteW` / `explorer.exe`，预留非 Windows stub）。
     - `privilege::service::PrivilegedServiceManager` trait + `change_service_start_type`（供 `app-service` 与 `setup` 复用）。
     - `privilege::pipe`：新增 `ServicePipeServer::into_raw_handle`（消除 `service/src/pipe.rs` 多余 `DuplicateHandle`）、新增 `OverlappedPipeHandle` newtype（替换 `open_service_pipe_client` 返回错误语义的 `std::fs::File`），并提供异步安全打开管道原语供 `core-api` 注入连接器。
     - OS 无关默认工厂：`default_proxy_backend()`、`default_auto_launch_backend()`、`default_deep_link_backend()`、`default_service_manager()`、`default_app_data_dir()`、`CORE_BINARY_NAME`、`APP_BINARY_NAME`。
  4. 为全仓所有保留的 `unsafe` 块补全精确的 `// SAFETY:` 注释；修复 `core-manager/src/job.rs` 接受 `BorrowedHandle<'_>` 并封装为 `ProcessGuard` 隐藏 `#[cfg(windows)]`；消除 `secret.rs`/`setup.rs`/`scm.rs` 裸句柄泄漏；`ServiceSecret` 实现 `Drop` 清零敏感字节。
- **验收标准**：`cargo clippy --workspace --all-targets --locked -- -W clippy::undocumented_unsafe_blocks -D clippy::undocumented_unsafe_blocks` 零告警！`crates/platform/Cargo.toml` 中 `windows-sys` 迁移到 `[target.'cfg(windows)'.dependencies]`。

#### `WP-08` 清除 `app` / `app-service` / `core-api` / `core-manager` 中的平台越界与 UI 旁路 `[P0/P1 · 依赖 WP-07]`
- **修改范围**：
  - [crates/app-service/src/backend.rs](../crates/app-service/src/backend.rs#L957-L1071)、[crates/app-service/src/actor.rs](../crates/app-service/src/actor.rs#L1318-L1405)、[L6028-L6067](../crates/app-service/src/actor.rs#L6028-L6067)、[crates/app-service/src/actor_host.rs](../crates/app-service/src/actor_host.rs#L325-L425)、[crates/app-service/src/host_switch.rs](../crates/app-service/src/host_switch.rs#L12-L296)
  - [crates/core-api/src/transport/service.rs](../crates/core-api/src/transport/service.rs#L58-L93)、[L433-L485](../crates/core-api/src/transport/service.rs#L433-L485)
  - [crates/app/src/tun.rs](../crates/app/src/tun.rs#L24-L284)、[crates/app/src/ui.rs](../crates/app/src/ui.rs#L590-L596)、[L1949-L1973](../crates/app/src/ui.rs#L1949-L1973)、[L5100-L5160](../crates/app/src/ui.rs#L5100-L5160)、[crates/app/src/p2.rs](../crates/app/src/p2.rs#L420-L682)、[crates/app/src/p2_views.rs](../crates/app/src/p2_views.rs#L2784-L3181)、[crates/app/src/main.rs](../crates/app/src/main.rs#L133-L215)、[crates/app/src/window.rs](../crates/app/src/window.rs)、[crates/app/src/tray.rs](../crates/app/src/tray.rs)
- **具体规格**：
  1. **`app-service` 零 Win32 & 零 YAML**：
     - 删除 `backend.rs:957-1071` 原生 `advapi32` FFI，改用 `AutoLaunchBackend::restore_entry`。
     - 将 `actor.rs` / `actor_host.rs` 中所有直接 `Windows*` 构造、`WindowsScmBackend`、`"APPDATA"`、`"mihomo.exe"`、`"gpui-proxy.exe"` 全部切到 `platform` 工厂与注入的 `Arc<dyn PrivilegedServiceManager>`；`CARGO_MANIFEST_DIR` 回退严格限定 `#[cfg(debug_assertions)]`。
     - 将 `TUN_DEFAULT_YAML`、`DNS_DEFAULT_YAML`、`generate_forward_semantic_candidate` 和 `extract_group_names` 迁至 `core_manager::merge`，移除 `crates/app-service/Cargo.toml` 中的 `serde_norway`，并消除 `run_forward_switch` 中重复执行两次 YAML 生成的浪费。
     - 将 `AppSettings.extra` 中 8 个核心字符串键提升为 `core_manager::settings::AppSettings` 上带 `#[serde(default)]` 的强类型字段（完全兼容既有 `settings.json`）。
  2. **`core-api` 零 Win32 管道与 `unsafe`**：抽象 `IpcConnector` trait，将 `OpenOptions::open`（包装进 `spawn_blocking`）与 `NamedPipeClient::from_raw_handle` 移出 `core-api` 到 `platform` 适配层。
  3. **`crates/app` 严守 `AppActor` 与平台边界**：
     - 在 `AppActorHandle` 新增 `refresh_auto_launch_status()`、`inspect_core_resources()`，在 `core-manager` 暴露轻量 `preview_share_links()`；删除 `app` 中直读 HKCU 的 `refresh_auto_launch_live`、直接原地改 `self.snapshot`（`p2_views.rs:2784,2898`）、重复的 `inspect_core_resources` 与 `CARGO_MANIFEST_DIR` 发布泄漏、重复的分享链接解析器。
     - `tun.rs` 彻底移除全部 `windows_sys` 和 7 处 `unsafe`，改为调用 `platform::privilege::elevation::elevate_runas_and_wait`；在 `#[cfg(not(any(test, debug_assertions)))]`（Release）禁止 `GPUI_PROXY_SERVICE_INSTALLER`、`GPUI_PROXY_SERVICE_PIPE`、`GPUI_PROXY_PIPE_NAME` 劫持生产目标。
     - `p2_views.rs:3168` `explorer.exe` 改为调用 `platform::shell::open_directory`；`window.rs` 迁为 `platform_window/{mod.rs, win32.rs}`（带 `#[cfg(windows)]`、修复 `ICON_SMALL` 16×16 加载）；`crates/app/Cargo.toml` 与 `crates/core-manager/Cargo.toml` 的 `windows-sys` 及 Windows build-deps 全部收进 `[target.'cfg(windows)'...]`。
- **验收标准**：`crates/app-service`、`crates/core-api`、`crates/service-ipc` 中 `windows_sys` 与 `unsafe` 出现次数均为 **0**；`crates/app` 中 `windows_sys` 仅存在于 `platform_window/win32.rs`（且有 `#[cfg(windows)]`）。

---

### Wave 3：2-Worker 运行时非阻塞化、核心可靠性与性能止血

#### `WP-09` `app-service` 异步防饥饿、热路径零深拷贝快照与 `UiStateStore` `[P1 · 依赖 WP-06, WP-08]`
- **修改范围**：
  - 新增 `crates/app-service/src/ui_state.rs`
  - [crates/app-service/src/actor.rs](../crates/app-service/src/actor.rs)、[crates/app-service/src/actor_host.rs](../crates/app-service/src/actor_host.rs)、[crates/app-service/src/snapshot.rs](../crates/app-service/src/snapshot.rs)
  - 配合更新 `crates/app` 对 `Arc` 快照字段的只读引用
- **具体规格**：
  1. 引入 `UiStateStore`：启动时加载 `ui-state.json` 并在内存中缓存 `Map<String, Value>`，彻底消除每条命令与每 1s 轮询的同步磁盘读；写盘走 `tokio::task::spawn_blocking` + `tokio::time::sleep` 重试，**彻底删除 Tokio 线程上的 `std::thread::sleep(15ms)`**。
  2. 将同步 SCM RPC（`query_state`/`start_if_stopped`）、Win32 注册表/WinInet 广播（`SysproxyManager`/`AutoLaunchManager`/`DeepLinkRegistrar`）、以及大 YAML 合并全部放入 `tokio::task::spawn_blocking`。
  3. 解除 Actor 主循环长耗时阻塞：将手动订阅下载、节点/策略组测速、`start_stream` 握手与 1s 服务状态轮询迁入可取消后台任务（完成回交主循环校验 `core_generation` / `host_switch`）；`run_loop` 优先响应 `ForceShutdown` 抢占。
  4. **消除 `publish()` 全量深拷贝**：将 `AppSnapshot` 中的重型子结构（`connections`、`rules`、`proxies`、`profiles`）包装为 `Arc<...>`（或直接发布 `Arc<AppSnapshot>`），`update_settings` / `set_custom_core_path` 直接从 `CommandOutcome` 返回 `SettingsSnapshot`。
- **验收标准**：`app-service` 生产代码中 `std::thread::sleep` = 0；现有 78 个单元及集成测试全绿；3,000 连接 + 65k 规则下 `publish()` 基准无整表克隆。

#### `WP-10` `core-manager` 存储一致性、日志/端口非阻塞、链接解析与 Supervisor 修复 `[P1/P2 · 可与 WP-09 并行]`
- **修改范围**：
  - [crates/core-manager/src/logs.rs](../crates/core-manager/src/logs.rs)、[atomic_write.rs](../crates/core-manager/src/atomic_write.rs)、[transaction.rs](../crates/core-manager/src/transaction.rs)、[settings.rs](../crates/core-manager/src/settings.rs)、[profile.rs](../crates/core-manager/src/profile.rs)、[ports.rs](../crates/core-manager/src/ports.rs)
  - [crates/core-manager/src/supervisor.rs](../crates/core-manager/src/supervisor.rs)、[link_parse.rs](../crates/core-manager/src/link_parse.rs)、[subscription.rs](../crates/core-manager/src/subscription.rs)、[metadata.rs](../crates/core-manager/src/metadata.rs)、[paths.rs](../crates/core-manager/src/paths.rs)
  - [crates/core-api/src/realtime.rs](../crates/core-api/src/realtime.rs)、[transport/local.rs](../crates/core-api/src/transport/local.rs)
- **具体规格**：
  1. **日志与磁盘可靠性**：`logs.rs` `RotatingFile` 改持 `BufWriter<File>` + 有界阻塞写任务（不再每行 open/close 阻塞 Tokio），轮转遇 Windows 共享冲突可重试而非永久置 `file_failed`；`atomic_write.rs` 重试条件补充 Windows `ERROR_SHARING_VIOLATION (32)` / `ERROR_LOCK_VIOLATION (33)` 并扩大退避至 ~300ms（Unix 预留父目录 `sync_all`）；`transaction.rs::write_new_immutable` 仅在 `Unsupported`/`CrossesDevices` 时回退非硬链接写入，`prune_unreferenced` 清理孤儿 `.tmp` 并上报错误；`SettingsStore::load` 首启落盘加 `write_lock` 并在 `save` 校验 `core_settings_snapshot().validate()`；抽统一泛型 `BackedJsonStore<T>` 供 `ProfileStore`/`SettingsStore`/`RuntimeStore`/`ServiceStateStore` 复用。
  2. **Supervisor 可靠性**：修复 `handle_unexpected_exit` 自动重启在第 1 次瞬断即被 `mark_crashed` 短路跳过 2..5 次退避的 bug；用顶层 `restart_at: Option<Instant>`（对齐 `service/src/core.rs`）取代嵌套重复命令循环；为热重载端口分配加短暂重试；将 ~20MB Geo 文件复制移至 `spawn_blocking` 并用唯一临时文件名；移除全部 8 处生产库 `unwrap`/`expect`；将 `apply_profile_revision` 合并为单条原子 `ApplyOrStart` 命令。
  3. **分享链接/订阅解析与 `core-api` 边缘**：`subscription.rs` 修复含 `": "` 片段的纯文本分享链接被误判 YAML 报错；`link_parse.rs` 消除原始字节切片 `&line[5..]`、`dedup_name` 保留 `DIRECT`/`REJECT`/`GLOBAL`/`Proxy` 内置名、修复 `trojan`/`vless` 密码含 `:` 被截断及大小写协议判断；`metadata.rs` 清理标题控制字符并限制长度；`realtime.rs` 处理 `Message::Close` 立即重连，`local.rs` 给 `delay_http_timeout` 增加 180s 上限并与 `service.rs` 共享 `MAX_*` 常量，`paths.rs` 直接使用 `std::path::absolute`。
- **验收标准**：`core-manager` 生产库 `unwrap`/`expect` 归零；新增测试覆盖分享链接 `: ` 片段、`#DIRECT` 冲突名、trojan `:` 密码、自动重启多轮退避及 `SettingsStore` 并发首启。

#### `WP-11` `crates/app` 生命周期 Bug、渲染性能瓶颈、主题令牌与中文文案修复 `[P1 · 可与 WP-09/10 并行]`
- **修改范围**：
  - [crates/app/src/main.rs](../crates/app/src/main.rs)、[logging.rs](../crates/app/src/logging.rs)、[tray.rs](../crates/app/src/tray.rs)、[theme.rs](../crates/app/src/theme.rs)、[theme-colors.json](../crates/app/theme-colors.json)
  - [crates/app/src/ui.rs](../crates/app/src/ui.rs)、[p2.rs](../crates/app/src/p2.rs)、[p2_views.rs](../crates/app/src/p2_views.rs)、[tun_views.rs](../crates/app/src/tun_views.rs)
- **具体规格**：
  1. **生命周期与正确性**：
     - `main.rs` 在 `acquire_single_instance()` 后立即拉起单实例管道监听（早于 `AppActor::spawn`），关闭时保证 `shutdown()` 完成后再释放管道与锁；统一 OS `on_window_should_close` 与 `TitleBar::on_close_window` 到单一 `handle_window_close_request`。
     - `logging.rs` 增加 `.max_log_files(14)` 防止日志无限膨胀，且 `try_init()` 失败时返回 `None` 不泄漏写线程；`AppTray::update_state` 增加 `tun_busy: bool` 参数。
     - 修复 `p2_views.rs:194-238` 双重派发 `set_connections_page_visible(false)`；修复 `p2_views.rs:3068-3107` 无界索引 `geodata[0]`/`[1]`；替换 `tun_views.rs:36-61` `25ms` sleep 聚焦 hack 为 `window.on_next_frame` / `cx.defer`。
  2. **渲染热路径止血**：
     - 消除 `tun_views.rs:1337-1341` 每帧 `render()` 中调用 `std::env::current_exe()`（在 `begin_elevation_confirm()` 算一次缓存）。
     - 在 `on_traffic_snapshot` 中无中间 `Vec` 计算一次并缓存 `TrafficStats` 与 `Arc<[(f64, f64)]>`（消除每帧 3 次重复计算与 2 次克隆）。
     - 代理节点列表缓存过滤结果并避免每帧 `ProxyNodeSnapshot` 全量克隆；连接/规则排序前先 `O(N)` 预计算小写键（消除 `O(N log N)` 临时字符串分配）；窗口隐藏到托盘期间暂停 500ms 可见性轮询计时器。
  3. **主题类型安全与中文规范**：
     - 将 `ui.rs:3821` 硬编码 `0x10354d` 移入 `theme-colors.json`（`node_active_hover`，适配 `Daylight` 浅色主题）；清理 3 个死令牌（`hero_badge_start`/`hero_badge_end`/`running_border`）；用 `RgbToken(u32)`/`RgbaToken(u32)` 新类型隔离通道；持久化 `theme_preset`；热重载失败记录警告而非 `.expect()`。
     - 统一中文文案：修正 `"MIHOMO LIVE CONSOLE"`、`"INFO"` 徽章（改 `"提示"`）、移除终端用户文案中的 `"ShellExecuteExW runas"` / `"host_switch"` / `"已通知 actor..."` 内部术语；`format_bytes` 补齐 `"TB"`；将字符串化 `local_busy: BTreeSet<String>`（45 处调用点）替换为强类型 `BusyOp` 枚举。
- **验收标准**：`crates/app` 单测与 UI 集成测试全绿；`Daylight` 主题无硬编码暗色闪烁；`render()` 路径零文件系统/进程系统调用。

---

### Wave 4：Workspace 合理分包与巨型单体模块化拆解（结构与可读性跃升）

> **纪律要求**：本波次所有拆分均为**纯结构重构（行为等价）**，严禁混入未说明的业务逻辑变更；每拆完一个 crate 立刻跑全套验证。

#### `WP-12` 拆分独立 `crates/service-setup` 与 `crates/subscription` + 驱逐 `fake-mihomo` 生产产物 `[P1 · 分包核心]`
- **依赖**：Wave 1–2 完成。
- **具体规格**：
  1. **拆出 `crates/service-setup`（同步轻量特权安装器）**：
     - 将 `ServiceConfigFile` 与 `SERVICE_CONFIG_VERSION` 移至 `crates/service-ipc`（共享 DTO）。
     - 新建成员 crate `crates/service-setup`（package 名 `gpui-proxy-service-setup`），依赖仅含 `gpui-proxy-platform`、`gpui-proxy-service-ipc`、`serde`、`serde_json`、`uuid`、`windows-sys`。内部拆为 `src/{main.rs, cli.rs, manifest.rs, elevate.rs, tx_install.rs, rollback.rs, uninstall.rs, report.rs}`（单文件 ≤400L），迁移 `crates/service/tests/setup_installer.rs`。
     - 同步更新根 `Cargo.toml`、`scripts/package.ps1`（分别编译 `-p gpui-proxy-service` 与 `-p gpui-proxy-service-setup`）与 `AGENTS.md`。
  2. **拆出 `crates/subscription`（独立订阅与 Profile 域 crate）**：
     - 在 `core-manager` 中整理 `config/yaml_bounds.rs`（`ParseLimits`/`ParseError`/`parse_yaml_value_bounded`/`direct_only_template`）与 `storage/hex.rs`（`hex_lower`），并将 `transaction::reconcile_committed_metadata` 与 `supervisor` 对 `ProfileStore`/`ProfileService` 的耦合解耦为回调/输入参数（将 `apply_profile_revision` 组合留在 `app-service`）。
     - 新建成员 crate `crates/subscription`（package `gpui-proxy-subscription`，lib `subscription`），单向依赖 `gpui-proxy-core-manager`（零循环），迁入 `download.rs`、`metadata.rs`、`subscription.rs`（重命名 `normalize.rs`）、`link_parse/{mod,common,ss,trojan,vmess,vless}.rs`、`profile.rs`、`service.rs`、`preview.rs` 及 `crates/core-manager/tests/subscription_http.rs`。
     - `crates/core-manager/Cargo.toml` 摘除 `reqwest`、`base64`、`percent-encoding`；`crates/app-service/Cargo.toml` 引入 `subscription = { package = "gpui-proxy-subscription", path = "../subscription" }`。
  3. **驱逐 `fake-mihomo` 生产产物**：为 `crates/core-manager/src/bin/fake-mihomo.rs` 添加 `required-features = ["test-support"]`（并给依赖它的 2 个集成测试加上相同 `required-features`），保证默认 `cargo build --workspace --release` 不再产出 `fake-mihomo.exe`。
  4. **Cargo 依赖卫生收尾**：`crates/platform/Cargo.toml` 统一用 `serde.workspace = true` / `serde_json.workspace = true`；将 `tempfile`、`tracing-appender`、`tracing-subscriber`、`embed-resource`、`image`、`flate2` 收归 `[workspace.dependencies]`；删除 `core-api/Cargo.toml` 重复的 `tokio` dev-dep；根 `Cargo.toml` 增补 `license = "MIT"`（全 crate 继承 `license.workspace = true`），将 `tray-icon = "0"` 收紧为 `"0.28"`，并将根 `windows-sys` 与 `tokio` 默认 features 收窄至最小公共集、各 crate 按需显式声明。
- **验收标准**：`target/release/` 仅产出 3 个正式二进制（`gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe`）；`cargo tree -p gpui-proxy-service-setup` 中无 `tokio`/`reqwest`/`rustls`/`serde_norway`；`cargo tree -p gpui-proxy-service` 中无 `gpui-proxy-subscription` 与 `base64`；`Cargo.lock` 仅含本地 workspace 边变更，零第三方版本升级，且 `--locked` 全绿。

#### `WP-13` 拆解 `crates/core-api`、`crates/core-manager`、`crates/service`、`crates/platform` 巨型文件 `[P2 · 依赖 WP-12]`
- **目标结构**：
  - `crates/core-api/src/transport/`:
    - `limits.rs`（`local.rs` 与 `service/` 共享上限常量与校验）
    - `service/{mod.rs, connection.rs, reconcile.rs, streams.rs}`（拆解 2,293L `service.rs`）
  - `crates/core-manager/src/`:
    - `runtime/process.rs`（提炼 mihomo 启动 + JobObject + 日志泵 + `/version` 验活 + 端口冲突识别 + 强杀等待，**由 `core-manager` 与 `crates/service/src/core/` 共同复用**）
    - `runtime/supervisor/{mod.rs, actor.rs, hot_apply.rs, spawn.rs, commit.rs}`（拆解 3,230L `supervisor.rs`）
  - `crates/subscription/src/`（已在 `WP-12` 独立拆出）：确认 `link_parse/{mod.rs, common.rs, ss.rs, trojan.rs, vmess.rs, vless.rs}`、`download.rs`、`metadata.rs`、`normalize.rs`、`profile.rs`、`service.rs`、`preview.rs` 各自单文件 ≤550L。
  - `crates/service/src/`:
    - `core/{mod.rs, actor.rs, http_proxy.rs, launch.rs, recovery.rs}`（拆解 1,989L `core.rs`）
    - `pipe/{mod.rs, auth.rs, connection.rs}`（拆解 1,240L `pipe.rs`）
    - `candidate/{mod.rs, defaults.rs, sanitize.rs}`（拆解 935L `candidate.rs`）
  - `crates/platform/src/`:
    - `single_instance/{mod.rs, windows.rs}`（拆解 1,510L `single_instance.rs`）
    - `privilege/path/{mod.rs, validate.rs, pinned.rs}`（拆解 997L `path.rs`）
    - `autolaunch/{mod.rs, windows.rs}`、`deeplink/{mod.rs, windows.rs}`、`sysproxy/{mod.rs, store.rs, windows.rs}`（隐藏 `reg_type: u32`/`ProxyKey` 于 `windows` 子模块内）。
- **验收标准**：上述 crate 无任何 >650L 的生产 `.rs` 文件；全量单测与集成测试零回归。

#### `WP-14` 拆解 `crates/app-service`（`actor.rs` 6,106L + `actor_host.rs` 2,862L）及测试夹具收敛 `[P2 · 可与 WP-13 并行]`
- **目标结构**：
  - `crates/app-service/src/backend/{mod.rs, local.rs, service.rs, platform_bridge.rs}`
  - `crates/app-service/src/actor/{mod.rs, options.rs, handle.rs, queue.rs, lifecycle.rs, core_ops.rs, profiles.rs, scheduler.rs, proxies.rs, connections.rs, settings.rs, sysproxy.rs, platform_ops.rs}`
  - `crates/app-service/src/actor/host/{mod.rs, service_sync.rs, switch.rs, reconcile.rs, shutdown.rs}`
  - `ActorState` 50 个扁平字段收归 5 个内聚子结构（`StorageContext`、`HostRuntime`、`ProxySelectionState`、`PollingAndScheduler`、`PlatformRuntime`）；抽公共宏/辅助函数消除 `AppActorHandle` 46 个方法的重复样板；去重 `ensure_core_backend` vs `build_local_backend`、4 套重复 sysproxy 关闭助手、2 套停机瞬态清理助手；移除 `execute_command` 死分支。
  - **测试收敛**：废止 `tests.rs` / `tests_p2.rs` / `tests_p3.rs` 里程碑命名，重组为 `src/tests/{mod.rs, harness.rs, lifecycle.rs, subscriptions.rs, proxies.rs, streams_and_polling.rs, platform_settings.rs, host_switch.rs, shutdown.rs}`，将 6 套重复 `ProxyBackend` Mock、3 套 `CoreBackend` Mock 和 2 套 HTTP Server 收敛为唯一 `harness.rs`。
- **验收标准**：`app-service` 生产单文件全部 ≤650L；全部 78+ 单测与 3 个集成测试通过。

#### `WP-15` 拆解 `crates/app`（115 字段 `AppView` + 12,126L 四大单体文件）`[P2 · 依赖 WP-11]`
- **目标结构**（彻底淘汰 `p2.rs`/`p2_views.rs`）：
  - `src/{main.rs, bootstrap.rs, logging.rs, tray.rs}`
  - `src/platform_window/{mod.rs, win32.rs}`
  - `src/theme/{mod.rs, presets.rs}`
  - `src/state/{mod.rs, busy.rs, selection.rs, formatting.rs, exit.rs}`（`AppView` 115 字段收归 ~12 个子状态：`ShellState`、`ProxiesState`、`ConnectionsState`、`ProfilesState`、`RulesState`、`LogsState`、`SettingsState`、`TunState`、`DeepLinkModalState`、`LifecycleFlags`、`BusyTracker`）
  - `src/components/{mod.rs, primitives.rs, feedback.rs, controls.rs, table.rs}`（抽离 8+ 次复制的错误框、9 次分段按钮组、开关胶囊、渐变进度条、空态卡、表格外壳，合并 3 份 `core_state_label`）
  - `src/shell/{mod.rs, title_bar.rs, sidebar.rs, header.rs, deep_link_modal.rs}`（顶层统一 `dismiss_top_overlay` 接管 Escape，不再由 `tun_views` 越权管深链弹窗）
  - `src/pages/{mod.rs, proxies/{mod,overview,node_grid}.rs, connections/{mod,model,table,traffic_chart}.rs, profiles/{mod,card,share_links}.rs, rules/{mod,model}.rs, logs/{mod,model,ui_events}.rs, settings/{mod,core_resources}.rs}`
  - `src/tun/{mod.rs, elevation.rs, presentation.rs, overlays.rs, widgets.rs}`
  - `src/test_support.rs`（剥离原混在 `p2.rs` / `tun.rs` 中的 `Memory*Backend` 与 `ScriptedElevationLauncher`，在 `app-service` 补 `AppSnapshot::default()` 避免每个 UI 单测都拉起 Tokio+Actor）。
- **验收标准**：`crates/app` 生产单文件全部 ≤600L，`AppView::new` ≤120L；`cargo test -p gpui-proxy --locked -- --test-threads=1` 全绿。

---

### Wave 5：发布工程化、供应链安全与质量门禁体系（生产级上线达标）

#### `WP-16` 废止旧 PowerShell 安装栈 + 原生 PE 元数据/审计日志补齐 `[P1 · 依赖 WP-02, WP-12]`
- **修改范围**：
  - [crates/app/build.rs](../crates/app/build.rs)、新增 `crates/service/build.rs` 与 `crates/service-setup/build.rs`
  - `crates/service-setup/src/report.rs`
  - 删除 `packaging/service-setup.ps1` 与 `packaging/nsis/gpui-proxy-service-setup.nsi`
  - [packaging/tests/test-packaging.ps1](../packaging/tests/test-packaging.ps1)
- **具体规格**：
  1. 为 `gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe` 全部嵌入一致的 PE `VS_VERSION_INFO`（源自 `CARGO_PKG_VERSION`，统一 `ProductName = "GProxy"`，合法版权声明对齐 MIT）、应用图标及 Windows 清单。
  2. 原生安装器无论是否传 `--result-path`，均默认写入带受保护 ACL 的 `ProgramData\gpui-proxy\service\logs\last-service-setup.json` 审计日志（补齐旧 PS 脚本能力）。
  3. 确认功能完全对等后，**删除**未发版的 `packaging/service-setup.ps1` 与 `packaging/nsis/gpui-proxy-service-setup.nsi`，并将 `test-packaging.ps1` 600 行旧 PS 测试迁移为验证真实原生 `gpui-proxy-service-setup.exe` 契约与产物校验。
- **验收标准**：3 个 release `.exe` 均有正确的文件版本与 `ProductName = GProxy`；`test-packaging.ps1` 全绿且零引用遗留 `service-setup.ps1`。

#### `WP-17` 供应链确定性固定、Authenticode 签名流水线与 NSIS 完善 `[P1 · 可与 WP-16 并行]`
- **修改范围**：
  - 新增 `packaging/core-pins.json`、`scripts/lib/core-utils.ps1`
  - [scripts/fetch-core.ps1](../scripts/fetch-core.ps1)、[scripts/package.ps1](../scripts/package.ps1)、[scripts/dev-watch.ps1](../scripts/dev-watch.ps1)、[packaging/nsis/gpui-proxy.nsi](../packaging/nsis/gpui-proxy.nsi)
- **具体规格**：
  1. 建立唯一声明式固定清单 `packaging/core-pins.json`：同时锁定 `mihomo` 版本+SHA-256、`meta-rules-dat` **不可变 release tag** + 各 Geo 文件 SHA-256（彻底告别 `releases/download/latest` 可变标签）、以及便携 `NSIS` 版本+SHA-256；抽取 `scripts/lib/core-utils.ps1` 消除 `Test-GeoFileFormat` 与路径净化复制，消除 `package.ps1` 正则抓取 `fetch-core.ps1`。
  2. `fetch-core.ps1`：给 `Invoke-RestMethod` 透传 `-Proxy`；内核与 Geo 文件及 provenance JSON 全部改用临时文件 flush + 原子替换；已校验命中的 Geo 文件跳过重复下载。
  3. `package.ps1` 与 `gpui-proxy.nsi`：
     - 校验 `-Version` 与根 `Cargo.toml` 版本一致（除非显式 `-AllowVersionOverride`）；`SHA256SUMS.txt` 纳入 `core-manifest.json`/`service-manifest.json`/`build-info.json`；校验预装 `makensis` 版本 `>= 3.11`。
     - 增加可选 Authenticode 代码签名钩子（`-SignToolPath` / `-SignCertThumbprint` / `-TimestampUrl` + `-RequireSigned`），依次签名 3 个内部 `.exe`、经 NSIS `!uninstfinalize` 签名 `Uninstall.exe`、再签名最终安装包并在 `-VerifyOnly` 验签。
     - 为 NSIS 补充静默开关（`/KEEP_SERVICE`、`/DELETE_DATA`、`/REGISTER_CLASH`、`/AUTOLAUNCH`）避免 `/S` 静默卸载误弹交互 UAC，补充简体中文 + 英文双语 `LangString`；对外展示名称（向导标题、开始菜单/桌面快捷方式、`Add/Remove Programs` `DisplayName`）统一为 **`GProxy`**，但**严格保留内部技术标识符不变**（可执行文件名 `gpui-proxy.exe`、Windows 服务名 `gpui-proxy-service`、命名管道、注册表键 `HKCU\Software\gpui-proxy`、数据目录 `gpui-proxy` 及老快捷方式清理兼容），确保既有用户无缝平滑升级。
  4. `dev-watch.ps1` 停止无提示运行 `cargo install`，改为提示安装命令并复用 `Get-SanitizedBuildPath` 防 Git Bash `link.exe` 污染。
- **验收标准**：`fetch-core.ps1` 与 `package.ps1 -VerifyOnly` 幂等通过；`test-packaging.ps1` 新增版本漂移拒绝、不可变 Geo 校验与静默开关测试。

#### `WP-18` Workspace Lints、CI/CD 质量门禁与工程文档治理 `[P1/P2 · 收官]`
- **修改范围**：
  - 根 [Cargo.toml](../Cargo.toml) + 全部 crate `Cargo.toml`
  - 新增 `rustfmt.toml`、`clippy.toml`、`deny.toml`、`.gitattributes`、`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`README.md`、`LICENSE`、`SECURITY.md`
  - 整理 [design.md](../design.md) 顶部状态索引与归档 [crates/app/VERIFICATION.md](../crates/app/VERIFICATION.md) 至 `docs/archive/`
- **具体规格**：
  1. 在根 `Cargo.toml` 启用 `[workspace.lints.rust]`（`unsafe_op_in_unsafe_fn = "deny"`）与 `[workspace.lints.clippy]`（`undocumented_unsafe_blocks = "deny"`、`await_holding_lock = "deny"`、`dbg_macro = "deny"`、`todo = "deny"`、`unwrap_used = "warn"` — 在非 test 模块逐步收紧至 `"deny"`），所有 crate 开启 `[lints] workspace = true`。
  2. 配置 `.github/workflows/ci.yml`（`windows-latest`，锁定 Rust `1.100.1` + MSVC）：依次跑 `fmt --check`、`check --locked`、`clippy -D warnings`、`test --workspace --locked`、`packaging/tests/test-packaging.ps1`、`cargo deny check`（按 MIT 兼容许可证列表审计并记录已知传递重复项）。
  3. 补齐 `.gitattributes`（`.rs`/`.toml`/`.md` 强制 LF，`.ps1`/`.nsi` 强制 CRLF）、`README.md`（统一以 `GProxy` 命名）、标准 MIT `LICENSE`、`SECURITY.md`；在 `design.md` 顶部标注各章节现行有效 vs 已演进状态。
- **验收标准**：CI workflow 语法校验通过；全仓在严苛 `[workspace.lints]` 下零 warning 通过编译与测试。

---

## 五、Kimi Code 派单节奏与 Leader 验收矩阵

| 波次 | 包含工单 | 并行策略 | 预计影响面 | Leader 验收放行硬指标 |
| --- | --- | --- | --- | --- |
| **Wave 0** | `WP-01`, `WP-02` | 二者可并行 | 小（<10 文件） | `clippy -D warnings` 恢复全绿；3 个打包 P0 有隔离回归测试 |
| **Wave 1** | `WP-03`, `WP-04`, `WP-05`, `WP-06` | `WP-03`/`WP-04`/`WP-06` 并行，`WP-05` 接 `WP-03` | 中（核心安全与并发） | 全部安全回归测试覆盖；Release 零 fault-hooks；大配置 TUN 往返通过 |
| **Wave 2** | `WP-07` → `WP-08` | 严格串行 | 中（平台抽象收口） | `undocumented_unsafe_blocks` 零告警；业务 crate `windows_sys` 归零 |
| **Wave 3** | `WP-09`, `WP-10`, `WP-11` | 三者可按 crate 并行 | 中（异步与 UI 热路径） | 生产代码 `std::thread::sleep` / 库 `unwrap` 归零；UI 渲染零盘/进程 syscall |
| **Wave 4** | `WP-12` → `WP-13`, `WP-14`, `WP-15` | `WP-12` 先行，其余三者可并行 | 大（纯结构拆解） | 无 >650L 生产 `.rs`；`service-setup` 脱离异步网络栈；`service` 脱离订阅域；行为 100% 等价 |
| **Wave 5** | `WP-16`, `WP-17`, `WP-18` | `WP-16`/`WP-17` 并行，`WP-18` 收官 | 中（发布与门禁） | 单一原生安装栈；不可变 Geo 固定；CI + Workspace Lints + MIT 全绿 |

### Leader 每次验收 Kimi Code 提交时的必查 5 项

1. **Diff 纪律**：是否严格限定在当前工单范围？`Cargo.lock` 是否有任何非授权的第三方 crate 变动？
2. **红线回归**：新增代码是否引入 `unsafe` 无 `// SAFETY:`、生产 `.unwrap()`、Tokio 同步阻塞、`let _ =` 静默吞错、或裸路径操作？
3. **测试实证**：每个 P0/P1 修复是否附带了“修前必败、修后必过”的定向回归测试（且未运行 `--ignored` 污染宿主机）？
4. **文档与边界同步**：是否同步清理了废弃副本（禁止“新旧并存”）？
5. **命令全绿**：`fmt` + `check` + `clippy -D warnings` + `test --workspace --locked`（含涉及打包时的 `test-packaging.ps1`）全部实测通过。

---

## 六、已拍板确认的 4 项架构与交付决策（已锁定生效）

| 决策项 | 已确认结论 | 执行落地锚点 |
| --- | --- | --- |
| **1. `Cargo.lock` 治理** | **允许仅更新 workspace 内部依赖边**，严禁新增或升级第三方依赖 | `WP-07`（`platform` 复用已有 `sha2`）、`WP-12`（拆 `service-setup` 与 `subscription`）后均须校验 `Cargo.lock` 第三方零漂移且 `--locked` 全绿 |
| **2. 分包边界** | **同时独立拆出 `crates/service-setup` 与 `crates/subscription`**（共 9 个 workspace crate，严格无环 DAG） | `WP-12` 落地：`service` 彻底脱离订阅/分享链接与 `base64`；`service-setup` 彻底脱离 `tokio`/`reqwest`/`rustls`/`serde_norway`；`core-manager` 摘除 `reqwest`/`base64`/`percent-encoding` |
| **3. 对外品牌名** | 统一为 **`GProxy`** | `WP-16`/`WP-17`/`WP-18` 落地：UI 窗口/托盘提示、PE `ProductName`、NSIS 向导/快捷方式/`DisplayName`、README 统一为 `GProxy`；内部技术 ID（服务名、管道名、数据目录、注册表安装键、exe 文件名）保持 `gpui-proxy*` 不变以确保零破坏升级 |
| **4. 开源协议** | **MIT License** | `WP-12`（根 `Cargo.toml` `license = "MIT"` 全 crate 继承）+ `WP-18`（根目录 `LICENSE` 与 `deny.toml` MIT 兼容策略） |
