# AGENTS.md

Windows 10/11 (`x86_64-pc-windows-msvc`) 原生代理客户端 `gpui-proxy`：Rust 2024 + `gpui-kit = "=1.1.0"`（内部绑定 `gpui = "=0.3.0"`）+ mihomo sidecar（v1.19.35）。

## 1. 环境与工具链约束

- 工具链固定为 `1.100.1`（见 `rust-toolchain.toml`）；锁定 `Cargo.lock`，除非明确要求，不升级 `gpui-kit`/`gpui` 或新增依赖，检查与测试默认加 `--locked`。
- **必须在 PowerShell / CMD 中执行 `cargo`**，不要在 Git Bash 中直接编译（避免 GNU `link.exe` 覆盖 MSVC `link.exe`）。
- 保留根 `Cargo.toml` 中 `[profile.dev.package.gpui*]` 的 `opt-level = 3` 与默认 `panic = "unwind"`。
- **Workspace Lint 策略**：根 `Cargo.toml` 的 `[workspace.lints.rust]` 固定 `unsafe_op_in_unsafe_fn = "deny"`，`[workspace.lints.clippy]` 固定 `undocumented_unsafe_blocks` / `await_holding_lock` / `dbg_macro` / `todo` 为 `"deny"`、`unwrap_used` 为 `"warn"`；全部 9 个 crate 均配置 `[lints] workspace = true`。`clippy.toml` 开启 `allow-unwrap-in-tests = true` 并设 `msrv = "1.100"`；`rustfmt.toml` 设 `edition`/`style_edition = "2024"` 与 `newline_style = "Auto"`（兼容 Windows CRLF 工作区与 CI LF checkout）。新增或修改 `unsafe` 块必须有精确 `// SAFETY:` 说明；生产代码不得新增 `.unwrap()`。仅在包含普通 fixture 辅助 fn 的集成测试目标 crate 根与 `test-support` 测试桩 `fake-mihomo.rs` 内允许窄范围 `#![allow(clippy::unwrap_used)]`（覆盖 `#[test]` 函数之外的测试辅助代码）；生产 lib/发布 bin 无 `allow`，命令行严禁全局 `-A clippy::unwrap_used`。
- **依赖与许可证策略**：`deny.toml` 定义 MIT 兼容 SPDX 白名单（含生态必需的 `MPL-2.0`、`Apache-2.0 WITH LLVM-exception`、`NCSA`、`CDLA-Permissive-2.0` 等）及 `Cargo.lock` 已记录的传递重复版本 `bans.skip`（`multiple-versions = "warn"` 监控新重复），并拒绝未知 registry/git 来源。严禁为通过 lint 或安全策略而升级第三方依赖或改动 `Cargo.lock` 第三方版本。

## 2. Workspace 模块边界

| 目录 | Package / Lib | 职责与边界 |
| --- | --- | --- |
| `crates/app` | `gpui-proxy` | GPUI 桌面 UI、托盘、主题（`theme-colors.json`）、单实例入口（`--exit`/`--show-window`）；**只通过 `AppActor` 交互，不直接持内核句柄或 secret** |
| `crates/app-service` | `gpui-proxy-app-service` | 2-worker tokio runtime、唯一 `AppActor`（串行变更共享状态）、有界通道、Local ↔ Service 宿主切换、实时流；组合 `subscription` 工作流并向 `core-manager` 注入 profile 元数据对账回调 |
| `crates/core-api` | `gpui-proxy-core-api`（lib `core_api`） | mihomo REST/WS 客户端与 `LocalTransport` / `ServiceTransport`；自有直连 loopback HTTP/1.1（`http1`，无系统代理、不跟随重定向、chunked/Content-Length 上限与超时）和 RFC 6455 WebSocket（`ws_client`，纯 Rust SHA-1/base64 编码握手，校验 `Upgrade` 与 `Connection: Upgrade` token、拒绝 server masked 帧）传输，普通依赖不含 `reqwest`/`tokio-tungstenite`（仅 dev-dependencies 用于测试 mock server） |
| `crates/core-manager` | `gpui-proxy-core-manager`（lib `core_manager`） | YAML Merge、候选配置事务、`settings`/`state` 存储与原子写盘、普通模式 Supervisor + Win32 Job Object、`geo` 模块（Geo 格式/SHA-256 校验、内嵌 pin 基线只读核对、同目录原子 bundle 提交/回滚与 provenance 侧车，纯存储无网络）；仅保留 config/storage/runtime，不依赖 `reqwest`/`base64`/`percent-encoding` 或 `ProfileStore`/`ProfileService`（`reconcile_committed_metadata*` 经回调对账） |
| `crates/subscription` | `gpui-proxy-subscription`（lib `subscription`） | 订阅下载与 SSRF 防护、`metadata`、分享链接解析（`link_parse/{mod,common,ss,trojan,vmess,vless}`）、归一化（`normalize`）、预览（`preview`）、`profile`/`ProfileStore`、`service`/`ProfileService`、`geo_update`（不可变 commit/asset digest Geo 下载，复用受限 SSRF/代理下载器）；单向依赖 `core-manager` 的 `yaml_bounds`/`atomic_write`/`paths`/`BackedJsonStore`/`geo`/`事务对账` |
| `crates/platform` | `gpui-proxy-platform` | Windows 平台层（系统代理安全备份/恢复、自启、`clash://` 深链、单实例管道、提权/ACL/SCM）；tokio named-pipe 适配由默认开启的 `async-pipe` feature 控制，关闭后无 tokio 依赖 |
| `crates/service` | `gpui-proxy-service`（lib `service_host`） | P3 SYSTEM 服务（`gpui-proxy-service.exe`），托管受保护目录与 TUN 内核（不再内嵌安装器模块或二进制；普通依赖无 `reqwest`/`base64`/`subscription`，`reqwest` 仅 dev-dep 用于测试）；`build.rs` 无新增 build-dep，调用 SDK `rc.exe` 嵌入 PE `VS_VERSION_INFO`、图标与 `asInvoker` 清单 |
| `crates/service-setup` | `gpui-proxy-service-setup`（lib `service_setup`） | 同步轻量原生提权安装器（`gpui-proxy-service-setup.exe`）；对 `platform`/`service-ipc` 使用 `default-features = false`，普通依赖仅限 `platform`/`service-ipc`/`serde`/`serde_json`/`uuid`/`windows-sys`，完整 normal+build 树无 `tokio`/`reqwest`/`rustls`/`serde_norway`；`tx_install`/`context`/`install_stages`/`verify`/`support`/`scm_ops` 等模块均保持 ~400 行以内；`report.rs` 为提权执行报告默认写受保护审计日志 `last-service-setup.json` |
| `crates/service-ipc` | `gpui-proxy-service-ipc`（lib `service_ipc`） | UI ↔ Service 长度前缀 JSON 帧协议、幂等、严格反序列化与脱敏；共享 `ServiceConfigFile` DTO 与 `SERVICE_CONFIG_VERSION`；tokio 异步帧 I/O 由默认开启的 `async-io` feature 控制 |
| `scripts/` `packaging/` | PowerShell / NSIS | 唯一固定清单 `packaging/core-pins.json`（mihomo 版本/zip/exe SHA-256、meta-rules-dat `release` 分支不可变 commit `releaseTag`/commit 固定 URL 与各 Geo SHA-256+size、便携 NSIS 版本+zip SHA-256）；共享库 `scripts/lib/core-utils.ps1`（Geo 格式/不可变 pin/来源 provenance 校验、`Get-SanitizedBuildPath`、同目录临时文件 flush+原子替换）；内核下载 `fetch-core.ps1`（`-Proxy` 透传 `Invoke-WebRequest`/`Invoke-RestMethod`、跳过已校验 Geo、禁止 `latest`/在线 `.sha256sum`）；NSIS 打包 `package.ps1`（`-Version` 对齐根 `Cargo.toml` 除非显式 `-AllowVersionOverride`、makensis `>= 3.11`、可选 `SignToolPath`/`SignCertThumbprint`/`TimestampUrl`/`RequireSigned` 依次签 3 个内部 exe → `!uninstfinalize` Uninstall → 最终安装包并在 `-VerifyOnly` 验签、`SHA256SUMS.txt` 含 core/service/build-info 三个清单）；NSIS 静默开关 `/KEEP_SERVICE` `/DELETE_DATA` `/REGISTER_CLASH` `/AUTOLAUNCH`（`/S` 静默卸载默认保留服务、绝不弹 UAC），简体中文+英文 LangString，对外品牌 `GProxy` 而内部 exe/服务名/管道/注册表 `Software\gpui-proxy`/数据目录标识不变并清理旧快捷方式；`dev-watch.ps1` 不自动 `cargo install`、复用 `Get-SanitizedBuildPath` 并默认开启 `GPUI_PROXY_SANDBOX=1` 沙箱开发模式；隔离测试 `packaging/tests/test-packaging.ps1` |

## 3. 架构与安全红线

- **线程与状态**：UI 线程绝不执行阻塞 I/O、网络或同步 UAC；共享状态变更全部经 `AppActor` 串行提交。
- **有界与代次隔离**：channel、日志缓冲、连接快照必须有界；异步结果与内核事件必须校验 `core_generation`（节点切换校验 `selection_seq`），丢弃过期消息。
- **控制面与网络**：`external-controller` 仅绑 `127.0.0.1:<port>`；`core-api`/`service` 的 loopback 控制面使用直连 TCP（无代理、不跟随 3xx、Bearer 认证、上限与超时保护，完整树无 `base64`），订阅下载 `subscription` 的 `reqwest` 固定 `.no_proxy()` 并保留大小/深度上限与 SSRF 防护。
- **特权与服务边界**：服务模式内核 secret 绝不下发 UI；SYSTEM 服务仅从管理员受保护目录运行，拒绝用户可写路径/任意路径与重解析点（ReparsePoint），不操作用户 HKCU。
- **单一原生服务安装栈**：旧 `packaging/service-setup.ps1` 与 `packaging/nsis/gpui-proxy-service-setup.nsi` 已废止删除，不再新增或恢复 PS 安装脚本栈；`gpui-proxy.nsi` 通过保留的 `packaging/service-uninstall.ps1`（含 OTS `--authorized-user-sid` 与 `RunAs` 启动）调用原生 `gpui-proxy-service-setup.exe`，UI 亦直接调原生安装器并校验 SCM 回读状态。原生安装器进入提权执行流程后的安装/修复/升级/卸载报告无论是否传 `--result-path` 均默认经 `emit_report_dispatch` 向 `ProgramData\gpui-proxy\service\logs\last-service-setup.json` 写脱敏审计记录（pinned 目录链校验、临时文件 flush + 原子替换、运行时 DACL 仅 SYSTEM/Administrators；测试须用隔离 `ServicePaths` 根目录与 mock 后端，绝不写真实 ProgramData/SCM），而 `EXIT_NOT_ELEVATED`(70) 等尚未建立安装上下文的早期拒绝仅走纯 result-path/stdout 的 `emit_report`（`audit_context = None` 且审计闭包不可达，绝不触碰生产审计目录或 ACL）；`--result-path` 与 stdout `SERVICE_SETUP_RESULT` 契约保持不变。
- **原生 PE 元数据一致性**：`gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe` 均嵌入源自 `CARGO_PKG_VERSION` 的 `VS_VERSION_INFO`（`ProductName = "GProxy"`、MIT 版权）、应用图标与 `asInvoker` Windows 清单；`gpui-proxy.exe` 的清单由 GPUI `windows-manifest` 提供（宿主 `build.rs` 不可重复嵌入 RT_MANIFEST id 1，否则触发 CVT1100），后两者由纯 `std` 的 `build.rs` 定位 SDK `rc.exe` 嵌入，均不新增 build 依赖或改动 `Cargo.lock`。
- **互斥与状态诚实**：TUN 与系统代理严格互斥；TUN 开关仅在 `host_switch` 达到 `Committed` 后才显示激活；`ShellExecuteW("runas")` 成功仅表示拉起进程，绝不视为安装完成，须以服务状态回读为准。
- **Geo 手动更新安全边界**：`packaging/core-pins.json` 保持离线可复现基线且嵌入 `core-manager::geo` 只读核对，运行期手动更新绝不改写源 pin 文件，绝不请求 `/releases/latest` 重定向端点、带 `latest` 段的下载 URL 或在线 `.sha256sum` 文件。运行期来源链（`subscription::geo_update`）固定从 GitHub API `branches/release` 读取 40 hex 不可变 commit SHA，从 `releases?per_page=10` 选取非草稿/非预发布且带 `sha256:` digest、`size` 与不可变 asset id 的资产，再从 `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/<commit>/<leaf>` 拉取 `geoip.metadb`/`geosite.dat`/`country.mmdb` 三个固定 leaf，核验 SHA-256+size+格式（MMDB 尾部 `MaxMind.com` 标记或 protobuf `0x0A` varint、≥4096B、单文件 ≤64MiB）。下载复用 `SubscriptionDownloader` 的 DNS pin/SSRF/超时/身份编码限制与 `http://127.0.0.1:<mixed_port>` 代理，额外强制 host 白名单（`api.github.com`/`raw.githubusercontent.com`）、HTTPS（含重定向目标）与 URL 可变段拒绝；`Proxy` 仅经本地代理绝不静默回退直连，`Auto` 仅在网络/超时/429/5xx 失败时整轮回退代理，绝不对 hash/格式/SSRF/重定向失败回退。运行期 `geo-provenance.json` 只写应用/服务数据目录（不进仓库），磁盘文件哈希与侧车不符时按未验证来源处理。Local 更新（`core-manager::geo` + `CoreSupervisor::apply_geo_bundle` + `CoreBackend::apply_geo_bundle`）由单个 `ActorCommand::ApplyGeoBundle` 在 supervisor actor 邮箱循环内原子串行执行（与全部 `Start`/`Apply`/`Restart`/`Recover`/`Stop`/`Shutdown` 命令共用 `cmd_rx` 排他，handler 内等待期间绝不处理其他命令；Geo 之后入队的用户 `Stop` 按 FIFO 在 Geo 完成后执行不被覆盖，获排他后的前置 `expected_core_generation`/状态不符则以 `Precondition` 中止且不改文件/不动内核）：前置条件与校验通过后先停核静默，在 supervisor 自身 `paths.core_data_dir()` 同目录 temp+fsync+rename 提交全量 3 文件与 provenance，全量提交且未取消后才用独立新 token 重启已提交 LKG（不构造 `CandidateInput`、不走 `LocalEmergencyBootstrap` 绕过，验证 Running 后清理 pending recovery 状态；AppActor 对 `apply_outcome_unknown` 准入拒绝，且 `geo_update.in_flight` 单飞标记只在全部 Local/Service 准入可失败检查与参数准备完成后才写入，所有拒绝路径均不留残留 in-flight 状态），内核原本未运行则不重启且如实回报，同版本 no-op 不重启。**结构化回滚/恢复真值（Local 与 Service 共享 `core-manager::geo`）**：失败统一返回 `GeoBundleFailure { stage, rollback: BundleRollbackOutcome, recovery: CoreRecoveryOutcome }`；`RestoredVerified` 仅在 `verify_snapshot_restored` 逐字节比对全部 3 文件+provenance 与旧快照一致时成立，`RestoreFailed` 携带剩余不一致项数，回滚前可通过 `GeoCommitHooks::before_rollback` 注入失败，恢复重启仅在返回成功且验证 `Running` 后记 `RestartVerified`。用户/IPC 文案只由 `GeoBundleFailure::user_message()` 纯模板从枚举生成（有界、不含路径/URL，再经脱敏），绝不解析 Display 字符串，绝不把回滚失败或恢复失败谎报为已恢复。Service 更新：SYSTEM 服务**绝不下载**（普通+构建树保持无 `reqwest`/`base64`/`subscription`）；app-service 把已验证文件经 `atomic_write_bytes` 写入 `<AppPaths.root>/geo-update-staging/<operation_id simple hex>/` 用户暂存目录，通过 `apply_geo_update` 严格 IPC（幂等 `operation_id`/`op_seq`、对称 `expected_core_generation`、固定顺序 leaf allowlist、`staging_dir` 驱动器绝对路径且末两段必须为 `geo-update-staging/<operation_id hex>`、64 KiB 普通帧上限、`Debug` 不输出完整用户路径）交由服务；服务在 `config_lock` 生命周期锁内校验路径/目录句柄无重解析点，用 `open_pinned_file`（`FILE_FLAG_OPEN_REPARSE_POINT`）与 pinned 目录句柄再次复核 size/SHA-256/格式并**仅使用已复核句柄字节**，在保护 `core_home_dir` 内先停核、同目录 flush + `service_runtime_dacl_sddl` 保护 ACL（临时文件 rename 前应用）后原子替换与回滚，仅全量提交后重启并如实回报 `updated`/`reloaded`/`core_running`/新 `core_generation`；`get_geo_status` 只读查询让无受保护目录读权限的 UI 获取真实文件/来源状态，UI 侧 IPC 后仅清理自身固定 leaf 暂存目录。所有 Geo 测试使用 loopback mock 服务器与隔离临时目录，禁止 `--ignored`、真实联网更新、真实 ProgramData/SCM/UAC 写入。
- **配置与原子落盘**：YAML 统一使用 `serde_norway`（非 `serde_yaml`）；落盘必须同目录临时文件 flush 后原子替换；候选配置验证失败不得破坏当前 active 版本。
- **敏感信息脱敏**：日志、错误文案、`Debug` 输出及 UI 预览严禁泄露 `Authorization`、secret、节点密码/UUID 或订阅 URL 的 query/凭据路径。
- **配置备份隐私与事务边界**：备份使用 `core-manager::backup` schema v1（`format = "gpui-proxy-backup"`、≤2 MiB、严格 JSON 拒绝未知字段），偏好仅允许显式 `BackupPreferences` 白名单字段（绝不导出 `controller_secret`、系统代理/TUN 运行开关、`auto_launch`、`custom_core_path`、订阅 URL 或运行时状态；导入时保留本机 secret 与非备份运行时字段及本地未知 `extra`）；覆写模板仅按本机 `profile_id` 关联已有订阅，模板敏感键统一复用 `merge::redact` 的 `sensitive_key` 谓词（lowercase + `_`→`-` 分隔符归一化，含 `auth`/`auth-str`/`pwd`/`refresh-token`/`passphrase` 等全部别名）并拒绝 provider `url`/`urls` 与任意 ASCII 大小写 scheme 的 URI authority userinfo，导出与导入均拒绝。仅接受常规 `Prefix::Disk` 本机盘符绝对路径（如 `C:\...`）；在任何文件系统/网络 I/O 之前由核心 `validate_local_backup_path_shape`（与 UI 共用同一校验）纯词法拒绝 `Prefix::UNC`（含 `//server/share` 双分隔符形式）、`Prefix::VerbatimUNC`、全部其他非 Disk verbatim 前缀（`\\?\C:\` 同样拒绝）及 `DeviceNS`/`\\.\` 路径。导出必须仅调用 `write_new_immutable` 原子 no-clobber 落盘（备份层绝不自加 `create_new` 直接写目标的回退，保留共享 fail-closed 语义）；导入仅读本机普通非符号链接文件、绝不联网，先全量校验偏好/规范快捷键/YAML 大小深度节点及有效候选（`generate_semantic_candidate_with_layers` 内含 `apply_merge_layer` + `validate_static_config`）再写入，写入采用 M66 条件合并（sha256/`ExpectedAbsent`）+ `SettingsStore::save_conditional`（sha 前置检查与 `.bak` 备份）及 sha 核对回滚：候选 `Rejected` 恢复原设置与覆写，`Committed`/`Uncertain` 保留已落盘文件并明确返回未回滚错误，跳过模板/快捷键冲突警告绝不显示为完全成功。默认缺失订阅策略为 `Reject`（仅显式 `SkipMissing` 可跳过）；错误文案与日志不含原始路径或 OS 错误串，UI 走 GPUI 异步原生文件对话框并以操作代次与表单 edit-seq 防陈旧/覆盖未保存输入。
- **全局快捷键平台边界**：系统热键 OS 实现唯一收敛在 `platform::hotkey`（`HotkeyChord` 规范解析、`HotkeyApi`、`HotkeyRegistry`、`GlobalHotkeyRuntime` 与 `WindowsGlobalHotkeyRuntime` 专用线程 `GetMessageW` 消息循环，同线程 `RegisterHotKey`（含 `MOD_NOREPEAT`）/`UnregisterHotKey` 与 `WM_HOTKEY` 映射，`unsafe` 均带精确 `// SAFETY:`），`app-service` 严禁出现 `windows-sys`。`GlobalHotkeys` 持久化规范字符串、默认禁用且为空时不写入 `settings.json` 以保持旧 JSON 结构；加载/保存校验修饰键/VK/重复/保留组合，`SetGlobalHotkeys` 先校验与保存后注册，健康且未变更配置不重复注册。热键事件带注册代次经有界通道进入正常 AppActor Envelope 队列，映射现有 `ToggleSystemProxy` 与 `CycleProxyMode`（规则→全局→直连）命令并丢弃陈旧代次、禁用动作或重复挂起触发，终态退出前统一注销并关闭工作线程；UI 中文状态必须如实区分未启用/已注册/冲突/失败。所有快捷键测试仅使用 mock `GlobalHotkeyRuntime`/`HotkeyApi`，严禁真实 `RegisterHotKey` 或修改真实宿主偏好。
- **跨平台隔离（预留 macOS）**：当前仅构建与交付 Windows，不提前实现 macOS/Linux 逻辑；但系统代理、自启、深链、提权、服务/IPC 等平台实现必须收敛在 `crates/platform`、`crates/service`、`crates/service-setup` 或独立平台边界模块（如 `core-manager/src/job.rs`、`app/src/window.rs`）内并通过 trait 抽象，禁止将 `windows-sys`、注册表/SCM 细节或反斜杠路径硬编码扩散到 `app-service`、`core-api`、`service-ipc` 及业务/UI 公共逻辑。
- **元数据对账解耦**：`core-manager` 的 `reconcile_committed_metadata*` 与 `SupervisorOptions::reconcile_profile` 只接受回调；`app-service` 使用 `subscription` 的 `ProfileStore` 闭包注入 Local 宿主对账。`fake-mihomo` 及依赖它的集成/单元测试由 `core-manager` 的 `test-support` feature 门控，默认 Release 只构建 `gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe` 三个可执行文件。
- **UI 约定**：界面文案与无障碍标签（`accessibility_label`）使用中文；配色调整优先改 `crates/app/theme-colors.json`。

## 4. 常用验证命令与宿主机保护

以下命令均在 PowerShell 中执行，且执行前清除内核路径环境变量（`Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue`），禁止加 `--ignored`：

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo check --workspace --release --locked
# 全目标严格 Clippy（unwrap_used 经 -D warnings 强制零告警；测试豁免仅限测试目标 crate 根，禁止命令行全局 -A）：
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --features gpui-proxy-core-manager/test-support --locked -- -D warnings
cargo test --workspace --locked
# 运行由 fake-mihomo 驱动的 Supervisor/恢复回归测试：
cargo test -p gpui-proxy-core-manager --features test-support --locked
# Geo 安全手动更新（纯本地 bundle 事务/回滚、loopback GitHub/代理 mock 下载、服务端 staging 复核/IPC 隔离、AppActor 与 UI reducer）单跑：
cargo test -p gpui-proxy-core-manager --test geo_bundle --locked
cargo test -p gpui-proxy-subscription --test geo_update_download --locked
cargo test -p gpui-proxy-service --test geo_update --locked
# 完整 normal+build 依赖树核对（禁止以 --depth 1 代替）：
cargo tree -p gpui-proxy-service-setup -e normal,build --locked
cargo tree -p gpui-proxy-service -e normal,build --locked
# 完整树反向查询（无匹配包时 Cargo 报 nothing to print 或 did not match，均无 tokio/base64 节点）：
cargo tree -p gpui-proxy-service-setup -e normal,build --target all --locked -i tokio
cargo tree -p gpui-proxy-service -e normal,build --target all --locked -i base64@0.22.1
cargo tree -p gpui-proxy-service -e normal,build --target all --locked -i base64@0.23.1
$setupTree = cargo tree -p gpui-proxy-service-setup -e normal,build --locked | Out-String
$svcTree = cargo tree -p gpui-proxy-service -e normal,build --locked | Out-String
if ($setupTree -match 'tokio|reqwest|rustls|serde_norway') { throw 'service-setup full tree leaked' }
if ($svcTree -match 'base64|subscription') { throw 'service full tree leaked' }
# 默认 Release 产物核对（必须恰好 3 个 exe）：
cargo build --release --locked
Get-ChildItem target\release -Filter *.exe -File
# crates/app 并发测试偶发竞争时：
cargo test -p gpui-proxy --locked -- --test-threads=1
# 打包脚本隔离测试（仅写临时目录，可在无签名证书/无宿主安装条件下编译 NSIS 与测试假签名钩子；
# 默认命令无需本机安装 NSIS：未找到 >= 3.11 的 makensis 时会按 packaging/core-pins.json 固定版本与 zip SHA-256
# 自动下载校验便携 NSIS 3.11 并解压到每次运行的隔离临时目录，绝不写入宿主安装或静默跳过编译检查；
# 也可选传 -MakensisPath 指向已预校验（>= 3.11 且文件存在）的 makensis.exe，无效显式路径会直接报错而非回退）：
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1
# 可选显式 makensis 示例：powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1 -MakensisPath <便携 makensis.exe 路径>
# 内核与 Geo 资源按 packaging/core-pins.json 固定版本与 SHA-256 拉取（不进 git）：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-core.ps1
# 已有离线安装产物时执行发布级元数据/哈希校验（-RequireSigned 额外强制 Authenticode 有效签名）：
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 -VerifyOnly -InstallerPath <installer.exe>
# 本机手动审计（仅在本机已自行安装 cargo-deny 时可用；本机默认未安装，不在本地验证中自动安装）：
cargo deny check licenses bans sources
```

- **CI 与 Release 工作流**：`.github/workflows/ci.yml` 在 `windows-latest` 固定 Rust `1.100.1-x86_64-pc-windows-msvc` 运行 `quality` 门禁（fmt、两条全目标严格 Clippy（含类型检查，不再单独重复 `cargo check`）、依赖树边界、workspace 测试前归一化 `TEMP`/`TMP` 长路径并执行 workspace 测试、`test-support` 回归、`test-packaging.ps1`，以及固定版本 `cargo-deny 0.22.3` 缓存命中或 `cargo install --locked --version 0.22.3 cargo-deny --force` 后**无条件**执行 `cargo deny check licenses bans sources`）；同分支 CI 并发组 `cancel-in-progress: true`，`target` 构建缓存采用滚动 key 并 `save-always: true`（失败运行也保存缓存）；推送到 `main` 只跑 `quality`，仅手动 `workflow_dispatch` 且 `inputs.package=true`（默认 `false`）时在 `quality` 通过后触发 `package` job，调用本地复合 Action `.github/actions/build-and-package`（复用 `.github/actions/setup-nsis` 解析校验 `>= 3.11` 的便携/系统 `makensis.exe`）完成 Release 编译、NSIS 打包、3 exe 产物核对、`package.ps1 -VerifyOnly`、6 产物 `SHA256SUMS.txt` 与 PE `ProductName = GProxy` 校验并上传 Actions Artifacts（保留 14 天）；PR 仅运行 `quality`。`.github/workflows/release.yml` 按 tag `v*` 或手动触发同样调用 `.github/actions/build-and-package` 构建与验证 Release（tag 去掉 `v` 后允许 `Cargo.toml` 版本加 `-预发布后缀`，如 `v0.1.0-rc.1`，此时复合 Action 显式向 `package.ps1` 传 `-AllowVersionOverride`；默认不签名，仅手动 `inputs.sign=true` 且配置 `SIGN_CERT_THUMBPRINT` 等 secrets 时启用 `-RequireSigned`），上传 Artifacts（保留 30 天）并在 tag 推送时注入 `GH_TOKEN` 自动发布 GitHub Release（含 `-` 预发布 tag 自动标记 `--prerelease`）。外部 GitHub Actions 全部按上游完整 commit SHA 固定（`actions/checkout` v4.4.0、`actions/cache` v4.3.0、`actions/upload-artifact` v4.6.2）。`.gitattributes` 强制 `.rs`/`.toml`/`.md`/`.yml` LF、`.ps1`/`.nsi` CRLF。

- **宿主机保护**：未经用户明确许可，禁止运行会修改真实宿主机环境的 `--ignored` 测试（如 `live_registry`、`live_sysproxy` 会写真实 HKCU 注册表和系统代理），禁止执行真实安装/卸载器。
- **运行隔离现状**：未开启沙箱时 `GPUI_PROXY_HOME` 仅切换数据根目录，生产/非沙箱 debug 二进制仍持有固定真实单实例互斥体（`gpui-proxy-<SID>`）并使用真实平台后端（Release 忽略 `GPUI_PROXY_PIPE_NAME`/`GPUI_PROXY_SERVICE_PIPE`/`GPUI_PROXY_SERVICE_INSTALLER` 等环境覆盖）。**debug 可执行二进制默认开启沙箱开发模式**（直接 `cargo run -p gpui-proxy` 即与安装版并行隔离，无需脚本或手动设环境变量；`app::sandbox_mode_enabled()`：仅 `debug_assertions` 且非 `#[cfg(test)]` 单元测试时默认 true，`GPUI_PROXY_SANDBOX=0`/`false`/`off` 显式退出沙箱回到真实后端与生产单实例，`GPUI_PROXY_SANDBOX=1` 显式开启，Release 恒 false，单元测试默认 false）：单实例互斥体与 UI 命令管道统一使用 `sandbox` 命名空间（`acquire_single_instance_named`/`instance_pipe_name_for_namespace` 收敛在 `platform`），数据根目录默认 `<workspace>/target/dev-home`（`GPUI_PROXY_HOME` 可覆盖）；`bootstrap.rs` 在沙箱下为 Actor 注入 `platform::sandbox` 内存系统代理/自启/深链后端、`SandboxHotkeyRuntime`（不调用 `RegisterHotKey`，如实返回 `Failed` + 沙箱未注册文案）与 `SandboxServiceManager`（查询返回未安装，变更返回 `NotInstalled`），并设 `service_installed_override = Some(false)` 使服务 reconcile/UWP 查询不触达真实 SCM/服务管道；`app` 侧同时提前拦截并禁用 `WindowsElevationLauncher` 真实 UAC 提权，UI 顶部显示沙箱说明，热键/自启/协议/系统代理文案不得谎报为真实生效。`app-service` 单元测试（`cfg(test)`）在未显式指定 `service_installed_override`、`service_client`、`service_transport_options` 时默认 `service_installed_override = Some(false)` 与宿主机真实服务隔离。未设 `GPUI_PROXY_HOME` 时生产用户数据根目录（`AppPaths.root`：订阅、配置、日志、`runtime`）与内核工作/Geo 目录（`core_data_dir`）都放在程序所在安装目录下（`root` 为 `<程序所在目录>`，安装器 `$AppHome`/`$INSTDIR`，内核目录 `<程序所在目录>\core`；UI、Actor 与文件日志统一经 `default_app_root_dir`/`default_app_paths` 解析）；`GPUI_PROXY_HOME` 或 `AppPaths::new` 显式指定时全部位于 `<root>` 下（内核目录默认 `<root>\core`，可用 `AppPaths::with_core_dir` 覆盖）。卸载默认保留数据，勾选删除仅在 `AppHome` 非空且非重解析点时清理固定配置文件与固定子目录名（`profiles`/`runtime`/`logs`/`staging`/`geo-update-staging`/`data`，各子目录另查重解析点），绝不 `RMDir /r` 整个 `$AppHome` 或 `$INSTDIR`。测试 `mihomo.exe` 按 `GPUI_PROXY_TEST_CORE` → `GPUI_PROXY_TEST_CORE_PATH`（向后兼容别名）→ 由 `CARGO_MANIFEST_DIR` 推导的 `<workspace>/resources/core/mihomo.exe` 顺序查找；`gpui-proxy-service.exe` 优先使用 Cargo 提供的 `CARGO_BIN_EXE_gpui-proxy-service` 或由测试 `current_exe()` 同级目录推导。
- **内核与发布供应链**：`resources/core/` 中的二进制与 Geo 数据不进 git，版本、不可变 ref 与 SHA-256 唯一真源是 `packaging/core-pins.json`（上游 meta-rules-dat 仅有每日覆盖的可变 `latest` tag，故固定到 `release` 分支 commit SHA 的 raw URL 与各 Geo 哈希；禁止改用 `latest` 或在线 `.sha256sum`）。`fetch-core.ps1`、`package.ps1`、`dev-watch.ps1` 共享 `scripts/lib/core-utils.ps1`；测试中绝不使用真实证书签名、不运行安装/卸载器、不触发 UAC。设置页「内核与 Geo 资源状态」卡片的运行期手动 Geo 更新以该 pin 为离线基线，使用上述 GitHub API asset digest + 不可变 commit raw 流程获取更新版本，运行期 provenance 仅落数据目录，绝不回写 `packaging/core-pins.json`。

## 5. 文档真源与按需查阅

- **代码优先于历史文档**：不要在任务开始时通读 `design.md`（~91 KB），其顶部已附 **「文档状态索引」**（WP-18）标注各章节现行有效 vs 已演进状态，先查索引再按需定位。
- 原 `crates/app/VERIFICATION.md` 已归档至 **`_docs/archive/VERIFICATION.md`**，仅作历史验证记录参考（其中部分早期 `GPUI_PROXY_HOME` 隔离/Mock 行为已移除），不可作为当前行为或验收依据。
- 仅在涉及对应深度规格时局部查阅 `design.md`：订阅/YAML Merge/候选事务（§5）、本地 JSON 存储格式（§8）、Windows 系统代理与 TUN 特权服务契约（§10）。
- 面向用户的项目说明、构建/发布/CI 使用说明与许可证/漏洞报告渠道见 `README.md`、`LICENSE`、`SECURITY.md`。
