# Wave 1 工程改造规格与验收标准（面向 Kimi Tower）

> 总蓝图参考：[PRODUCTION_REVIEW_AND_PLAN.md](./PRODUCTION_REVIEW_AND_PLAN.md)
>
> **前置条件**：
> - 基于 **Wave 0（含 `tests_tun.rs` 补修）验收通过后的干净 `main`** 启动。
> - **严格保留 Wave 0 已合入成果**（尤其是 `crates/service/src/setup.rs` 新增的 `validate_user_sid`、`validate_token_user_sid`、`active_console_explorer_sid`、`OwnedHandle`、`LocalFreeGuard` 与 `// SAFETY:` 注释）。
>
> **硬性红线（任务拆分、并行策略与提交粒度由 Kimi Tower 自行按功能域规划）**：
> - 严禁新增或升级任何第三方依赖（`Cargo.lock` 第三方零漂移）；严禁运行 `--ignored` 测试或修改真实宿主机 HKCU / 系统代理 / SCM / 安装器。
> - 新增的每一处 `unsafe` 必须附带准确 `// SAFETY:` 注释；生产代码严禁新增 `.unwrap()`。
> - 以下 4 个功能目标全部达成并通过门禁后，整体汇报给 Leader 验收。

---

## 目标域 1：`WP-03` — 权威脱敏统一修复 + IPC 响应帧上限重构 `[P0]`

### 修改范围
- `crates/service-ipc/src/redact.rs`（`L13-60`, `L210-298`）
- `crates/core-api/src/error.rs`（`L144-428` 及对应内联测试）
- `crates/service-ipc/src/framing.rs`（`L32-34`, `L236-347`, `L781-919`）
- `crates/service-ipc/src/idempotency.rs`（`L26`, `L248-277`, `L344-354`）
- `crates/service-ipc/src/envelope.rs`（`L235-296`）、`crates/service-ipc/src/types.rs`
- `crates/service/src/core.rs`（仅 `L40`, `L413-468` 响应体上限裁剪）
- `crates/service/src/host.rs`（`L593-608`）、`crates/core-api/src/transport/service.rs`（`L290` 及响应帧读取处）、`crates/app-service/src/snapshot.rs`（`L110`）

### 精确改造规格

1. **修复脱敏凭据泄露并消灭重复脱敏器**：
   - `crates/service-ipc/src/redact.rs`：
     - 在 `redact_assignments`（约 `L282`）中：当 key 为 `authorization` 或 `proxy-authorization`，且值的首个非空白词元是认证方案（大小写无关：`basic`、`bearer`、`digest`、`token`、`negotiate`、`ntlm`、`aws4-hmac-sha256`）时，必须将**方案名及其后续凭据载荷一并脱敏**（彻底修复 `Authorization: Basic dXNlcjpwYXNz` 变成 `Authorization: <redacted> dXNlcjpwYXNz` 的严重泄漏）。
     - `CREDENTIAL_KEYS`（`L42`）补充：`uuid`、`psk`、`secret_key`、`shared_secret`、`x-api-key`（满足 `AGENTS.md` §3“节点密码/UUID”红线）。
     - `URL_SCHEMES`（`L13`）补充：`hysteria://`、`wireguard://`、`socks4://`、`socks4a://`、`socks5h://`、`anytls://`。
     - 消除 `redact.rs:211, 235, 244` 的 3 处 `.unwrap()`（改用 `while let Some(ch)` / `is_some_and`）。
   - **删除** `crates/core-api/src/error.rs:144-428` 过时分叉脱敏实现（及其重复测试），改为薄封装直接调用 `service_ipc::redact::redact_text`（保留单行空白折叠语义）。
   - 补齐漏脱敏点：
     - `crates/app-service/src/snapshot.rs:110`：`CoreStatusSnapshot::from_service_status` 对 `status.last_error` 经 `redact_text` 处理。
     - `crates/service/src/host.rs:593-608`：`reconcile_after_persist_failure` 传 `&[self.secret.as_str()]`（或现有 secret 切片）而非空切片 `&[]` 进行脱敏。

2. **修复 64 KiB 响应帧上限打爆真实 TUN 大配置并对齐幂等日志**：
   - `crates/service-ipc/src/framing.rs`：
     - 新增常量 `pub const MAX_RESPONSE_FRAME_BYTES: usize = 8 * 1024 * 1024;`（8 MiB）。
     - 明确四类帧上限分工：
       - 普通请求帧：`MAX_NORMAL_FRAME_BYTES`（64 KiB，保持不变）
       - 配置写入请求帧：`MAX_CONFIG_FRAME_BYTES`（32 MiB，保持不变）
       - 服务端推送事件帧：`MAX_EVENT_FRAME_BYTES`（64 KiB，保持不变）
       - 服务端响应帧（`ResponseEnvelope` 编码、`encode_response_frame`、`decode_response_frame`、`ServerFrame` 解码与 `read_server_frame`）：使用 **`MAX_RESPONSE_FRAME_BYTES`（8 MiB）**（注意仍区分事件帧不超 64 KiB）。
   - `crates/service/src/core.rs`（`L40`, `L413-468`）：
     - `core_request` 流式读取 mihomo HTTP 响应体时，提前按 `MAX_RESPONSE_FRAME_BYTES` 扣减 JSON 封装预算（如预留 4 KiB）截断拒绝，不再先读满 16 MiB 再触发封装超限。
     - 确保 `MAX_STORED_RESULT_BYTES`（1 MiB）远小于 `MAX_RESPONSE_FRAME_BYTES`（8 MiB），使幂等重放与 `operation_status` 查询永远不会因响应帧上限失败。
   - `crates/service-ipc/src/idempotency.rs`：
     - `OperationJournal::from_snapshot`（`L248-277`）：增加 `HashSet<Uuid>` 拒绝包含重复 `operation_id` 的损坏快照。
     - `OperationJournal::admit`（`L344-354`）：满容淘汰时优先淘汰终态记录（`state.is_terminal()`），再回退到非 `InProgress` 记录，避免过早淘汰仍待对账的 `Interrupted` 记录。

3. **协议版本字段预留与编解码降开销**：
   - `crates/service-ipc/src/types.rs`：在 `ServiceStatus` 新增 `#[serde(default = "default_protocol_version")] pub protocol_version: u32`（当前返回 `1`），保持向后兼容反序列化。
   - `crates/service-ipc/src/envelope.rs` & `framing.rs`：
     - 消除 `ServiceRequest::serialize`（`L235-253`）先 `serde_json::to_value(&self.command)` 再复制整棵 5 MiB JSON 树的开销（直接序列化 `request_id` + `command` 字段）。
     - 消除 `decode_request_payload` 解码后对 `request.validate()` 的重复调用。

### 必补回归测试（`WP-03`）
- `Authorization: Basic dXNlcjpwYXNz`、`Proxy-Authorization: Basic ...`、`Authorization: Token abc123`、`uuid=550e8400-...`、含 Unicode 空白（`\u{00A0}`/`\u{2003}`）的 `Bearer` 与 `password` 经 `service_ipc::redact` 与 `core_api::error` 均 100% 脱敏。
- 构造 >128 KiB（超过旧 64 KiB 上限）的 `/proxies` 或 `/rules` 响应，经 `ServiceTransport` ↔ `ServiceHost` / mock pipe 完整往返成功；构造 512 KiB 幂等记录可被 `operation_status` 与重放正常返回。
- `OperationJournal::from_snapshot` 拒绝重复 `operation_id`；`admit` 优先淘汰 `Completed` 保留 `Interrupted`。

---

## 目标域 2：`WP-04` — 流式有界 YAML 解析器 + 订阅下载 SSRF 加固 + 普通/服务配置净化对齐 `[P0]`

### 修改范围
- `crates/core-manager/src/merge.rs`（`L20-64`, `L394-570`）
- `crates/core-manager/src/subscription.rs`（`L124-220`, `L376`）
- `crates/core-manager/src/profile.rs`（`L306`）
- `crates/core-manager/src/download.rs`（`L184-205`, `L281-485`）
- `crates/service/src/candidate.rs`（`L44-50`, `L146-178`, `L321-387`）
- `crates/service/src/core.rs`（仅 `L1909-1938` `rehost_final_yaml`）

### 精确改造规格

1. **流式防 YAML 别名内存放大炸弹（Billion-Laughs OOM）**：
   - 在 `crates/core-manager/src/merge.rs`（或新建 `yaml_bounds` 私有/公开子模块并从 `merge` 重导出）实现统一函数：
     `pub fn parse_yaml_value_bounded(text: &str, limits: &ParseLimits) -> Result<serde_norway::Value, ParseError>`
   - 使用自定义 `serde::de::DeserializeSeed` + `Visitor` 驱动 `serde_norway::Deserializer::from_str(text)`，在反序列化**过程中**实时累加并检查：
     - `depth <= limits.max_yaml_depth`
     - `node_count <= limits.max_yaml_nodes`
     - `total_scalar_bytes <= limits.max_normalized_bytes.saturating_mul(2)`（实时拦截大标量锚点 × 数千别名引用的 OOM 放大！）
   - 将 `subscription.rs`（`L124, L215`）、`merge.rs`（`L64, L394`）、`profile.rs`（`L306`）、`service/src/candidate.rs` 中所有对不受信任 YAML 调用的裸 `serde_norway::from_str::<Value>` 全部替换为 `parse_yaml_value_bounded`。
   - 顺手消除 `subscription.rs:376` `direct_only_template()` 的 `.expect("static DIRECT template is valid YAML")`：改为直接用 Rust 构造 `Mapping`（零解析、零 panic）。

2. **修复订阅下载 SSRF 代理回退绕过并加固 IPv6/压缩炸弹**：
   - `crates/core-manager/src/download.rs`：
     - 在 `validate_target` 中将重定向触发的策略拦截（降级 HTTPS→HTTP、目标为 `localhost`/`*.local`、解析到私有/回环/元数据 IP）明确归类为策略拒绝（`BlockedAddress` 或独立 `RedirectBlocked` 变体），避免与普通网络错误混淆。
     - `download_with_fallback`（`L184-205`）：强制短路 `DownloadError::Redirect { .. } | TooManyRedirects { .. } | BodyTooLarge { .. }`（及 `RedirectBlocked`），**绝不允许被策略拦截的 URL 回退到 `via_local_proxy` 重试**。
     - `is_blocked_ipv6`（`L473-482`）：补齐拦截 NAT64（`64:ff9b::/96`、`64:ff9b:1::/48`）、6to4（`2002::/16`）、Teredo（`2001::/32`）、废弃站点本地（`fec0::/10`）、丢弃段（`100::/64`）。
     - 压缩响应（`gzip`/`br`/`zstd`）在开始流式读取前对声明的 `Content-Length` 施加硬上限（如 `> max_body_bytes * 2` 直接拒收）。

3. **统一普通模式与服务模式危险字段净化**：
   - 在 `crates/core-manager/src/merge.rs` 提取统一的危险/托管字段净化函数，使普通模式也剥离 `script`、`tunnels`、`tuic-server`、`geox-url`、`geo-update-interval`、`external-controller-cors`、`external-controller-tls` 并强制写回 `geo-auto-update: false`（彻底消除普通模式允许外部订阅劫持 `geox-url`/`script`/`tunnels` 的安全漂移）。
   - `crates/service/src/candidate.rs`：
     - `INLINE_PEM_KEYS` / 路径检查补充拒绝 `ca`、`custom-certificates`、`tls-opts` 中的文件路径引用。
     - 对 `type: http` 的 `proxy-providers` / `rule-providers` 中的 `url` 字段校验：仅允许 `http://` / `https://`，禁止 `file://`、回环（`localhost`/`127.0.0.0/8`/`::1`）、私有网段与云元数据地址（`169.254.169.254` 等）。
   - `crates/service/src/core.rs:1909-1938`（`rehost_final_yaml`）：改为复用 `core_manager::merge::inject_host_runtime`（同时保留服务模式所需字段与上限校验，消除手工拼装遗漏 `external-controller-tls`）。

### 必补回归测试（`WP-04`）
- 构造 500 KiB 锚点标量 + 2,000 次别名引用的 YAML 炸弹输入，断言 `parse_yaml_value_bounded` 在常量级内存内快速报错拒绝且不 OOM。
- 本地测试 HTTP 服务返回 302 重定向到 `http://127.0.0.1:...`，断言 `download_with_fallback` 直接失败且**零请求打向代理回退端**；验证 NAT64/6to4/Teredo/fec0 IPv6 全部被 `is_blocked_ipv6` 拦截。
- 验证普通模式 `generate_semantic_candidate` 剥离 `script`/`tunnels`/`geox-url` 并置 `geo-auto-update: false`；验证服务模式 `compile_service_candidate` 拒绝 `ca: C:\foo.pem` 及 `proxy-providers` 中 `url: http://127.0.0.1:8080/p.yaml` 和 `file:///...`。

---

## 目标域 3：`WP-05` — SYSTEM 服务与特权安装器 P0/P1 安全加固（Pipe / Core / Setup / Config / ACL / Release 零故障钩子）`[P0]`

### 修改范围
- `crates/service/src/pipe.rs`（`L153-272`, `L427-707`）
- `crates/service/src/core.rs`（`L171`, `L1090-1110`, `L1245-1255`, `L1451-1462`, `L1697-1725`）
- `crates/service/src/setup.rs`（`L125-280`, `L598-664`, `L790-820`, `L898-940`, `L1052-1120`, `L1267-1365`, `L1765-2350`）
- `crates/service/src/config.rs`（`L116-399`, `L691-725`）
- `crates/service/src/boundary.rs`（`L76-122`）、`crates/service/src/host.rs`（`L61-76`）、`crates/service/src/state.rs`（`L111-116`）、`crates/service/src/scm.rs`（`L102-150`, `L280-320`）、`crates/service/src/faults.rs`
- `crates/platform/src/privilege/acl.rs`（`L193-284`）
- Release 故障钩子门控：`crates/service/Cargo.toml`、`crates/core-manager/Cargo.toml`、`crates/core-manager/src/supervisor.rs`（`L120-148`）、`crates/app-service/src/actor.rs`（`L128`）、`crates/app/Cargo.toml` & `crates/app/src/ui.rs`（`frame_probe`）

### 精确改造规格

1. **`crates/service/src/pipe.rs` 命名管道安全与 FFI soundness**：
   - `RevertToSelfGuard::drop`（`L440-469`）：`RevertToSelf()` 返回 0 失败时记录 `tracing::error!` 后**立即 `std::process::abort()`**，严禁让 Tokio worker 线程带着客户端模拟令牌继续运行。
   - **首帧 4 字节后立即验权**：在读取首帧 4 字节长度前缀之后、分配任何大帧缓冲或 JSON 解析之前，立即执行 `verify_pipe_client_sid`（`ImpersonateNamedPipeClient` 仅要求已读 ≥1 字节），未授权连接立刻关闭，杜绝 32 MiB 内存分配与 Schema 错包滞留。
   - 修复 `token_user_sid`（`L488`）与 `token_groups_have_enabled_admin`（`L514`）的 1 字节对齐 `Vec<u8>` UB：改用 `Vec<usize>` 字对齐缓冲 + `MAX_TOKEN_INFO_BYTES` 上限 + 校验 `TOKEN_USER.User.Sid` / `entry.Sid` 落在缓冲 `[base..base+returned)` 范围内；删除局部无界 `sid_to_string`（`L626`），直接复用 `gpui_proxy_platform::privilege::acl::sid_to_string`（或同级安全受限实现）。
   - 修复 accept 循环（`L153-272`）：先 `listener.connect().await` 接管就绪连接，再分配替换管道实例，避免 `CreateNamedPipeW` 遇瞬时 `ERROR_PIPE_BUSY` 时休眠 2s 饿死已有连接。

2. **`crates/service/src/core.rs` 控制面红线、防崩溃与 `SAFE_PATHS` 收窄**：
   - `CoreHandle::spawn`（`L171`）：改为返回 `Result<Self, HostError>`（调用方传播错误），**彻底移除 `.unwrap_or_else(|_| reqwest::Client::new())`**（严禁静默丢失 `.no_proxy()`）。
   - `client_for`（`L1245`）：改为返回 `Result<LocalTransport, ServiceError>`（或复用预建的 `no_proxy` HTTP 客户端），**彻底移除 `.expect(...)`**，防止 `CoreActor` 在 SYSTEM 服务中 panic 僵死。
   - 收窄 `SAFE_PATHS`（`L1090-1098`）：将 `secret` 与 `service-state.json` 迁移至同级目录 `control/`（兼容启动时从旧 `runtime/` 一次性安全迁移，或在受保护权限下读取），将 `SAFE_PATHS` 严格限定为 `<providers_dir>;<runtime_dir>\generations;<runtime_dir>\launch`，使 `mihomo.exe` 无法读取 secret 与服务状态文件。
   - `stop_core()` 与 `shutdown_for_service_stop()` 清理临时 `runtime/launch/<uuid>.yaml`；`state.rs:111-116` 为 `service-state.json.bak` 同样施加受保护文件 DACL；`recover_failed_apply`（`L1697`）回滚旧 active 代次时改用 `runtime_store.verify_generation(&prev_gen, &prev_sha)` 校验 SHA-256。

3. **`setup.rs` / `config.rs` / `boundary.rs` / `acl.rs` / `scm.rs` 消除 TOCTOU 与目录劫持**：
   - **务必保留 Wave 0 新增的 `validate_user_sid` / `validate_token_user_sid` / `active_console_explorer_sid` / `OwnedHandle` / `LocalFreeGuard`**。
   - `--result-path`（`setup.rs:125, 790`）：用 `validate_absolute_disk_path` 校验，拒绝写入 `Windows`、`Program Files`、`Program Files (x86)` 与服务受保护目录（`ProgramData\gpui-proxy\service`），逐级校验已存在祖先目录非重解析点，并以 `FILE_FLAG_OPEN_REPARSE_POINT` 句柄钉扎 + 终路径校验方式原子/独占写入（拒绝跟随符号链接/联接点覆写系统文件）。
   - 消除 `ProgramData` 建目录 TOCTOU 与 `C:\ProgramData\gpui-proxy` 弱 ACL：
     - **删除** `config.rs:116-399` 重复实现，统一改调 `gpui_proxy_platform::privilege::path::{validate_ancestor_chain_by_handle, apply_protected_acl_by_handle, read_verified_protected_file}`（`ProtectedRootKind::ProgramData`），确保 `C:\ProgramData\gpui-proxy` 也严格拒绝 `BUILTIN\Users` 写权限。
     - `setup.rs`（`apply_dir_acl` `L1329`、`apply_acl_with_sddl` `L1343`、`write_bytes_atomic_protected` `L1267`）：严禁在验重解析点之前 `fs::create_dir_all`；改为逐级检查/创建并以 `open_pinned_directory` + `apply_protected_acl_by_handle` 施加受保护 ACL。
   - `boundary.rs` & `host.rs:61-76`：删除 `config.rs:691` 重复的 `HostOptions::verify_core_boundary()`，统一走 `boundary.rs` 单次句柄钉扎验证（消除启动期对 25MB `mihomo.exe` 做 3 次 SHA-256）；消除 `boundary.rs:76` 的 `.expect(...)`；`host.rs:76` 对损坏 `runtime/state.json` 明确记录错误或 fail-closed 而非静默吞掉。
   - `crates/platform/src/privilege/acl.rs:193, 241, 284`：对未知 ACE 类型改为 **fail-closed**（仅白名单跳过已知 SACL/审计类型 `2|3|7|8|13..=19`，其余未知类型一律拒绝，与 `privilege/pipe.rs:212` 对齐）。
   - `setup.rs` 安装器边角加固：
     - `fixed_binary_path_matches`（`L1098`）：要求严格带引号路径匹配（Repair/Upgrade 遇到无引号注册时必须主动通过 `ChangeServiceConfigW` 修复为带引号路径）。
     - `acquire_setup_mutex`（`L1052`）：使用 SYSTEM + Admins 受保护 `SECURITY_ATTRIBUTES` 创建 `Global\` 互斥锁，防本地普通用户抢注 DoS。
     - `elevate_self_and_wait`（`L598`）：重入参数先剥离 `--elevate` 防死循环；区分 `ERROR_ACCESS_DENIED (5)`（策略/AppLocker 拒绝）与 `ERROR_CANCELLED (1223)`（用户取消 UAC）。
     - 错误路径清理 `.commit-*`/`.restore-*` 临时目录；`run_uninstall`（`L2266`）在 `--remove-service-data` 时补清 `core-home/`、`logs/` 与 `control/`，删除 `settings.json` 前验重解析点。
   - `scm.rs`：停机 `shutdown_for_service_stop()` 期间每 2 秒上报递增 `dwCheckPoint` 的 `SERVICE_STOP_PENDING` 心跳；`run_service_body` 写 `scm-stop-error.log` 改为 `strict_acl = true`；写错误日志前校验父目录无重解析点。

4. **Release 构建零故障注入钩子**：
   - 将 `ServiceFaultHooks`（`service/src/faults.rs`）、`SetupFaultPoint`（`service/src/setup.rs:664`）、`GPUI_PROXY_SCM_ERROR_LOG_DIR`（`service/src/scm.rs:111`）、`SupervisorFaultHooks`（`core-manager/src/supervisor.rs:120`）门控在 `#[cfg(any(test, debug_assertions, feature = "test-faults"))]`（Release 构建下完全编译剔除或退化为零开销空实现，不暴露注入入口）；同时在 `app-service/src/actor.rs:128` 给 `fail_next_settings_save` 补齐 `#[cfg(test)]`，在 `crates/app` 给 `frame_probe` 加上 `#[cfg(feature = "frame-probe")]`。

### 必补回归测试（`WP-05`）
- `--result-path` 指向重解析点/联接点或 `Program Files`/`ProgramData\gpui-proxy\service` 时被拒且不写入。
- 命名管道未授权客户端发送大帧长度前缀后，在读取 4 字节后即被断开（不分配 32 MiB）。
- `acl.rs` 对未知 ACE 类型（如 `ace_type = 99`）返回拒绝；`config.rs` 校验 `C:\ProgramData\gpui-proxy` 含 `Users` 写权限时 fail-closed。
- `fixed_binary_path_matches` 拒绝无引号路径并在 Repair 时修复为带引号路径；`--remove-service-data` 同时清理 `core-home/`、`logs/` 与 `control/`。
- 执行 `cargo check --workspace --release --locked` 验证 Release 构建无故障注入代码且零警告。

---

## 目标域 4：`WP-06` — `app-service` 并发写竞争、状态机 Bug、有界通道与 `core-api` 错误修复 `[P0]`

### 修改范围
- `crates/core-manager/src/profile.rs`（`L130` 附近 `ProfileStore`）
- `crates/app-service/src/actor.rs`（`L1851-1910`, `L2326-4770` 16 处 `core.as_ref().unwrap()`, `L3637`, `L5124-5196`, `L5696-5775`）
- `crates/app-service/src/actor_host.rs`（`L815`, `L1343-1359`, 及静默 `let _ =` 诊断分支）
- `crates/app-service/src/streams.rs`（`L113`, `L1072-1174`）
- `crates/app-service/src/backend.rs`（`L451-575`, `L752-754`）
- `crates/core-api/src/rest.rs`（`L44-49`）
- `crates/core-api/src/transport/service.rs`（`L704-756`, `L893-907`, `L1260-1279`, `L2040-2209`）

### 精确改造规格

1. **消除 `profiles.json` 绕锁数据竞争**：
   - 在 `crates/core-manager/src/profile.rs` 的 `ProfileStore` 上新增受 `self.write_lock` 保护的原子方法：`delete_profile(&self, profile_id: &str)`、`set_auto_update(&self, profile_id: &str, enabled: bool)`（以及如有需要的 `set_interval_override`）。
   - `crates/app-service/src/actor.rs` 删除绕过 `ProfileStore::write_lock` 的 `write_profiles_file_atomic`（`L5124-5175`），统一改调 `ProfileStore` 加锁方法。

2. **修复 `set_tun_enabled(false)` 在 `host_ownership_unconfirmed == true` 时假成功**：
   - `crates/app-service/src/actor_host.rs:1343-1359`（`switch_tun_inner_mode`）：no-op 快速返回必须收紧条件为：
     `!self.host_ownership_unconfirmed && !self.service_status_cache.as_ref().is_some_and(|s| s.desired_running || is_service_tun_running(s))`
   - 当 `host_ownership_unconfirmed == true` 时，严禁提前返回 `Ok(())` 或清除 `recoverable_error`，必须先确认服务已停机/取得可信停止状态后再返回安全普通模式。

3. **修复 `coalesce_pending` 并发乱序丢弃更新 `selection_seq`**：
   - `crates/app-service/src/actor.rs:5696-5775`：合并相同策略组的 `SelectNode` 时，按**最大 `selection_seq`** 保留赢家（相同或无 seq 时再按队尾），杜绝先拿到大 seq 的调用后入队却被小 seq 覆盖。

4. **修复无界通道与空闲日志泵每秒 6.7 次全量克隆**：
   - `crates/app-service/src/streams.rs:113`：`async_channel::unbounded()` 改为 `async_channel::bounded(16)`（满时安全丢弃过期的 `OpenFinished` 或按 `StreamKind` 去重）。
   - `crates/app-service/src/streams.rs:1072-1174`（`run_logs_pump`）：引入 `dirty` 标志（结合 `LogBuffer` 原子写入/清空计数代次），空闲期 `150ms` tick 零分配、零 `send_replace` 唤醒；删除 `L1143` 紧接 `flush_now` 之前的重复发布。

5. **修复 Shutdown 顺序与 `app-service` 生产 `unwrap()`**：
   - `crates/app-service/src/actor.rs:1851-1910`：将 `join_core_supervisor().await` 移到持久化 `last_exit_clean = true` **之前**；停机拒单队列不再覆盖或二次递增已分配的 `op_seq`（未入序命令返回 `op_seq: 0`）。
   - 消除 `crates/app-service/src/actor_host.rs:815` 的 `Uuid::parse_str(&record.operation_id).unwrap()`（改为返回 `AppError`）。
   - 将 `ensure_core_backend(&mut self)` 改为返回 `Result<Arc<dyn CoreBackend>, AppError>`，一次性消除 `actor.rs` 全部 16 处 `self.core.as_ref().unwrap()`；同时消除 `actor.rs:5021` 和 `L5737` 的 `.unwrap()`。

6. **修复 `backend.rs` 与 `core-api` 传输层错误归类**：
   - `crates/app-service/src/backend.rs:752-754`：`SupervisorCoreBackend::transport` 禁止 `.unwrap_or_else(Uuid::new_v4)` 伪造随机代次，改为返回 `CoreNotRunning`；`L549/L570` 禁止 `Uuid::nil()` 兜底；`ServiceCoreBackend::{start,apply}`（`L451-508`）透传 `input.op_seq` 并将语义配置错误映射为 `CoreConfigRejected`。
   - `crates/core-api/src/rest.rs:44-49`：`validated_segment` 拒绝空字符串 `""`（同步更新 `L199` 旧单测断言）。
   - `crates/core-api/src/transport/service.rs`：
     - `run_ipc_stream`（`L2046-2053`）：`read_timeout` 超时归类为 `ApiErrorKind::Timeout`（与 `LocalTransport` 对齐）；重连循环（`L2164-2207`）保留最新失败原因并在遇到不可重试错误（`PermissionDenied`、`InvalidRequest`、`CoreGenerationMismatch`）时立即退出，不死循环重试。
     - `execute_query`（`L704-756`）：保留 `get_connection()` 返回的真实错误（如 `AccessDenied`）而非吞掉后替换为泛化错误。
     - `restart_core`（`L1260-1279`）：已成功执行远端重启后，若后续 `status()` 刷新瞬断，不误报重启失败（或返回明确可区分结果）。
     - `core_json`（`L893-907`）：仅解析一次 `core_generation` 并透传，避免双次读取在切换瞬间错标代次。

7. **启用 `app-service` 结构化脱敏日志（消除静默 `let _ =` 吞错）**：
   - 为 `actor_host.rs:77, 423, 1901, 2093-2096`、`actor.rs:373, 1856, 2333, 2907`、`backend.rs:462, 500` 等关键恢复/写盘/SCM/刷新错误分支补齐脱敏后的 `tracing::warn!` / `tracing::error!`（严禁输出 secret 或未脱敏 URL）。

### 必补回归测试（`WP-06`）
- 并发触发 `ProfileStore::save_source_revision` 与 `delete_profile`/`set_auto_update`，断言 `profiles.json` 无丢更新且保持合法 JSON。
- 在 `host_ownership_unconfirmed == true` 状态下调用 `set_tun_enabled(false)`，断言未确认服务停止前不假成功、不清除 `recoverable_error`。
- `coalesce_pending` 输入 `[SelectNode(seq=2), SelectNode(seq=1)]`，断言保留 `seq=2`。
- `run_logs_pump` 在空闲 500ms 内 `watch::Receiver` 变更次数为 0；`validated_segment("")` 返回错误；`ServiceTransport` `read_timeout` 产出 `ApiErrorKind::Timeout` 且不可重试错误终止重连。

---

## 统一验收门禁（全部达标后汇报 Leader 验收）

在 Windows PowerShell 中依次执行并确认全部通过（**不设置 `GPUI_PROXY_TEST_CORE` 默认环境**）：

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo check --workspace --release --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p gpui-proxy --locked -- --test-threads=1
git status -sb
git diff --stat main
git diff main -- Cargo.lock
```
