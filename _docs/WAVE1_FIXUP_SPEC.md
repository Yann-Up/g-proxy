# Wave 1 返修规格与验收标准（面向 Kimi Tower）

> 前置评审基线：`main` (`8ba516d`)。Wave 0 补修 (`e32f817`) 与独立 UI 提交 (`ac29a3c`) 已验收 **PASS**。
>
> **硬性红线（任务拆分与并行策略由 Kimi Tower 自行按功能域规划）**：
> - `Cargo.lock` 保持 **第三方依赖零新增、零升级**（本返修无需变动外部依赖，若需在 `core-manager` 复用 `Cargo.lock` 已有解压能力，优先复用 `reqwest` 已启用的流式 `gzip`/`brotli`/`zstd` 或工作区既有 crate，严禁新增外部 crate）。
> - 严禁运行 `--ignored` 测试或触碰真实宿主机 HKCU / 系统代理 / SCM / 安装器。
> - 每一处新增/修改的 `unsafe` 必须附带准确 `// SAFETY:` 注释；生产代码严禁新增 `.unwrap()`。

---

## 一、必须修复的 7 项 P1 阻塞缺陷（Blocking）

### P1-1（`WP-04`）：恢复真实 `gzip`/`br`/`zstd` 订阅流式解压并修复代理回退泄漏
- **缺陷位置**：
  - `crates/core-manager/src/download.rs:162-165`（禁用全部解压）
  - `crates/core-manager/src/download.rs:265-270`（未发送 `Accept-Encoding`）
  - `crates/core-manager/src/download.rs:347-351`（无条件拒绝所有非 `identity` 编码并返回可重试的 `DownloadError::Transport`）
  - `crates/core-manager/src/download.rs:195-208`（`download_with_fallback` 未短路该错误）
  - `crates/core-manager/tests/subscription_http.rs:694-730`（原 gzip 正常下载测试被改写为断言失败）
- **目标规格**：
  1. 正常支持 `gzip`、`br`、`zstd`（以及 `identity`）订阅响应的流式读取，**禁止拒绝合法压缩订阅**（大多数 Cloudflare/nginx 订阅源默认返回 gzip/br）。
  2. 同时守住压缩安全边界：
     - 若响应携带明文或压缩 `Content-Length` 且超过上限（明文 `> max_body_bytes`，压缩 `> max_body_bytes * 2`），在流式读取前即拒绝并返回 `DownloadError::BodyTooLarge`（由 `download_with_fallback` 短路，绝不重试代理）；
     - 流式解压过程中强制限制解压后累计字节 `<= max_body_bytes`（超限立即中止流并返回 `DownloadError::BodyTooLarge`）；若手动解压原始流，同时限制原始线缆字节 `<= max_body_bytes * 2`。
     - 遇到不受支持的 `Content-Encoding` 时返回不可重试的独立错误变体（例如 `DownloadError::UnsupportedEncoding`），在 `download_with_fallback` 中短路，**禁止返回 `DownloadError::Transport` 触发代理回退**。
  3. 恢复 `subscription_http.rs` 中 gzip 正常订阅下载通过测试，并保留/补充超大压缩炸弹与超限 `Content-Length` 拒绝（且零代理回退）测试。

### P1-2（`WP-05`）：修复 `ServiceHost::open` 先 `canonical_path` 后验边界导致重解析点绕过
- **缺陷位置**：`crates/service/src/host.rs:63-66`
- **目标规格**：
  1. 必须在 `canonical_path` **之前**执行 `options.verify_runtime_core_boundary()?`（或当 `enforce_protected_acl || enforce_binary_boundary` 时不再调用会跟随符号链接/联接点的 `std::fs::canonicalize`，依赖 `verify_runtime_core_boundary` 内部的 `validate_absolute_disk_path` + 句柄 `GetFinalPathNameByHandleW` 校验）。
  2. 新增回归测试：传入指向合法 `mihomo.exe` 的 NTFS 联接点/符号链接目录路径给 `ServiceHost::open`（开启边界校验），断言直接拒绝而不会被静默 canonicalize 绕过。

### P1-3（`WP-05`）：移除 `ServiceStateStore` 永久双写 `legacy_mirror`，改为一次性句柄钉扎安全迁移
- **缺陷位置**：`crates/service/src/state.rs:45, 169-172, 241-298`、`crates/service/src/host.rs:79-84`、`crates/service/tests/crash_recovery.rs:159, 376`、`crates/service/tests/runtime_hardening.rs:338`
- **目标规格**：
  1. 彻底删除 `legacy_mirror` 永久双写逻辑，`ServiceStateStore` 仅向权威路径 `control/service-state.json`（及 `.bak`）落盘，杜绝 `runtime/` 残留活状态文件、杜绝双写半成功脑裂、杜绝 `legacy_mtime >= control_mtime` 反向覆盖。
  2. 启动打开 `ServiceStateStore` 时执行一次性安全迁移（对齐 `ServiceSecret::migrate_legacy_to_control`）：
     - 若仅旧路径 `runtime/service-state.json` 存在：当 `apply_acl = true` 时经句柄钉扎校验无重解析点与受保护 ACL 后读取合法 JSON，原子写入 `control/service-state.json`（施加受保护 DACL），回读验证成功后再删除 `runtime/service-state.json` 及 `runtime/service-state.json.bak`。
     - 若 `control/service-state.json` 已存在且有效，清理孤立的旧 `runtime/service-state.json`（及 `.bak`），绝不因旧文件 `mtime` 覆盖新文件。
     - 顺手完善 `crates/service/src/secret.rs:70-72`：当 `control/secret` 已存在时，如旧 `runtime/secret` 仍残留，也做安全清理（避免上次崩溃残留旧 secret）。
  3. 同步更新 `crash_recovery.rs` 与 `runtime_hardening.rs` 指向 `control/service-state.json`，并补充一次性迁移后旧文件被删除、后续写入不再回写 `runtime/` 的回归测试。

### P1-4（`WP-06`）：修复停机写盘失败后已销毁 `SupervisorCoreBackend` 残留导致的永久锁死
- **缺陷位置**：`crates/app-service/src/actor.rs:2422-2465, 2492-2504, 2547-2578`
- **目标规格**：
  1. 在 `join_core_supervisor()`（以及 `finalize_core` 分支）中，一旦本地 `core.shutdown().await` 成功返回，立即清空指向该已终止后端的 `self.core`、`self.local_core` 与 `self.core_events_rx`（仅在 `Arc::ptr_eq` 匹配时清空，避免误清服务宿主）。
  2. 确保当 `write_last_exit_clean(true)` 失败退回 `ActorPhase::Ready` 后：
     - 重试 `Shutdown` 不会再对已关闭通道的 `SupervisorCoreBackend` 调用 `stop()`，而是直接重试写 `last_exit_clean = true` 并成功退出；
     - 若用户恢复操作（如 `StartCore`），`ensure_core_backend()` 可正常懒重建新的存活 `SupervisorCoreBackend`。
  3. 新增回归测试：使用 `shutdown()` 后对 `stop()`/`start()` 返回 `SupervisorError::ChannelClosed` 的测试后端（或真实 `SupervisorCoreBackend`），配合 `fail_last_exit_clean_write = true`，验证重试 `Shutdown` 成功且恢复 `StartCore` 可用。

### P1-5（`WP-06`）：彻底消除 `app-service` 新增 `tracing` 日志中的未脱敏原始错误
- **缺陷位置**：
  - `crates/app-service/src/actor.rs:2435, 2458, 2575, 2608, 2764, 4316`
  - `crates/app-service/src/actor_host.rs:425, 831-835, 1807, 1981, 2041, 2066, 2233`
  - `crates/app-service/src/backend.rs:485, 524`
- **目标规格**：
  1. 上述全部 15 处及 `app-service` 所有 `tracing::warn!` / `tracing::error!` 日志，严禁直接输出原始 `SupervisorError`、`StoreError`、`anyhow::Error`、`ApiError`、`ServiceError` 或未经验证的 `record.operation_id`。
  2. 统一先转换为脱敏后的 `AppError`（经 `AppError::from_supervisor(..., &secret)` / `AppError::from_store`）或显式通过 `crate::redact::redact_text(&err.to_string(), &[&self.settings.controller_secret])` 处理后再记录日志。
  3. 补充回归测试（或日志捕获断言），验证含 `controller_secret` / 代理凭据 URL 的错误在 `app-service` 诊断日志路径中均被完整脱敏。

### P1-6（`WP-03`）：消除 `redact_assignments` 的 `O(K·N²)` CPU 放大与 `core.rs` 无界原始体脱敏
- **缺陷位置**：
  - `crates/service-ipc/src/redact.rs:299-317`（`inside_json_string`）、`L1381-1404`（`for key in CREDENTIAL_KEYS` 循环）
  - `crates/service/src/core.rs:470-475`
- **目标规格**：
  1. 重构 `redact_assignments` 为严格线性时间 `O(N)`：
     - 增量维护 `in_json` 状态（不得在每次命中时调用 `inside_json_string(text, p)` 从行首回扫）；
     - 维护每个 key 的下一次命中偏移缓存（或单遍扫描匹配），消除每次命中都把 23 个 `CREDENTIAL_KEYS` 从当前游标重扫至串尾的 `O(K·N²)` 退化。
  2. `crates/service/src/core.rs:470-475`：在把高达 ~8 MiB 的非 JSON HTTP 响应体送入 `redact_log_line` 前，先按安全字符/字节上限预截断（保留如 `16 KiB` 有效预览并先精确替换 `secret` 再脱敏，防 secret 跨截断点残留，最终仍截断至 4,096 字符）。
  3. 新增性能/复杂度防退化单测：对 ~100 KiB 单行高频 `pwd=1 ` 重复负载（如 16,000 次重复）执行 `redact_text`，断言在毫秒级完成且脱敏结果完整。

### P1-7（`WP-03`）：修复 `redact_assignments` 漏脱敏单层 JSON 转义凭据键并精简 `error.rs` 冗余测试
- **缺陷位置**：
  - `crates/service-ipc/src/redact.rs:1391-1396`
  - `crates/core-api/src/error.rs:149-944`
- **目标规格**：
  1. 修复 `redact_assignments` 键名与分隔符之间的引号跳过逻辑，识别 JSON 转义引号 `\"`（及可选空白），确保现实中极常见的单层 JSON 嵌套日志：
     `{"msg":"{\"authorization\":\"Basic dXNlcjpwYXNz\",\"password\":\"hunter2\",\"uuid\":\"550e8400-e29b-41d4-a716-446655440000\"}"}`
     中 `dXNlcjpwYXNz`、`hunter2` 与 UUID 全部被彻底脱敏，不泄露任何凭据片段，并补充定向回归单测。
  2. 精简 `crates/core-api/src/error.rs` 中重复镜像 `redact.rs` 的 `round6..round10` 冗长测试（保留对 `service_ipc::redact` 委托一致性、单行空白折叠和 `bounded_summary` 截断的精干测试即可），避免两个文件维护两套千行重复测试矩阵。

---

## 二、一并收口的 P2 遗留项（确保 Wave 1 零尾巴）

1. **`WP-06` 规格对齐**：`crates/app-service/src/actor_host.rs:820-837` 遇到非法 `host_switch.operation_id` UUID 时，改为返回 `Err(AppError::new(AppErrorKind::StorageFailed, "host_switch operation_id is invalid"))`（与 `L762-767` 一致），不要打警告后继续对账。
2. **`core-api` 实测暴露的流首帧竞态 + 错误映射补齐**：
   - 修复 `crates/core-api/src/transport/service.rs:1765-1780`（`start_ipc_stream`）竞态：当前在 `subscribe_one().await` 返回后才调 `conn.add_route(stream_id, ...)`，导致服务端紧接 `Subscribed` 响应下发 `Event(Log)` + `Event(StreamEnded)` 时，`reader_loop` 可能先读到首条 `Event` 因无路由而丢弃（全量并发跑测已实测撞出 `service_transport_mock.rs:1086` 失败！）。需在 `reader_loop` 分发前原子完成路由注册或缓冲未认领的同连接新流早期事件，彻底消除首帧竞态。
   - `crates/core-api/src/transport/service.rs:585-589`：`FrameTooLarge` 不再硬编码 `limit: MAX_NORMAL_FRAME_BYTES`（按实际响应/请求上下文或真实上限回报）。
   - `crates/core-api/src/transport/service.rs:2020-2036`：`is_non_retryable_stream_reconnect_error` 补齐 `ServiceErrorCode::InvalidStream`。
3. **`WP-05` 规格与细节收尾**：
   - 删除 `crates/service/src/config.rs:523-525` 残留转发函数 `verify_core_boundary()`，将 `crates/service/tests/provider_and_eviction.rs:360` 和 `crates/service/tests/review_regressions.rs:71` 改调 `verify_runtime_core_boundary()`。
   - `crates/service/src/pipe.rs:234-243`：为 `unsafe { inspect_pipe_instance(...) }` 补齐 `// SAFETY:` 注释并在失败分支增加 `tracing::warn!`。
   - `crates/service/src/streams.rs:359`、`core.rs:316`、`faults.rs:31-47`、`state.rs:57`：在 Release 构建下完全门控 `ServiceFaultHooks` 为零大小单元结构体，消除每次 WebSocket 打开堆分配 `Arc<ServiceFaultHooks>`。
   - `crates/service/src/boundary.rs:99-112`：非 `sp.core_exe` 受保护回退路径在 `drop(pinned)` 前基于已钉扎句柄计算 SHA-256（避免 drop 后按路径重开）。
   - `crates/service/src/core.rs:1331`：在 `kill_and_wait_child` 之后再调用 `cleanup_launch_files`；`crates/service/src/setup.rs:3069-3076` 允许 `--uninstall-service --remove-service-data` 清理经重解析点+钉扎+ACL 验明正身但内容已损坏的 `settings.json`；`crates/service/src/setup.rs:2280-2281` 对目录联接点使用 `remove_dir` 兜底。
4. **`WP-03` 缺失单测补齐**：
   - 补测试验证 `CoreHandle::core_request` 对超过 `MAX_CORE_HTTP_BODY_BYTES` 的流式 HTTP 响应提前中止并拒绝；
   - 补测试验证 `ServiceHost::reconcile_after_persist_failure` 返回文案中不含真实 `self.secret`。

---

## 三、统一验收门禁（全部通过后汇报 Leader 复审）

在 Windows PowerShell 中依次执行（**不设置 `GPUI_PROXY_TEST_CORE` 默认环境**）：

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo check --workspace --release --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --release --locked -- -D warnings
cargo test --workspace --exclude gpui-proxy --locked
cargo test -p gpui-proxy --locked -- --test-threads=1
# 针对流首帧竞态连续压测 10 次无偶发失败：
1..10 | ForEach-Object { cargo test -p gpui-proxy-core-api --test service_transport_mock business_errors_map_to_http_status_and_log_stream_maps_events --locked --quiet; if ($LASTEXITCODE -ne 0) { throw "flaky on run $_" } }
git diff --stat 8ba516d..HEAD
git diff 8ba516d..HEAD -- Cargo.lock
```
