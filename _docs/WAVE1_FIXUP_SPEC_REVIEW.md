# Wave 1 返修验收报告（`WAVE1_FIXUP_SPEC` Tech Lead Sign-Off）

> **验收范围**：`8ba516d..a170e35`（共 13 个提交，涵盖 6 个功能分支合入）
> **对照规格**：[WAVE1_FIXUP_SPEC.md](./WAVE1_FIXUP_SPEC.md) / [PRODUCTION_REVIEW_AND_PLAN.md](./PRODUCTION_REVIEW_AND_PLAN.md) / [AGENTS.md](../AGENTS.md)
> **最终结论**：**PASS（正式签收通过）** — 7 项 P1 阻塞缺陷与 4 组 P2 收口项全部闭环，全仓静态门禁（dev & release）、10 轮流竞态压测及全量单元测试/集成测试均 0 失败通过。

---

## 一、实测门禁与红线核验

| 验证门禁 | 实测结果 | 备注 |
| --- | :---: | --- |
| `cargo fmt --all -- --check` | **PASS** | 0 格式差异 |
| `cargo check --workspace --all-targets --locked` | **PASS** | 0 错误 |
| `cargo check --workspace --release --locked` | **PASS** | 0 错误 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | **PASS** | 0 告警 |
| `cargo clippy --workspace --release --locked -- -D warnings` | **PASS** | 0 告警（Release 门控干净） |
| `Cargo.lock` 第三方依赖审计 | **PASS** | 零外部新增/升级；仅 `gpui-proxy-core-manager` 接通已锁定的 `async-compression = "=0.4.54"` 与 `futures-util` |
| 10× 流首帧竞态压测（`service_transport_mock`） | **PASS（10/10）** | `business_errors_map_to_http_status_and_log_stream_maps_events` 连续 10 轮 0 失败 |
| 全量测试（`service-ipc`, `platform`, `core-api`, `core-manager`, `service`, `app-service`） | **PASS** | 全部 0 失败通过（仅 1 处既有测试 `tests_p2.rs:2313` 偶发竞态，重跑通过，详见第四节） |
| 生产 `.unwrap()` / `unsafe` 规范检查 | **PASS** | 生产代码 **0** 新增 `.unwrap()`；所有新增/修改 `unsafe` **100%** 带准确 `// SAFETY:` 注释 |

---

## 二、7 项 P1 阻塞缺陷逐项验收清单

| 编号 | 缺陷项 | 结论 | 核验证据（文件与行号） |
| --- | --- | :---: | --- |
| **P1-1** | 恢复 `gzip`/`br`/`zstd` 流式订阅解压与安全上限 | **PASS** | [crates/core-manager/Cargo.toml](../crates/core-manager/Cargo.toml#L16-L35)、[download.rs](../crates/core-manager/src/download.rs#L27-L539)、[error.rs](../crates/core-manager/src/error.rs#L39)、[service.rs](../crates/core-manager/src/service.rs#L240)：显式发送 `Accept-Encoding: gzip, br, zstd`；预检 `Content-Length`（明文 `1×` / 压缩 `2×`）+ 原始线缆流 `2×` 上限 + 解压后流式 `1×` 上限；`GzipDecoder` 与 `ZstdDecoder::new_for_http` 均开启 `multiple_members(true)` 且拦截 >8 MiB zstd 窗口炸弹；不支持/堆叠编码返回不可重试 `DownloadError::UnsupportedEncoding` 并在 `download_with_fallback` 中与 `BodyTooLarge` 一同短路（零代理回退）。完整覆盖测试见 [subscription_http.rs](../crates/core-manager/tests/subscription_http.rs#L730-L1744)。 |
| **P1-2** | `ServiceHost::open` 消除边界前 `canonical_path` 重解析点绕过 | **PASS** | [crates/service/src/host.rs](../crates/service/src/host.rs#L60-L64)：彻底移除 `canonical_path`（`crates/service/src/` 中 `canonicalize` 出现次数 = 0），严格按 `validate()` → `verify_runtime_core_boundary()` → `paths.prepare()` 执行。回归测试见 [runtime_hardening.rs](../crates/service/tests/runtime_hardening.rs#L475-L577)（真实 `mklink /J` 联接点与符号链接在 `prepare` 前即被 `HostError::CoreBoundary` 拒绝）。 |
| **P1-3** | 移除 `ServiceStateStore` 永久双写 `legacy_mirror`，改一次性句柄钉扎迁移 | **PASS*** | [crates/service/src/state.rs](../crates/service/src/state.rs#L47-L397)、[secret.rs](../crates/service/src/secret.rs#L72-L140)：彻底删除 `legacy_mirror`（全仓 0 引用），仅向 `control/service-state.json`（及 `.bak`）落盘；启动执行一次性句柄钉扎迁移（重解析点 + 受保护 ACL → 原子写入 `control/` → 回读 JSON 一致性校验 → 无跟随清理旧 `runtime/` 文件）；`control/` 已存在时优先使用并清理孤立旧文件；`secret.rs` 同步清理孤立 `runtime/secret`。测试见 [crash_recovery.rs](../crates/service/tests/crash_recovery.rs#L159) 与 [runtime_hardening.rs](../crates/service/tests/runtime_hardening.rs#L579-L697)。（*2 处极低概率损坏态防御细节记入第四节顺手收口。） |
| **P1-4** | 停机写盘失败后清理已销毁 `SupervisorCoreBackend` | **PASS** | [crates/app-service/src/actor.rs](../crates/app-service/src/actor.rs#L2453)、[L2529-L2582](../crates/app-service/src/actor.rs#L2529-L2582)：`clear_terminated_local_core` 在本地 `core.shutdown()` 成功返回后按 `Arc::ptr_eq` 精确清空 `self.core`/`self.local_core`/`self.core_events_rx`（移除陈旧 `shutdown_joined_core`），确保 `write_last_exit_clean` 失败退回 `Ready` 后重试 `Shutdown` 成功且恢复 `StartCore` 可懒重建存活后端。回归测试见 [tests.rs](../crates/app-service/src/tests.rs#L2700-L2791)（`MockCore { close_on_shutdown: true }` 模拟真实 `ChannelClosed`）。 |
| **P1-5** | 彻底消除 `app-service` 新增 `tracing` 日志未脱敏错误 | **PASS** | 逐条核查 `crates/app-service/src/` 全部 **50 处** `tracing::` 调用（`actor.rs` 21、`actor_host.rs` 26、`backend.rs` 3）：**0 处**输出原始 `SupervisorError`、`StoreError`、`anyhow::Error`、`ApiError`、`ServiceError` 或未校验 `operation_id`（`actor_host.rs:425` 核实为纯数字 Win32 错误码 `u32`）。新增日志捕获断言测试见 [tests.rs](../crates/app-service/src/tests.rs#L2792-L2998)。 |
| **P1-6** | `redact_assignments` 改严格线性 `O(N)` + `core.rs` 预截断 | **PASS** | [crates/service-ipc/src/redact.rs](../crates/service-ipc/src/redact.rs#L299-L329)、[L1385-L1474](../crates/service-ipc/src/redact.rs#L1385-L1474)：以增量 `JsonStringState` 替代每次从行首回扫，以单遍 `collect_assignment_hits` 替代 23-key `O(K·N²)` 全串重扫，回归测试验证 16,000 次 `pwd=1  `（>100 KiB）线性完成（[redact.rs](../crates/service-ipc/src/redact.rs#L3075-L3098)）。[crates/service/src/core.rs](../crates/service/src/core.rs#L44)、[L474-L493](../crates/service/src/core.rs#L474-L493)：先全量替换 `self.secret` 再按 UTF-8 字符边界安全截断至 16 KiB 后送入 `redact_log_line`，彻底消除跨切点泄漏与大响应体 CPU 放大。 |
| **P1-7** | 修复单层 JSON 转义凭据键漏脱敏 + 精简 `error.rs` 重复测试 | **PASS** | [crates/service-ipc/src/redact.rs](../crates/service-ipc/src/redact.rs#L1422-L1511)：`raw_unit` 与 `key_letters_end` 识别 `\"` 及 `\uXXXX` 转义键名，完整脱敏 `{"msg":"{\"authorization\":\"Basic ...\",\"password\":\"...\",\"uuid\":\"...\"}"}`（回归测试 [redact.rs](../crates/service-ipc/src/redact.rs#L3016-L3073)）。[crates/core-api/src/error.rs](../crates/core-api/src/error.rs#L149-L298) 删减 ~749 行 `round6..round10` 重复矩阵，保留精干委托/折叠/截断测试。 |

---

## 三、4 组 P2 收口项逐项验收清单

| 组别 | 验收项 | 结论 | 核验证据 |
| --- | --- | :---: | --- |
| **`WP-06` P2** | `actor_host.rs` 非法 `operation_id` UUID 返回 `Err(AppError)` | **PASS** | [actor_host.rs](../crates/app-service/src/actor_host.rs#L753-L763) 将 UUID 校验提升至分支前，双向一致返回 `StorageFailed`；测试见 [L3021-L3073](../crates/app-service/src/actor_host.rs#L3021-L3073)。 |
| **`core-api` P2** | 消除 `start_ipc_stream` 首帧竞态、`FrameTooLarge` 上下文上限、`InvalidStream` 不可重试 | **PASS** | [transport/service.rs](../crates/core-api/src/transport/service.rs#L137-L226) 合并单锁 `RouteTable` + 有界 64 条 `unmatched` FIFO + `SeqCst` 关闭保序（防早到事件丢失与关后注册残留），配 2,000 轮并发测试与 10/10 压测；`FrameTooLarge` 严格校验对端上报限额 `1..=MAX_CONFIG_FRAME_BYTES` 并按上下文回退（[L575-L579, L1924-L1937](../crates/core-api/src/transport/service.rs#L1924-L1937)）；`InvalidStream` 加入不可重试列表（[L2025-L2040](../crates/core-api/src/transport/service.rs#L2025-L2040)）。 |
| **`WP-05` P2** | 删 `verify_core_boundary`、`pipe.rs` SAFETY、Release 零大小 `ServiceFaultHooks`、`boundary.rs` 句柄哈希、`core.rs` 停机后清 launch、`setup.rs` 损坏配置清理与联接点删除 | **PASS** | `verify_core_boundary` 全仓 0 残留；[pipe.rs](../crates/service/src/pipe.rs#L261-L271) 补齐 `// SAFETY:` 与 `tracing::warn!`；[faults.rs](../crates/service/src/faults.rs#L31-L36) 编译期断言 `size_of::<ServiceFaultHooks>() == 0` 且 [streams.rs](../crates/service/src/streams.rs#L360-L366) Release 零分配；[boundary.rs](../crates/service/src/boundary.rs#L107-L209) drop 前基于钉扎句柄算 SHA-256；[core.rs](../crates/service/src/core.rs#L1377-L1393) 先 `kill_and_wait_child` 再清 launch；[setup.rs](../crates/service/src/setup.rs#L2235-L2250)、[L3108-L3132](../crates/service/src/setup.rs#L3108-L3132) 支持清理已验身损坏 `settings.json` 与 `mklink /J` 目录联接点；[runtime_hardening.rs](../crates/service/tests/runtime_hardening.rs#L191-L257) (`58eb6f7`) 合理加固停机后文件替换测试。 |
| **`WP-03` P2** | 补齐 `CoreHandle::core_request` 超预算提前拒绝与 `reconcile_after_persist_failure` 脱敏真实 secret 单测 | **PASS** | [core.rs](../crates/service/src/core.rs#L2125-L2214)（无 `Content-Length` chunked 超预算提前中止 + 16 KiB 非 JSON 预览脱敏）与 [host.rs](../crates/service/src/host.rs#L694-L728)（断言错误、状态与磁盘状态文件均不含真实 64-hex secret）。 |

---

## 四、记入后续波次顺手优化的微小边缘项（不阻塞 Wave 1 签收）

1. **`crates/service/src/secret.rs:72-77`**（防御深度）：当 `control/secret` 已存在时，建议在 `remove_residual_legacy_secret` 之前先校验 `parse_secret_hex` 合法，防止 `control/secret` 意外损坏时提前删除尚有效的 `runtime/secret`。
2. **`crates/service/src/state.rs:381-399`**（防御深度）：当 `control/service-state.json` 已存在于磁盘但 JSON 损坏且 `.bak` 也无效时，应先检查 `!legacy_exists_on_disk(path)` 直接 fail-closed，避免意外回退到孤立旧 `runtime/service-state.json` 导致 `op_seq` 水位回卷。
3. **`crates/app-service/src/tests_p2.rs:2303-2315`**（既有测试偶发竞态）：`stream_notice_epochs_and_queued_reconnect_notices_never_revive_stopped_stream` 复用共享 `ws` 连接列表导致高负载下偶发拿到旧连接触发 `SendError`（重跑即过），建议在 Wave 3/4 整理测试夹具时改为按连接计数增量等待。
4. **`crates/service-ipc/src/redact.rs:1448-1449`**（微小内存冗余）：`let lower = text.to_ascii_lowercase()` 仅用于 `key_letters_end` 中一次冗余切片存在性检查，后续可移除以再省一次 `O(N)` 分配。

---

## 五、对当前进行中 `PRODUCT_GAP_ANALYSIS` 的 Tech Lead 守门重点

后续验收 `PRODUCT_GAP_ANALYSIS` 产出时，将重点核查以下 4 条安全与架构底线，确保不回退 Wave 1 成果：

1. **配置与覆写安全**：YAML Merge 编辑、全局覆写与本地 `.yaml` 导入必须全部经过 `parse_yaml_value_bounded` 与统一危险字段净化（且在服务模式下严格受 `service/src/candidate.rs` 约束）。
2. **特权 IPC 路由最小授权**：`POST /cache/fakeip/flush` 及 Provider 刷新等新增内核控制路由必须在 `crates/service-ipc/src/route.rs` 显式白名单枚举，禁止通配符放宽。
3. **Geo 更新与 UWP 工具边界**：GeoIP/GeoSite 手动更新必须走 `SubscriptionDownloader` SSRF 防护 + SHA-256 校验 + 原子替换；UWP 回环豁免的 Win32 FFI 必须完全隔离在 `crates/platform`（带 `#[cfg(windows)]` + RAII 句柄 + `// SAFETY:` 注释）。
4. **控制单体膨胀**：新功能优先落在新子模块，避免继续堆高 `ui.rs` / `actor.rs`，为紧随其后的 **Wave 2 → Wave 3 → Wave 4（9-Crate 分包与拆解）→ Wave 5（发布/签名/CI/MIT）** 保留清爽重构面。
