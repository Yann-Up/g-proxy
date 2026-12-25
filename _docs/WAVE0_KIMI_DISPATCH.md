# Wave 0 派单指令（Kimi Code 执行书：`WP-01` + `WP-02`）

> 总蓝图参考：[PRODUCTION_REVIEW_AND_PLAN.md](./PRODUCTION_REVIEW_AND_PLAN.md)
>
> **总约束**：
> - 严格遵守仓库根目录 `AGENTS.md` 所有红线。
> - 仅修改本工单明确列出的范围，**不要修改 `Cargo.lock` 或引入/升级任何依赖**。
> - 严禁运行 `--ignored` 测试或触碰真实宿主机 HKCU / 系统代理 / 安装器。
> - 必须在 Windows PowerShell / CMD 中执行 `cargo`（禁止在 Git Bash 中编译）。

---

## 任务一：`WP-01` — 修复基线 Clippy 失败与仓库/测试卫生

1. **修复 `main` 上 `clippy -D warnings` 失败**：
   - `crates/app/src/p2_views.rs:2481`：将 `format!("（仅展示前 10 个）")` 改为 `"（仅展示前 10 个）".to_string()`。
2. **清理硬编码开发者绝对路径并统一测试内核环境变量**：
   - 删除以下 4 处的 `r"D:\Work\g-proxy\..."` 硬编码回退：
     - `crates/app/src/tests_tun.rs:1112, 1131`
     - `crates/app-service/tests/real_service_switch.rs:59`
     - `crates/core-api/tests/service_transport_host.rs:30`
     - `crates/service/tests/common/mod.rs:56`
   - 统一按 `GPUI_PROXY_TEST_CORE` → `GPUI_PROXY_TEST_CORE_PATH`（向后兼容别名）→ 基于 `CARGO_MANIFEST_DIR` 定位 `resources/core/mihomo.exe`（对于 `gpui-proxy-service.exe`，优先使用 `CARGO_BIN_EXE_*` 或 `current_exe()` 同级目录推导）。
   - 修复 `crates/core-manager/tests/supervisor_real_core.rs:808`：将相对路径 `"target/live-test/..."` 改为使用 `tempfile::tempdir()`（或在工作区根 `target/live-test`），避免在 `crates/core-manager/target/` 残留未追踪目录，并清理本地已残留的 `crates/core-manager/target/` 目录。
3. **清理冗余追踪产物与补全 `.gitignore`**：
   - 删除重复追踪文件 `generated-images/gpui-proxy-logo.png`（与 `crates/app/assets/gpui-proxy-logo.png` SHA-256 相同），并移除 `scripts/package.ps1:364` 中对该路径的回退引用。
   - 从 git 索引移除 `.openidea/.gitignore`（`git rm --cached` 或删除，并保留本地忽略规则）。
   - 在根目录 `.gitignore` 中补充 `/resources/core/geo-provenance.json`、`/.openidea/`、`/.tower/`。
4. **修正 `AGENTS.md` 文档漂移**：
   - 将第 2 节表格中 `Package / Lib` 列补全真实 Cargo package 名（`gpui-proxy-core-api`、`gpui-proxy-core-manager`、`gpui-proxy-service`、`gpui-proxy-service-ipc`），确保 `cargo clippy -p <pkg>` 可直接复制运行；同步第 4 节说明 `GPUI_PROXY_TEST_CORE`（兼容 `GPUI_PROXY_TEST_CORE_PATH`）。

---

## 任务二：`WP-02` — 修复已发版安装/升级/提权 3 个 P0 缺陷

1. **修复 `packaging/process-control.ps1:84-90` 注册表值查询错误**：
   - `gpui-proxy.nsi:380` 将值 `"InstallDir"` 写在 `HKCU\Software\gpui-proxy` 下，而 `process-control.ps1:86` 误写为 `[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy\InstallDir', '', $null)`（恒返回 `$null`）。
   - 修正为 `[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\gpui-proxy', 'InstallDir', $null)`。
2. **修复 `packaging/nsis/gpui-proxy.nsi` 升级误删 `clash://` 注册与不安全清理**：
   - 在 `.onInit`（约 `L191`）中回读 `HKCU\Software\Classes\clash\shell\open\command`：若匹配 `"$OldAppExePath" "%1"` 或 `"$AppExePath" "%1"`（与自启检测对称），则预置 `$OptRegisterClash` 为 `${BST_CHECKED}`，避免交互或 `/S` 静默升级清空用户的 `clash://` 注册。
   - 将 `CleanOwnedClashRegistration`（`L149-158`）的递归 `DeleteRegKey HKCU "Software\Classes\clash"` 改为仅删除自有键值 + 逐级 `DeleteRegKey /ifempty`，禁止误删外来子键；对齐友好名为 `"URL:clash subscription protocol"`（与 `crates/platform/src/deeplink.rs:335` 一致）；移除无处读取的废弃键值 `ClashProtocolRegistered`（`L371`）。
   - 在 `L604` 执行 `RMDir /r "$AppHome"` 前校验 `$AppHome` 不是重解析点/NTFS 联接点，若是则拒绝递归删除并记录明确提示。
3. **修复 Over-The-Shoulder (OTS) UAC 导致普通用户被锁死服务管道的问题**：
   - `crates/app/src/tun.rs:58-60` 与 `packaging/service-uninstall.ps1:264` 调用 `gpui-proxy-service-setup.exe` 执行安装/修复/升级时，从当前非提权用户上下文显式传入 `--authorized-user-sid <current_user_sid>`。
   - `crates/service/src/setup.rs:1446-1452`：对传入的 `--authorized-user-sid` 做严格 SID 合法性校验（拒绝非法/空/非用户 SID）；当未传入该参数的新装场景时，优先尝试解析当前活跃控制台会话 `explorer.exe` 的属主 SID，再回退到 `current_user_sid()`，防止标准用户在 UAC 弹窗输入管理员凭据后被服务管道 `ACCESS_DENIED` 锁死。
4. **补充隔离回归测试**：
   - 在 `packaging/tests/test-packaging.ps1`、`crates/service/tests/setup_installer.rs` 与 `crates/app` 单测中补充上述 3 项的定向回归测试（全部隔离在临时目录或纯逻辑校验，严禁修改真实 HKCU）。

---

## 交付与验证要求（全部通过后汇报给 Leader 验收）

建议拆为 2 个独立提交：
1. `chore: fix baseline clippy and test workspace hygiene (WP-01)`
2. `fix(packaging,service): fix registry lookup, upgrade clash protocol retention and OTS UAC SID (WP-02)`

在 Windows PowerShell 中依次执行并贴出完整输出：

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# 如 crates/app 偶发并发测试竞争，补充：
cargo test -p gpui-proxy --locked -- --test-threads=1
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1
git status -sb
git diff --stat main
```
