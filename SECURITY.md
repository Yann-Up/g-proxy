# Security Policy

GProxy 重视安全漏洞报告与本地特权边界保护。请优先使用本政策指定的私密渠道报告漏洞，避免在公开 Issue 中披露未修复的利用细节或敏感凭据。

## 支持的版本

| 版本 | 安全更新支持 |
| --- | --- |
| 最新 `main` 分支与最新正式 Release | 支持 |
| 更早的历史版本 | 不支持（请先升级到最新版本后复现确认） |

## 如何报告安全漏洞

- 首选：通过 GitHub 仓库的 **Security → Report a vulnerability**（Private vulnerability reporting）提交私密报告。
- 报告内容请尽量包含：受影响的版本 / commit、Windows 版本（10 或 11、x64）、运行模式（普通模式 / TUN 服务模式）、复现步骤、预期与实际行为、影响范围，以及脱敏后的日志或配置片段。
- 请在报告前**自行脱敏**：不要附带真实的 `Authorization` Bearer secret、内核控制面 secret、订阅 URL 的 query 参数或凭据路径、节点密码 / UUID、个人令牌或证书私钥。
- 响应节奏（尽力而为）：我们会在收到报告后尽快确认并开始评估；修复完成前请给维护者合理的协调披露时间，未经协调请勿公开 PoC。

## 安全边界与敏感信息保护

- **内核 secret 隔离**：服务模式下的 mihomo 内核控制面 secret 绝不发送至 UI；UI 与服务之间通过本地命名管道通信，并实施帧长度上限、授权 SID ACL、严格反序列化、幂等控制与脱敏。
- **回环控制面**：mihomo `external-controller` 仅绑定 `127.0.0.1:<port>`；loopback 控制面请求使用直连 TCP（不走系统代理、不跟随 3xx、带超时与响应大小上限）。
- **订阅与解析安全**：订阅下载 `reqwest` 固定 `.no_proxy()`，并具备重定向深度、响应体大小与 YAML 解析深度限制以及 SSRF 防护；日志、错误文案与 UI 预览严禁泄露 `Authorization`、secret、节点凭据或订阅 URL 的 query/凭据路径。
- **SYSTEM 服务边界**：SYSTEM 服务仅运行管理员受保护目录中的程序与配置，拒绝用户可写路径、任意路径与重解析点（ReparsePoint），且不操作用户 `HKCU`。
- **原生安装器审计与退出码**：原生安装器进入提权执行流程后的报告默认写入受保护审计日志 `ProgramData\gpui-proxy\service\logs\last-service-setup.json`（pinned 目录链校验、原子替换、运行时 DACL 仅 SYSTEM/Administrators）；`EXIT_NOT_ELEVATED`（退出码 `70`）等未建立安装上下文的早期拒绝仅走 `--result-path` / stdout `SERVICE_SETUP_RESULT` 输出，绝不触碰生产审计目录或 ACL。`ShellExecuteW("runas")` 成功仅表示拉起提权进程，安装结果始终以 SCM 服务状态回读为准。
- **供应链固定**：mihomo 内核版本与 zip/exe SHA-256、meta-rules-dat 不可变 commit SHA 与各 Geo 文件 SHA-256+size、便携 NSIS 版本与 zip SHA-256 唯一真源为 `packaging/core-pins.json`。禁止改用可变的 `latest` 标签或在线 `.sha256sum` 覆盖固定值。
- **许可证与依赖策略**：`deny.toml` 定义 MIT 兼容的许可证白名单与已记录的传递依赖多版本策略。

## 贡献者安全测试红线

- 未经明确许可，绝不运行 `--ignored` 测试（例如 `live_registry`、`live_sysproxy` 会写真实注册表 HKCU 和系统代理），绝不运行真实安装器 / 卸载器，绝不触发 UAC 或真实 SCM 变更。
- 打包测试 `packaging/tests/test-packaging.ps1` 仅在临时目录使用隔离 `ServicePaths` 根目录、mock 后端与假签名钩子；测试中绝不使用真实证书签名、不安装或卸载真实服务。
