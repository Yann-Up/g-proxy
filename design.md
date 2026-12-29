# design

# 原生代理客户端设计文档（代号：gpui-proxy）

- 文档版本：v1.1（2026-12-23，评审重构版）
- 目标读者：开发者本人、在新电脑上接手的开发者或 AI 编码助手
- 文档性质：自包含实施蓝图。仅带这一个 Markdown 文件即可在新电脑上从零搭建工程并完成 P0\~P3 开发。

## 文档状态索引（WP-18 质量与文档治理，2026-12-27）

> 本文档为项目早期自包含设计蓝图，部分章节描述的是 P0 起点或初版结构。**代码与当前 `Cargo.toml` / `Cargo.lock` 始终优先于文档**；工程约束与安全红线以 `AGENTS.md` 为准，开发、测试与发布入口以 `README.md` 为准。下表标注各章节的现行有效程度与已演进内容：

| 章节 | 状态 | 说明与演进落点 |
| --- | --- | --- |
| §1 背景与产品目标 | 现行有效（品牌名演进） | 产品目标与范围边界不变；对外展示品牌已统一为 **GProxy**，内部 exe/服务/注册表/数据目录标识仍为 `gpui-proxy*` |
| §2 关键决策（D1–D9） | 现行有效 | GPUI 固定版本、mihomo sidecar、Job Object、TUN/系统代理互斥、YAML Merge、单 Actor、原子写与 `serde_norway` 均有效；工具链固定为 `1.100.1` |
| §3 总体架构 | 基本现行有效 | 进程拓扑与 sidecar 模型有效；跨 crate 边界与宿主切换细节以 `AGENTS.md` §2 及 9-crate workspace 为准 |
| §4 技术选型与依赖清单 | 部分已演进 | `gpui-kit`/`tokio`/`async-channel`/`serde_norway` 有效；`core-api` 控制面已改为自有直连 `http1` 与 `ws_client` 传输（普通依赖不再用 `reqwest`/`tokio-tungstenite`）；未采用 `winreg`/`auto-launch`/`muda`/`directories`/`chrono`，Windows API 统一使用 `windows-sys`；以 `Cargo.lock` 为准 |
| §5 配置与订阅流水线 | 核心规则现行有效，模块归属已演进 | Merge、候选事务与订阅元数据规则有效；`link_parse`、归一化、预览、`ProfileStore`/`ProfileService` 已拆至 `crates/subscription`，`core-manager` 仅保留 Merge/事务/存储与元数据对账回调 |
| §6 mihomo Sidecar 生命周期管理 | 现行有效 | 普通模式 Supervisor + Job Object 守护有效；TUN 内核由 SYSTEM 服务托管（§10.4），目录与 IPC 细节以 `core-manager`/`service` 代码为准 |
| §7 mihomo 控制面 API 映射表 | 现行有效（传输实现演进） | API 路径与语义映射有效；底层实现位于 `core-api/src/http1.rs`、`ws_client.rs` 与 `transport/`（Local / Service 传输分离） |
| §8 数据模型与存储格式 | 基本现行有效 | JSON 元数据与原子替换原则有效；字段与 schema 演进以 `core-manager`、`subscription` 存储代码为准 |
| §9 UI 设计与状态管理 | 部分已演进 | Actor + Entity + 有界通道与 GPUI 线程模型原则有效；`crates/app/src` 已模块化拆分为 `shell/`、`pages/`、`state/`、`components/`、`tun/` 等，不再是早期扁平文件 |
| §10 Windows 平台集成细节 | 服务契约有效，安装栈已演进 | 系统代理安全备份/恢复、托盘、深链及 §10.4 服务特权/路径/IPC 契约有效；服务安装/修复/升级/卸载已统一为原生 `gpui-proxy-service-setup.exe`（旧 `packaging/service-setup.ps1` 与 `gpui-proxy-service-setup.nsi` 已废止删除），审计日志与 `EXIT_NOT_ELEVATED`(70) 规则见 `AGENTS.md` §3 |
| §11 安全与健壮性要求 | 现行有效 | 另叠加 `AGENTS.md` §3 的敏感信息脱敏、不可变 Geo pin、原生 PE 元数据一致性与跨平台隔离红线 |
| §12 工程代码结构 | 已演进 | 当前为 **9 个 crate**（新增/拆出 `service-ipc`、`service-setup`、`subscription`）；目录结构以仓库代码与 `AGENTS.md` §2 表格为准 |
| §13 开发环境要求 | 部分已演进 | 工具链已锁定 `1.100.1`（`rust-toolchain.toml`）并强制 MSVC；标准验证命令与宿主机保护以 `AGENTS.md` §4 和 `.github/workflows/ci.yml` 为准，新增 `[workspace.lints]`、`rustfmt.toml`、`clippy.toml`、`deny.toml` |
| §14 编译配置与打包发行 | profile 有效，打包流程已演进 | 根 `[profile]` 配置一致；NSIS 打包统一使用 `scripts/package.ps1` 与 `packaging/core-pins.json`（固定 mihomo、不可变 commit Geo、便携 NSIS 3.11），品牌为 `GProxy`，支持静默开关与可选 Authenticode 签名及 `SHA256SUMS.txt` 6 产物 `-VerifyOnly` 校验 |
| §15 错误处理、日志与测试计划 | 原则现行有效 | 测试分层与脱敏原则有效；现行质量门禁命令与宿主机保护以 `AGENTS.md` §4 及 CI 为准；历史验证记录已从 `crates/app/VERIFICATION.md` 归档至 [`_docs/archive/VERIFICATION.md`](_docs/archive/VERIFICATION.md) |
| §16 分期里程碑与完成标准 | 历史规划（主体已完成并演进） | P0–P3 主体能力已落地并经历 Wave 0–5 修复与治理；发布工程化与质量门禁以 WP-16 / WP-17 / WP-18 落地状态为准 |
| 附录 A：初始 Cargo 文件 | 历史起点参考 | P0 单 crate 脚手架示例，**不可直接覆盖**当前 workspace 根 `Cargo.toml` 或 `Cargo.lock` |
| 附录 B：节点分享链接解析要点 | 现行有效 | 实现位于 `crates/subscription/src/link_parse/`（`ss`/`trojan`/`vmess`/`vless`） |
| 附录 C：参考资料链接 | 参考性有效 | 内核、Geo 与 NSIS 的具体版本、不可变 URL 与 SHA-256 唯一真源为 `packaging/core-pins.json` |
| 附录 D：新电脑 AI 启动提示词 | 已演进 | 请以 `README.md` 与 `AGENTS.md` 作为新环境启动入口（包含 PowerShell 执行 cargo、`--locked` 与禁止 `--ignored` 宿主机保护约束） |

---

---

## 1\. 背景与产品目标

### 1.1 动机

现有主流 Clash 系 GUI 客户端（Clash Verge Rev、Mihomo Party、FlClash 等）展示层均基于 WebView（或 Electron），常驻 UI 内存普遍在 80~~400MB 区间，冷启动慢、安装包体积大（100~~200MB+）。

使用 **Rust + GPUI（Zed 团队的 GPU 加速原生 UI 框架）** 构建展示层，配合独立的 **mihomo** 代理内核（sidecar 子进程，不作为 UI 内嵌库），目标实现：

- UI 常驻内存压到几十 MB 量级，冷启动快，无 WebView 运行时依赖。
- 原生 GPU 渲染（Windows 走 DirectX 11），大连接列表、实时速率曲线流畅不卡。
- 普通模式兼容常见 Clash / mihomo YAML 订阅与核心操作；服务模式对任意本地路径等高级能力应用 §10.4 的特权边界，并明确报告不兼容项。
- 安装包控制在约 30\~45MB（含内核与 GeoIP/GeoSite 数据）。

> 内存预期说明：UI 层降低常驻内存是待基准验证的目标，不能仅由“原生 UI”推导。mihomo 内核仍有独立的 Go 运行时与连接开销；评估时分别记录 UI、内核和服务进程，并注明硬件、版本、连接数与 TUN 状态。

### 1.2 目标平台

- 第一阶段：**Windows 10 / Windows 11（x86_64）**。
- 架构预留：系统代理、自启、提权服务等平台相关代码隔离在 `platform` 模块内（用 `trait` 抽象），便于后续扩展 macOS / Linux，但首版不投入跨平台联调。

### 1.3 明确非目标（首版不做，避免范围膨胀）

- 不自己实现代理协议栈，不把 Go 内核通过 cgo/FFI 嵌进 Rust 进程。
- 首版不接 sing-box 双内核，不为不同代理内核抽象统一 trait。`LocalTransport` / `ServiceTransport` 只适配同一 mihomo 的运行宿主，可使用 enum 分发。
- 首版不做内嵌 JS 脚本覆写引擎（见 §5.2 决策）。
- 首版不做云端账号同步、多人协作、内置翻墙机场售卖等周边功能。
- 软件本身是中性的网络工具；使用者在部署/运行环境应遵守所在组织与当地的网络使用政策（公司电脑尤其注意 IT 管理规定）。

---

## 2\. 已确定的关键决策（默认值，可直接按此开工）

| 编号 | 决策项 | 默认选择 | 理由 / 备注 |
| --- | --- | --- | --- |
| D1 | UI 技术栈 | Rust + `gpui-kit = "=1.1.0"`（内部对齐上游 `gpui = "=0.3.0"`），提交 `Cargo.lock` | 单 crate 引入 GPUI 与组件，避免依赖两份 gpui 导致 `Window`/`Context` 类型不匹配；P0 验证后记录并固定实际 Rust 工具链版本 |
| D2 | 代理内核 | mihomo（Go 二进制 sidecar），默认使用 Windows amd64 通用变体（非 v3，避免老 CPU 无 AVX2 触发非法指令） | 兼容现有 Clash 订阅生态；内置二进制进安装包，锁定版本，不做首启强制联网下载 |
| D3 | 运行模式（P1） | 系统代理（mixed-port）+ mihomo 由 UI 直接托管子进程；普通模式子进程加入 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job | 无需管理员权限；UI 崩溃时内核随 Job 句柄关闭而退出，避免孤儿内核继续占用端口 |
| D4 | 运行模式（P3 TUN） | SYSTEM 服务从受保护目录运行 service/core；UI 经受控命名管道访问，服务独占内核 secret；TUN 与系统代理互斥 | 日常开关 TUN 零 UAC；服务安装、服务组件升级与卸载需要提权。服务不接受任意路径，也不操作用户 HKCU |
| D5 | 覆写能力 | YAML Merge（深合并 + 确定的列表插入语义），不支持 JS Script | 覆盖常见场景；应用拥有的安全字段在所有 Merge 之后强制写回 |
| D6 | 节点来源 | 订阅链接为主；同时支持手动粘贴单节点分享链接（`ss://`、`vmess://`、`trojan://`、`vless://`）存为本地配置 | 不支持的传输或插件必须显式跳过并报告，禁止删掉必要参数后把节点当作可用来导入 |
| D7 | 异步与线程 | GPUI 前台 executor 管 UI；独立 tokio multi-thread runtime（2 worker 线程）；单一后台 actor 串行处理共享状态变更；有界 `async_channel` 传递事件 | 配置、端口、生命周期操作不能绕过 actor；每个内核实例带 `core_generation`，丢弃旧实例的迟到事件 |
| D8 | 本地持久化 | JSON 元数据 + 版本化 YAML `config_generation`；同目录临时文件 flush 后原子替换，不上 SQLite | 当前配置只读保留，候选配置验证成功后提交；active 本身就是最近可用版本，首次 bootstrap 走独立引导路径 |
| D9 | 配置 YAML 库 | `serde_norway`（`serde_yaml` 官方已归档停更） | 维护活跃，API 兼容；下载和解析均设置大小、深度与执行边界 |

---

## 3\. 总体架构

### 3.1 进程拓扑

```text
┌─ UI 进程 gpui-proxy.exe（普通用户权限，常驻托盘）──────────────────────────┐
│  views/ ↔ 领域 Entity + cx.notify()                                       │
│                 ↕ 有界 UiEvent / Command                                  │
│  AppActor（串行提交共享状态变更，tokio runtime，2 worker 线程）             │
│    ├─ ProfileService   下载、解析、Merge、候选提交与原子元数据              │
│    ├─ SysProxyManager  系统代理备份、应用写入快照与安全恢复                │
│    ├─ CoreSupervisor   普通模式 Child + Job + core_generation 状态机           │
│    └─ MihomoClient     统一业务 API                                       │
│          ├─ LocalTransport：REST/WS → 普通模式 mihomo                     │
│          └─ ServiceTransport：长度前缀 IPC → P3 服务                      │
└─────────────┬──────────────────────────────────────────┬────────────────┘
              │ spawn + Job（普通模式）                   │ 命名管道（P3）
   ┌──────────▼──────────┐                  ┌────────────▼──────────────────┐
   │ 用户权限 mihomo.exe │                  │ gpui-proxy-service.exe         │
   │ 位于用户 Core 目录   │                  │ SYSTEM；位于管理员可写目录     │
   └──────────┬──────────┘                  │ 独占 Child、配置提交与 secret  │
              │                             └────────────┬──────────────────┘
              │                                          │ spawn + REST/WS
              │                             ┌────────────▼──────────────────┐
              │                             │ 受保护目录中的 mihomo.exe     │
              │                             └────────────┬──────────────────┘
              └──────────────┬───────────────────────────┘
                             ▼
              各自绑定 127.0.0.1:<ctrl_port> + 独立强随机 secret
              服务模式 secret 不下发 UI，配置重载只能经服务校验
```

### 3.2 为什么内核用 sidecar 而不是嵌入式

- 协议兼容零维护成本：Reality、Hysteria2、TUIC、WireGuard 等出站协议由 mihomo 上游跟进。
- 故障隔离：内核崩溃或配置错误退出时 UI 仍在，能展示错误日志并一键回滚/重启。
- 升级边界清晰：普通组件替换二进制后重启/热重载；服务组件统一走提权安装器。
- 跨语言边界只走本机回环 HTTP/WS，不使用 Go FFI/cgo，构建链干净。

---

## 4\. 技术选型与依赖清单

### 4.1 UI 与组件

- `gpui-kit = "=1.1.0"`（默认 feature `gpui-pre` 对齐官方 `gpui = "=0.3.0"`；默认开启 component 与图标资源 `assets`）。

  - 应用仓库提交 `Cargo.lock`。P0 首次验证时记录 `rustc --version --verbose`，随后把 `rust-toolchain.toml` 的 channel 固定为实际验证版本；升级 GPUI、gpui-kit 或 Rust 都作为独立变更重新验证。
  - 如确需直接调用未由 `gpui_kit` 重导出的 GPUI API，必须严格对齐 `gpui = "=0.3.0"`，禁止混用 git rev 或不同来源的 `gpui-pre` 包。
  - 直接使用 `use gpui_kit::*;` 引入 `Render`、`Window`、`Context`、`div`、`WindowOptions` 等；`gpui_kit::application()`、`gpui_kit::init(cx)`、`gpui_kit::open_window(...)` 为官方入口。

### 4.2 各模块推荐 crate

| 用途 | crate | 说明 |
| --- | --- | --- |
| 异步运行时 | `tokio`（features: `rt-multi-thread`, `macros`, `time`, `sync`, `net`, `io-util`, `process`, `fs`） | 固定 2 worker 线程，独立 OS 线程上 block_on 运行 |
| UI↔后台桥接 | `async-channel` | 只使用有界 channel，在 GPUI `cx.spawn` 中按批次和容量策略消费 |
| HTTP 客户端 | `reqwest`（default-features 关闭或 rustls，timeout 配置齐全） | 订阅下载、REST 控制；禁用自动环境代理或显式指定代理，避免控制回环请求被系统代理劫持 |
| WebSocket | `tokio-tungstenite` | `/traffic`、`/logs`、`/memory` 推送，带 `Authorization: Bearer <secret>` 请求头 |
| 序列化 | `serde`（derive）、`serde_json`、`serde_norway` | 配置合并使用 `serde_norway::Value` 深合并 |
| 订阅分享链接解析 | `base64`、`url`、`serde_json` | 手写解析器（见附录 B），不引入重型第三方解析库 |
| Windows 注册表 / API | `winreg`、`windows-sys` | WinInet 刷新，以及 Job Object、进程、文件替换、管道 ACL 等所需 feature；按实际 API 逐项开启，不使用无界 feature 集合 |
| 托盘与菜单 | `tray-icon`、`muda` | 托盘图标与原生右键菜单 |
| 单实例与自启 | `single-instance`、`auto-launch` | 防双开抢端口；注册表 Run 键开机自启 |
| 命名管道（P3） | `windows-sys` 或 `interprocess`，配合 tokio | 长度前缀 JSON、请求 ID、帧上限、超时、授权 SID ACL 与拒绝远程客户端；控制请求和事件流统一由 `ServiceTransport` 封装 |
| 错误与日志 | `anyhow`、`thiserror`、`tracing`、`tracing-subscriber`、`tracing-appender` | UI 进程自身运行日志写滚动文件，方便排查 |
| 其他工具 | `directories`、`uuid`、`rand`、`sha2`、`chrono` | UUID 仅用于对象、配置和内核实例 ID；`rand::rngs::OsRng` 生成 secret；SHA-256 标识候选配置与分发资源 |

> HTTP 控制客户端注意事项：连接 `127.0.0.1` 的 `external-controller` 时，务必给 reqwest Client 配置 `.no_proxy()`（不读取 HTTP_PROXY 环境变量），否则用户开启系统代理或环境变量代理后，`/proxies`、`/configs` 请求可能被送进代理隧道导致 502/超时。这是常见隐蔽 bug。

---

## 5\. 配置与订阅流水线（核心业务）

### 5.1 总体原则

**订阅源、Merge 草稿和运行配置分别版本化，当前有效版本不可原地覆盖。** 下载内容先进入暂存区；解析、规范化、合并和语义校验全部通过后，才生成不可变候选版本。运行内核只加载候选路径，提交成功后才推进当前版本指针。

```text
远程响应暂存 / 本地分享链接
    ↓ 解码、规范化、大小与结构校验
profiles/<id>/revisions/<source_revision>.yaml（不可变源版本）
    + 应用基础默认值
    + 用户全局设置
    + 当前订阅 Merge
    + 应用拥有的公共强制字段（见 §5.2）
    ↓
runtime/candidates/<operation_id>.yaml（不含运行宿主 secret 的语义候选）
    ↓ 单一 AppActor 串行应用
普通模式：本地注入控制器/secret，生成最终 YAML、config_generation 与 SHA-256
服务模式：发送语义候选，由服务重写受控路径并注入控制器/独立 secret，
          再生成服务侧最终 YAML、config_generation 与 SHA-256
    ↓
健康检查通过 → 原子提交 active/source_revision/settings 快照
失败或崩溃 → 保留原 active；必要时用原 active 恢复
```

一次应用操作携带 `{operation_id, op_seq, profile_id, source_revision, settings_revision, merge_hash}`。`operation_id` 是 UUID 幂等键，`op_seq` 是 actor 持久化的单调递增 u64；`config_generation` 是宿主对**最终写盘字节**分配的 UUID，`config_sha256` 对同一字节计算；`core_generation` 是宿主为每次进程启动分配的 UUID。任何端口或最终 YAML 字节变化都必须产生新的 `config_generation`，禁止原地修改同名文件。

actor 按 `op_seq` 顺序完成整个事务。尚未开始的同类配置操作可以合并为最新设置；已经 Apply 的操作执行到 Commit/Reject 后才处理下一项。UI 只展示最新 `op_seq` 的结果，但内核提交顺序始终与 actor 顺序一致。

### 5.2 深合并、列表与字段所有权

将各层解析为 `serde_norway::Value`（Mapping 树），按“源版本 → 基础默认值 → 全局设置 → 订阅 Merge → 应用最终强制层”的顺序处理：

1. **类型不同，或双方均为标量/Sequence**：高层值整体替换低层值。
2. **双方均为 Mapping**：递归合并，保留未被覆写的低层键。
3. **普通顶层 Sequence**：整体替换。
4. **顶层扩展指令**：最终配置中剔除这些指令键。

   - `prepend-rules`：插入 `rules` 最前面。
   - `append-rules`：若现有最后一条规则是 `MATCH` 或 `FINAL`，插入该兜底规则之前；否则追加到末尾。
   - `prepend-proxies` / `append-proxies`、`prepend-proxy-groups` / `append-proxy-groups`：插入对应列表首尾。
   - 插入代理或策略组时，先删除低层同名项，再插入高层项，使高层的内容与位置同时生效。同一层不同指令出现同名项、单个指令内出现重复 `name`，均作为配置错误报告，不猜测优先级。
   - 合并后校验顶层类型、端口范围、代理和策略组静态引用；动态 provider 节点名称不在本地静态校验中强行展开。

**Merge 示例：**

```yaml
prepend-rules:
  - DOMAIN-SUFFIX,company.com,DIRECT
append-rules:
  - DOMAIN-SUFFIX,example.org,Proxy
dns:
  nameserver:
    - 223.5.5.5
```

应用最终强制层的字段所有权如下，避免 UI 状态、Merge 与真实运行配置互相矛盾：

| 字段 | 最终所有者 | 规则 |
| --- | --- | --- |
| `external-controller`、`secret` | 当前运行宿主 | 普通模式由本地 Supervisor 注入；服务模式由服务注入。始终绑定 `127.0.0.1`，两种模式使用不同 secret |
| `mixed-port`、启用的 `port` / `socks-port` | 应用设置 | Merge 中这些值被忽略并给出提示；候选成功后才持久化新端口 |
| `allow-lan`、`bind-address` | 应用设置 | `allow-lan=false` 时仅监听回环；开启时按应用模板监听并使用 §10.1 的警告与防火墙边界 |
| `mode` | 应用设置 | 重载与托盘/UI 切换均通过 actor，成功后回读实际值 |
| `tun.enable`、`tun.stack`、TUN 必需的 `dns.enable` / `dns-hijack` | TUN 管理器 | 开关与 DNS 强制项见 §10.4；其余 DNS 和 TUN 字段仍可按层合并 |

### 5.3 订阅拉取与规范化

- 请求头使用 `User-Agent: mihomo`；连接超时 10s，总超时 30s。只接受 `http`/`https`，限制重定向次数，并以流式读取限制解压后的响应体最大 5MiB，超限即取消。
- 直连客户端、系统控制客户端和代理回退客户端分别构建：控制客户端固定 `.no_proxy()`；订阅第一次直连，失败后若内核健康，才使用 `http://127.0.0.1:<mixed_port>` 重试。两个尝试共用一次操作的取消信号。
- 下载只写暂存文件，成功解析前不替换当前源版本。响应格式按以下顺序识别：

  1. 按 UTF-8 YAML 解析。若顶层为 Mapping 且包含 `proxies`、`proxy-providers`、`proxy-groups`、`rules` 等 mihomo 配置字段，即按 YAML 配置处理；仅含 `proxy-providers` 的配置同样合法。
  2. YAML 为标量或解析失败时，去除首尾空白后尝试 **base64 / base64url** 解码。解码结果按行解析分享链接，生成 `proxies`、名为 `Proxy` 的 `type: select` 默认策略组和最小 `rules: [MATCH,Proxy]`。
  3. 不支持的链接或必要插件不能静默丢弃参数。逐条记录错误，导入结果明确显示成功/跳过数量；全部失败时不产生新源版本。

- 分享链接和 base64 订阅导入后也保存为规范化 YAML 源版本；UI 的“查看原始文件”展示该规范化版本，远程原始字节仅在暂存阶段使用。
- 响应头大小写不敏感：

  - `subscription-userinfo`：解析 `upload`、`download`、`total`、`expire`；`total=0` 表示未知或不限量，`expire=0` 表示未提供到期时间，UI 不显示伪造的 1970 年日期。
  - `profile-update-interval`：小时数，用户显式设置优先。
  - `profile-title`：支持纯文本和 `base64:...`，解码后必须验证 UTF-8。
  - `content-disposition`：支持 `filename*=UTF-8''...`，作为备用名称。

- 自动更新调度只负责向 actor 提交刷新命令。同一订阅不能并发刷新；激活订阅的新源版本只有在对应 `config_generation` 提交成功后才成为 `active_revision`，失败时继续展示旧版本为当前可用版本。

### 5.4 候选应用、提交与故障恢复

每个运行宿主各有一份提交记录：普通模式位于 `<AppHome>/runtime/state.json`，服务模式位于服务的受保护 runtime 目录；服务模式下以服务记录为准。**active 就是最近验证可用配置（last-known-good）**，不再维护一个总会与 active 同步的冗余 last-good 指针。

```text
active_config_generation: Option<config_generation>
active_config_sha256: Option<sha256>
committed_metadata: None | {
  operation_id, op_seq, profile_id: Option, source_revision: Option,
  settings_revision, core_settings_snapshot, actual_mixed_port,
  actual_controller_port, merge_hash
}
pending: None | {
  operation_id, op_seq, config_generation, previous_active: Option<config_generation>,
  config_sha256, profile_id: Option, source_revision: Option,
  settings_revision, core_settings_snapshot, merge_hash, recovery_error: Option
}
last_operation: { operation_id, op_seq, status, config_generation: Option, error: Option }
```

`core_settings_snapshot` 包含本次提交需要的完整内核相关设置值（端口、模式、日志、allow-lan、TUN/DNS 等），而不只是一个 revision 数字。Commit 后如果 `settings.json` 或 `profiles.json` 尚未协调就崩溃，启动时用该快照重放内核设置，并写入 `active_profile_id` / `active_revision`；UI 偏好和非内核字段不被回滚。

首次启动没有订阅时，`profile_id=null`、`source_revision=null`、`profiles.json.active_profile_id=null`，使用以下最小 DIRECT 模板，再叠加应用强制字段：

```yaml
proxies: []
proxy-groups:
  - name: Proxy
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,Proxy
```

执行协议：

1. **Prepare**：运行宿主完成最终强制层和路径改写后，才分配 `config_generation` 并计算最终字节的 SHA-256。在同目录临时文件写完、`sync_all`，再 rename 为 `<config_generation>.yaml`；目标 ID 已存在时报告冲突，禁止覆盖。语义候选按 UTF-8 字节限制为 5MiB，宿主最终 YAML 上限 8MiB；两者分别校验。
2. **Applying**：原子写入 pending 和完整元数据快照。任何时刻都保留 active 与 pending 指向的文件。
3. **Apply**：已有内核运行时，普通模式调用 `PUT /configs?force=true`，服务模式调用受控 `apply_config`；首次 bootstrap 由当前宿主直接 spawn 候选。非 2xx 响应优先解析 JSON `message`，同时保留非 JSON 文本摘要。
4. **Verify**：Apply 后每 250ms 检查当前 `core_generation` 的进程、`GET /version` 和 `GET /configs`，总超时 10s；核对本次拥有的端口、模式、allow-lan、TUN 等字段。旧 `core_generation` 的事件不能作为本次结果。
5. **Commit**：Verify 通过后，一次原子写入 active、最终哈希、完整 `committed_metadata`、`last_operation`，并清空 pending。随后更新普通 settings/profiles 文件；启动时只要 settings 的内核字段或 profiles 的激活 ID/active_revision 与 committed 快照不一致，就按快照协调，UI 偏好和非内核字段保留。
6. **Reject 与显式回滚**：
   - previous active 存在、非 2xx 后进程健康，且回读配置仍匹配 previous active：直接清空 pending，记录 Rejected，不重载旧配置。
   - 仅当 previous active 存在、本轮仍使用同一 `core_generation`，且候选未改变控制端点/secret 时，才允许对“非 2xx 但部分生效”或“204 后 Verify 超时/字段不符”执行一次 previous 文件回滚重载并重新 Verify。
   - previous active 存在，且控制器端口变化、secret 变化或本轮已经更换进程时，失败一律 kill + wait 当前实例，再以 previous active 启动新 `core_generation`；控制客户端同时使用 previous 元数据中的旧控制端点，完成 Verify 后才恢复其 Base URL。
   - 首次 bootstrap 的 `previous_active=None`，失败时不对空文件执行 PUT：取消探测并 kill + wait 存活子进程，再按下面的端口与退避上限重试；耗尽后进入 `Crashed` 并记录 `recovery_error`。
   - previous active 恢复成功后清空 pending；失败则进入 `Crashed`，保留 pending 与 `recovery_error`。每个宿主启动过程最多自动恢复一次，连续失败等待用户手动重试，避免无限恢复循环。
7. **Recover**：宿主启动发现 pending 时，previous active 存在则按上述显式回滚路径恢复；首次 bootstrap 则清理 pending 后重新生成一次候选。首次启动同样执行正常退避和端口重试，只有全部重试耗尽或出现不可恢复错误才进入 `Crashed`。

端口绑定重试属于同一 `operation_id` 的新 attempt：每轮分别选择合法且互不相同的 mixed/controller 候选端口，最终 YAML 改变后分配新 `config_generation` 并更新 pending 哈希；进程已启动时同时更换 `core_generation`。端口范围为 1024\~65535，最多 20 轮；已有 previous active 时耗尽后回滚，首次启动耗尽后进入 `Crashed`。

原子写工具函数对 JSON 和 YAML 共用同一实现：临时文件与目标位于同一目录，flush 后替换；Windows 使用 `ReplaceFileW` 或 `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` 等封装处理已存在的**元数据**目标，禁止先删除目标文件。元数据替换前用同样的临时文件协议生成 `.bak`；主文件与备份都损坏时保留现场并要求人工修复，不自动清空用户数据。

清理任务只保留 active、pending、一份最近历史 `config_generation` 及其元数据快照，不得删除任何仍被引用的文件。

---

## 6\. mihomo Sidecar 生命周期管理

### 6.1 运行目录结构（Windows）

默认数据根目录未设 `GPUI_PROXY_HOME` 时为程序所在目录（安装版即安装目录；历史版本曾为 `%APPDATA%\gpui-proxy\`），下文记作 `<AppHome>`；`GPUI_PROXY_HOME` 可显式指定目录，沙箱开发模式（`GPUI_PROXY_SANDBOX=1`）默认 `<仓库>/target/dev-home` 避免污染正式配置：

```text
<AppHome>/
├── settings.json               # 应用设置（见 §8.1）
├── ui-state.json               # UI 清理状态、系统代理备份/写入快照与写入意图
├── profiles.json               # 当前订阅 ID、active_revision 与订阅元数据
├── core/                       # 仅普通模式使用，与当前用户同权限
│   ├── mihomo.exe
│   ├── geoip.metadb
│   ├── geosite.dat
│   └── country.mmdb
├── profiles/
│   └── <profile-uuid>/
│       ├── revisions/          # 不可变规范化源版本，至少保留 active 与暂存版本
│       ├── merge.yaml          # 已通过语法校验的用户覆写
│       └── merge.draft.yaml    # 可选：保存但尚未通过校验的编辑草稿
├── runtime/
│   ├── candidates/             # 不含宿主 secret 的语义候选
│   ├── generations/            # 宿主最终 YAML；active 即 last-known-good
│   └── state.json              # active、committed_metadata、pending 与幂等记录
└── logs/
    ├── app.log...              # Rust UI 自身 tracing 日志（按天滚动，保留 7 天）
    └── core.log...             # 普通模式内核输出，按大小滚动并设置总量上限
```

服务模式的 service/core 二进制、候选配置和 secret 均放在 §10.4 定义的受保护目录，不从上述用户可写目录执行 SYSTEM 进程。

### 6.2 端口、控制器与已有实例

- 默认请求端口为 `mixed-port = 7890`、`controller_port = 19090`。端口分为“用户请求值”和“本次实际值”；只有新内核健康检查通过后才提交实际值并更新系统代理，避免启动失败却提前持久化不可用端口。
- 启动前的 `TcpListener::bind` 只用于筛选候选端口，释放监听后仍存在竞态。以内核实际绑定和就绪结果为准：绑定失败时由同一 actor 选择下一个候选并重试，最多 20 个；重试使用新的 `core_generation`，旧进程必须 kill + wait。
- 普通模式 UI 启动时先恢复上次异常状态，并在宿主归属明确、恢复未失败且内核未运行时，自动使用已提交 active 或 DIRECT-only bootstrap 启动内核。自动启动失败后保留错误状态，由用户手动启动或重启；已在运行的实例不重复拉起。Job 负责终止本程序创建的普通内核；Job 分配失败即视为启动失败。发现端口被未知进程占用时只选择新候选并提示，不因回环 API 可访问或端口与历史记录相同就杀进程。
- 服务模式启动时先查询服务 `status`。若服务已有健康内核，返回其 `core_generation`、`active_config_generation` 和实际端口并直接重连；禁止因为回环端口被占用而递增端口或再拉一个内核。
- 普通模式首次启动生成 32 字节随机 hex 存入 `settings.json`，后续本地 HTTP/WS 使用 `Authorization: Bearer <local_secret>`。服务模式 secret 由服务生成并独占，UI 只能通过受控 IPC 使用控制面。

### 6.3 子进程守护状态机

状态为 `Stopped`、`Starting(core_generation)`、`Running(core_generation)`、`Restarting(core_generation, attempt)`、`Stopping(core_generation)`、`Crashed { last_core_generation: Option }`。AppStore 在 Stopped/Crashed 时仍保留最后一次 `core_generation` 用于过滤迟到事件。每个状态同时携带 `desired_running`；每次启动或重启分配新的 `core_generation`，每个命令另有 `operation_id` 与 `op_seq`。配置重载通常复用当前 `core_generation`，只推进 `config_generation`；若恢复需要重启，则同时更换 `core_generation`。

行为细节：

1. **唯一 Child 所有者**：Supervisor actor 独占 `tokio::process::Child`，在 `select!` 中处理命令与 `Child::wait()`。禁止用 `Arc<Mutex<Child>>` 在持锁等待退出时阻塞另一个任务的 kill。停止或重启先使当前 `core_generation` 失效，再终止并等待旧进程，最后创建新实例编号。

2. **Starting**：使用已提交的 active 配置启动 `mihomo.exe -d <core_data_dir> -f <active_config_path>`；首次启动按 §5.4 使用 bootstrap pending 路径。stdin 关闭，stdout/stderr 有界读取并写入滚动日志；Windows 使用 `CREATE_NO_WINDOW`。普通模式为**每个内核实例**创建带 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的独立 Job 并立即分配子进程，分配失败必须 kill + wait 后报启动错误。Supervisor 将 Job 与 Child 作为同一实例资源持有，句柄不可继承；旧实例 wait 完成后才关闭并释放其 Job。UI 进程消失时操作系统关闭最后一个 Job 句柄并结束对应内核。

3. **就绪检测**：每 250ms 请求 `GET /version`，最长 10s；响应必须属于当前 `core_generation` 对应的进程与端口。成功后转 `Running` 并拉取 `/proxies`、`GET /configs`，超时则终止当前子进程并进入重试或错误状态。

4. **异常退出**：按 1s、2s、4s、8s、10s 退避；60 秒内连续重启超过 5 次进入 `Crashed`。若退出发生在候选应用期间，按 §5.4 使用 `previous_active` 恢复；普通崩溃使用已提交 active。旧进程未 `wait` 完成前不得启动替代实例。

5. **停止**：从任意状态收到停止命令后先取消就绪探测和 WS，再 kill + wait，3 秒超时进入 `Crashed` 并记录清理失败，禁止继续启动替代实例。只有当前 `core_generation` 的最终退出事件可以把状态推进到 `Stopped`，防止旧 wait 误停新实例。

6. **UI 退出语义**：
   - 关闭窗口且 `close_to_tray=true`：只隐藏窗口，不改变内核和系统代理；`close_to_tray=false` 时与托盘“退出”走同一流程。
   - 普通模式退出：停止并等待内核，按 §10.1 安全恢复系统代理，成功后将 `system_proxy_enabled=false` 并写 `last_exit_clean=true`。清理失败时默认保持 UI 运行并提供重试；用户选择“仍然退出”才强制退出，Job 兜底终止内核且保留异常标记供下次修复。
   - 普通模式 UI 异常退出：Job 自动终止内核；系统代理残留由下次启动恢复流程处理。
   - 服务模式退出：由于 TUN 与系统代理互斥，退出前已确认系统代理关闭。`service_keep_running_on_ui_exit=true` 时只断开 IPC；为 false 时请求服务停止内核并确认 TUN 已关闭，失败时保留错误与重试入口。

服务模式复用相同状态机，但 Child 和持久化 `desired_running` 均由服务持有，不能使用 UI 的 Job 作为生命周期边界。

---

## 7\. mihomo 控制面 API 映射表

普通模式 Base URL：`http://127.0.0.1:<ctrl_port>`，统一 Header：`Authorization: Bearer <local_secret>`。服务模式使用相同的 `MihomoClient` 业务接口，但由 `ServiceTransport` 将允许的请求和订阅事件经命名管道转交服务；UI 不持有服务模式的内核 secret，也不能直接调用 `PUT /configs`。

| 功能 | 方法 & 路径 | 请求体 / 参数 | 返回要点 |
| --- | --- | --- | --- |
| 内核版本/健康检查 | `GET /version` | \- | `{"version":"..."}`，就绪探针用 |
| 读运行时配置 | `GET /configs` | \- | 含 `mode`、`mixed-port`、`tun` 等实际生效值 |
| 局部运行配置 | `PATCH /configs` | 客户端可保留该能力；首版 UI 不用它修改持久化 mode/log-level | 持久化设置统一生成新候选并走 §5.4，避免 active 与重启后状态分叉 |
| 全量重载配置文件 | 普通模式 `PUT /configs?force=true`；服务模式 `apply_config` | 普通模式 body 为 `{"path":"C:\\...\\<config_generation>.yaml"}`；服务接收内容 | 204/IPC 成功后仍须 Verify；失败按 §5.4 Reject 或 Recover，不直接重复 reload |
| 策略组与节点全量 | `GET /proxies` | \- | `{"proxies": {name: ProxyObj}}`；组类型含 `Selector`、`URLTest`、`Fallback`、`LoadBalance`；组有 `now` 与 `all`。普通节点取 `history` 最后一条；空 history、`delay=0` 或不小于本次测试 timeout 的值统一显示为超时/不可用，其余按延迟分色 |
| 单个策略组切节点 | `PUT /proxies/{group}` | `{"name":"NodeName"}` | 204；UI 采用乐观更新、失败回滚 |
| 单节点延迟测试 | `GET /proxies/{name}/delay` | `?url=http://www.gstatic.com/generate_204&timeout=5000` | `{"delay":123}`；失败返回 `{"message":"..."}`（HTTP 非 200） |
| 整组批量延迟测试 | `GET /group/{group}/delay` | `?url=...&timeout=5000` | 返回 `{节点名: 延迟ms}` 映射，一次拿全组；前端 HTTP 超时要大于内核 timeout + 余量（设 15s） |
| 代理提供者（订阅 provider） | `GET /providers/proxies` / `PUT /providers/proxies/{provider}` / `GET /providers/proxies/{provider}/healthcheck` | \- | 若订阅使用 `proxy-providers` 可手动触发更新与健康检查（P2） |
| 连接列表 | `GET /connections` | \- | `downloadTotal`、`uploadTotal`、`connections` 数组（每项含 `id`、`metadata`（host、destinationIP、network、type、process、sourceIP）、`upload`、`download`、`start`、`chains`、`rule`、`rulePayload`） |
| 关闭单条连接 | `DELETE /connections/{id}` | \- | 204 |
| 关闭全部连接 | `DELETE /connections` | \- | 204（用于模式/节点大切换后可选执行） |
| 规则列表 | `GET /rules` | \- | `{"rules":[{"type":"DomainSuffix","payload":"...","proxy":"..."}]}` |
| 实时速率（WS） | `GET /traffic`（Upgrade WS） | \- | 约每秒推一帧 `{"up":12345,"down":67890}`（字节/秒） |
| 内存（WS） | `GET /memory`（Upgrade WS） | \- | 定期推 `{"inuse":...,"oslimit":...}` |
| 日志（WS） | `GET /logs?level=info`（Upgrade WS） | `level` 可选 `debug/info/warning/error/silent` | 推 `{"type":"...","payload":"..."}` |

URL 编码注意：节点名和策略组名含中文、空格、`/` 或 emoji 时，使用 `Url::path_segments_mut().push(name)` 或路径段专用 `percent_encoding` 构造路径。`url::form_urlencoded` 只用于 query，因为它会把空格编码为 `+`，不能直接用于路径段。所有路径参数和 query 都有单元测试。

WS 断线重连：后台读循环按当前 `core_generation` 启动，指数退避（1s\~10s）；内核停止或 `core_generation` 变化时取消旧任务。通道内已经排队但属于旧实例的消息同样丢弃。服务模式由服务维护 WS，并通过 IPC 转发规范化事件。

---

## 8\. 数据模型与存储格式

### 8.1 `settings.json`

```json
{
  "version": 2,
  "mixed_port": 7890,
  "controller_port": 19090,
  "controller_secret": "仅普通模式使用的64字符hex随机串",
  "allow_lan": false,
  "mode": "rule",
  "log_level": "info",
  "system_proxy_enabled": false,
  "system_proxy_bypass": "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local",
  "disable_system_proxy_on_core_failure": true,
  "test_url": "http://www.gstatic.com/generate_204",
  "test_timeout_ms": 5000,
  "auto_launch": false,
  "custom_core_path": null,
  "close_to_tray": true,
  "service_keep_running_on_ui_exit": true,
  "tun_enabled": false,
  "tun_stack": "mixed",
  "theme": "system",
  "auto_update_subscriptions": true
}
```

所有字段使用 `#[serde(default = "...")]` 并做范围校验，按 `version` 执行显式迁移。`controller_secret` 仅供普通模式使用，由 CSPRNG 生成 32 字节随机数并做 hex 编码；服务模式 secret 由服务独立生成，UI 设置文件中不保存它。

`system_proxy_enabled` 表示用户期望状态；实际注册表状态启动时重新读取。`mixed_port` / `controller_port` 保存用户请求值，候选自动换端口并成功提交后更新为实际值；`committed_metadata` 同时保存实际端口供对账。控制器端口变化通过重启候选完成，mixed-port 可以尝试热重载。

`custom_core_path` 仅用于普通模式开发调试，显式设置时优先于内置查找路径；服务始终忽略它。`service_keep_running_on_ui_exit` 只控制服务模式 UI 退出后的行为，与普通模式的 Job 生命周期无关。

### 8.2 `profiles.json`

```json
{
  "version": 1,
  "active_profile_id": "uuid-string",
  "profiles": [
    {
      "id": "uuid-string",
      "name": "某机场A",
      "kind": "remote",
      "url": "https://example.com/sub?token=xxx",
      "active_revision": "source-revision-uuid",
      "auto_update": true,
      "interval_hours": 24,
      "last_updated_at": 1735000000,
      "userinfo": { "upload": 1048576, "download": 20971520, "total": 107374182400, "expire": 1735689600 }
    },
    {
      "id": "uuid-string-2",
      "name": "手动节点",
      "kind": "local",
      "url": null,
      "active_revision": "source-revision-uuid-2"
    }
  ]
}
```

`active_profile_id` 只在本文件保存，首次无订阅时为 `null`；每个 `active_revision` 在该 profile 尚未提交源版本时也允许为 `null`。它们在对应配置提交成功后更新；Merge 是否存在直接由文件状态派生，避免额外布尔字段与实际文件失配。

### 8.3 `ui-state.json`

```json
{
  "version": 1,
  "last_exit_clean": false,
  "next_op_seq": 1,
  "host_switch": null,
  "sysproxy_backup": {
    "ProxyEnable": { "type": "REG_DWORD", "value": 0 },
    "ProxyServer": null,
    "ProxyOverride": { "type": "REG_SZ", "value": "" }
  },
  "sysproxy_applied": {
    "ProxyEnable": { "type": "REG_DWORD", "value": 1 },
    "ProxyServer": { "type": "REG_SZ", "value": "127.0.0.1:7890" },
    "ProxyOverride": { "type": "REG_SZ", "value": "<local>;localhost;127.*;10.*;172.16.*;192.168.*;*.local" }
  },
  "sysproxy_write_in_progress": null
}
```

注册表快照统一为 `Option<TypedSnapshot>`，每个值记录 REG 类型、内容以及是否存在；`null` 在单个值中表示原值不存在，在整个 `sysproxy_applied` 中表示当前没有由本程序拥有的代理设置。`sysproxy_write_in_progress` 保存 `{target: TypedSnapshot, written_keys: [...]}`，用于恢复三次非事务注册表写入中途崩溃。当前代理 ID 只在 `profiles.json` 保存，`config_generation` 提交状态在当前宿主的 `runtime/state.json` 保存。

`next_op_seq` 是本地序号高水位：actor 每分配并发出一个带 `operation_id` 的命令前，先把下一个可用序号原子落盘，崩溃时允许跳号但禁止重用。`host_switch` 是 `Option<{operation_id, from_host, to_host, phase, prev_system_proxy_enabled}>`，phase 至少包括 Prepared、OldStopped、TargetStarted、Committed；Prepared 在任何副作用前写入，后续 phase 只在上一步完成并验证后落盘，崩溃时结合 phase 与两侧实际 status 对账。

UI 启动时先将 `last_exit_clean` 写为 `false` 并 flush；正常退出时，只有当前模式要求的内核、TUN 与系统代理操作全部成功后才写回 `true`，服务模式正常断开或停止也一样。启动发现上次未正常退出时，若 `sysproxy_write_in_progress` 非空，先按 §10.1 的写入意图规则恢复；否则当前注册表与 `sysproxy_applied` 一致才允许自动恢复备份，已不同则展示当前值与备份并交给用户处理。存在 `host_switch` 时先完成 §10.4 对账，禁止提前启动本地内核或开启系统代理。

---

## 9\. UI 设计与状态管理

### 9.1 页面结构（左侧 Sidebar 导航 + 右侧内容区）

使用 `gpui-kit` 的组件体系（初始化必须调用 `gpui_kit::init(cx)`，开窗使用 `gpui_kit::open_window` 确保挂载 Base `Root`）：

1. **代理（Proxies）** —— 默认首页

   - 顶栏：模式切换分段按钮（规则 `rule` / 全局 `global` / 直连 `direct`），连接状态指示灯，测速按钮。
   - 策略组列表：左侧或顶部列出各策略组（如 `Proxy`、`Auto`、`Netflix`），选中策略组后展示其候选节点网格/紧凑列表。
   - 节点卡片：节点名、协议标签、类型标签、延迟数字（绿 `<200ms`、黄 `<500ms`、红/超时灰），单击选中（`PUT` 切换），支持悬停显示链路类型。搜索框按节点名过滤。

2. **连接（Connections）**（P2）

   - 顶部实时汇总：上传/下载总速率、活动连接数、总累计上下行。
   - 搜索/过滤栏：按域名、目标 IP、进程名、链式代理（chains）关键字过滤。
   - `Table` 虚拟滚动表格列：状态/时间、主机/目标（host 或 IP:port）、进程、规则（rule + payload）、出站链（chains 用 `->` 拼接）、上传量、下载量、操作（关闭该连接按钮）。右上角“关闭全部连接”（二次确认）。

3. **配置 / 订阅（Profiles）**

   - 订阅卡片流：名称、来源类型、流量进度条（已用/总量）、到期日、上次更新时间、是否当前激活。
   - 操作：设为当前、立即更新、编辑 Merge 覆写（编辑 `merge.draft.yaml`，语法校验通过后由 actor 提交为 `merge.yaml`）、查看原始文件、删除（二次确认）。
   - 顶部：导入订阅 URL 输入框 + “添加订阅”按钮；支持处理外部通过深链传入的 URL；单独按钮“粘贴节点分享链接”（支持多行粘贴 `ss://...` 等，解析预览节点名与数量后生成 `local` 订阅）。

4. **规则（Rules）**（P2）

   - 只读 `Table` 展示 `GET /rules`：序号、类型、匹配内容、目标策略，支持按关键字过滤。

5. **日志（Logs）**

   - 等级筛选下拉（debug/info/warning/error）+ 暂停滚动开关 + 清空视图按钮 + 搜索过滤。
   - 列表展示最近 2000 条（超出丢弃最旧），底部自动跟随最新（用户上翻查看历史时暂停自动滚动）。

6. **设置（Settings）**

   - 端口组：mixed-port 通过候选热重载，controller-port 变化通过重启候选完成；显示请求值与已提交实际值。
   - 开关组：开机自启、关闭窗口最小化到托盘、允许局域网连接（开启时警告会暴露代理端口给局域网）、订阅自动更新。
   - 普通模式自定义内核路径仅作为开发高级项，默认折叠并优先于内置查找路径。
   - 延迟测试 URL 编辑框（默认 `http://www.gstatic.com/generate_204`，可改 `http://cp.cloudflare.com/generate_204`）。
   - 系统代理绕过列表、TUN 开关（P3 显示）。开启 TUN 前明确提示将关闭系统代理，未装服务时进入提权安装引导。
   - 内核信息（版本号、重启内核按钮、打开配置目录按钮）。

### 9.2 UI 领域 Entity 划分

每个领域一个 `Entity<T>`，视图 `render` 中按需读取并 `cx.observe` 订阅（或用 window 刷新机制；遵循 `gpui-kit` 的 entity 观察模式）：

- `AppStore`：内核运行状态枚举、`core_generation`、当前模式、当前订阅名、全局错误提示队列（Toast）。所有内核事件都携带 `core_generation`，只有与当前实例一致的事件可以修改状态。
- `ProxyStore`：`proxies` 快照、策略组稳定顺序、每组当前选中、延迟 map、测速中的组名集合和每组 `selection_seq`。展示顺序优先取当前 active 源版本合并后的 `proxy-groups` 顺序；provider 或运行时新增组追加在末尾并按名称稳定排序，避免 JSON map 顺序导致跳动。
- `ProfileStore`：订阅列表、激活 ID、正在下载/更新的 profile ID 集合。
- `ConnectionStore`：连接快照、过滤字符串、排序字段。仅在 `Connections` 页面挂载/可见时启动 1s 轮询 task，页面离开或窗口隐藏/最小化时取消 task（`Task` drop 即取消）。
- `TrafficStore`：`VecDeque<(f64 up, f64 down)>` 容量 60，累计上下行，当前实时速率。
- `LogStore`：`VecDeque<LogEntry>` 容量 2000，等级过滤条件，后台 150ms 节流批量 flush 到 Entity（避免每条日志触发一次重绘）。

### 9.3 UI ↔ 后台线程交互细节（GPUI 模型）

- GPUI 的 Entity 只能在 UI（前台）线程更新。网络、WS、文件 IO、YAML 合并和子进程管理均在 tokio runtime 执行，阻塞任务使用 `spawn_blocking` 并限制并发数。

- **共享状态写入集中到一个后台 actor**：配置应用、订阅刷新、端口变更、模式切换、节点切换、核心生命周期和系统代理操作全部通过命令 enum 提交。actor 对每个变更请求依次 await 到终态，同一策略组的 PUT 也按 `op_seq` 串行发出，因此内核最终顺序与用户操作顺序一致。纯展示查询可并发执行，但响应同时携带 `op_seq` 和发起时的 `core_generation`，只能更新仍然匹配的 UI。

- **后台 → UI**：使用有界 `async_channel<UiEvent>`。流量和连接快照只保留最新值；日志通道满载时丢弃最旧记录并累计丢弃数；命令结果不能静默丢弃。UI 在 `cx.spawn` 循环中通过 `WeakEntity` 更新 Entity，再统一 `cx.notify()`。

- 每轮 UI 合并最多处理固定条数或固定时间预算（初始建议 200 条 / 2ms，后续按基准调整），剩余事件留到下一轮，避免持续生产时“排空整个 channel”长期占用 UI 线程。

- 命令通道有界。尚未开始的同组切节点或配置操作可以合并为最新目标；已经发给内核的操作必须完成当前事务后才执行下一项。取消只阻止尚未开始的操作或触发明确回滚，不能靠丢弃响应制造假成功。

### 9.4 关键交互细节

- **带序号的串行乐观切节点**：点击节点立即更新本地选中并递增该组 `selection_seq`。actor 按点击顺序向内核发 PUT；尚未开始的同组请求可合并为最新目标。请求结果与后续回读都绑定 `{selection_seq, core_generation}`，只有仍匹配当前值才更新 UI。若完成时已有更新目标，actor 接着发送最新目标；最后一次 PUT 后回读 `/proxies`，同时保证内核与 UI 收敛到最后选择。
- **模式切换**：actor 生成仅 `mode` 不同的新语义候选并走 §5.4 完整事务，成功后提交 settings revision 与实际模式，重启时 active 自然保持该模式。`PATCH /configs` 不用于持久化应用拥有的 mode/log-level。切换出站大模式时可选自动 `DELETE /connections`（默认 false）。
- **表格滚动与选中保持**：1s 刷新数据时只替换底层行数据引用，不重建组件树；选中行用连接 `id` 标识，id 消失才清空选择。

---

## 10\. Windows 平台集成细节

### 10.1 系统代理（无需管理员）

写入位置：`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`。所有操作由同一个 actor 串行执行，并区分 `sysproxy_backup` 与 `sysproxy_applied`。

- **开启或重新应用前**：读取 `ProxyEnable`、`ProxyServer`、`ProxyOverride` 的完整 TypedSnapshot。已有 `sysproxy_applied` 时，当前值必须与它一致，否则按外部修改处理并停止本次写入；首次接管时先把原值作为备份原子写入 `ui-state.json`。已有备份或未完成写入时先完成恢复或请求用户处理，不能覆盖更早的原始备份。

- **应用本程序设置**：

  - `ProxyEnable`（`REG_DWORD`）= `1`
  - `ProxyServer`（`REG_SZ`）= `127.0.0.1:<actual_mixed_port>`
  - `ProxyOverride`（`REG_SZ`）= 设置中的 bypass，至少包含 `<local>`、localhost 与本机回环地址。
  - 写入前持久化 `sysproxy_write_in_progress={target,written_keys:[]}`；每写完一个键就更新 written_keys 并 flush，全部完成后回读并保存带类型的 `sysproxy_applied`，最后清空写入意图。
  - 启动发现写入意图时，逐键比较当前值、写入前备份、target 与 written_keys。只有每个键都处于可证明的写入前或已写入状态才继续应用或回滚；任何键出现第三种值都按外部修改处理。不能假定三次注册表写入是一个事务。

- **立即生效**：每次应用或恢复后调用：

  ```rust
  InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED /* 39 */, null(), 0);
  InternetSetOptionW(0, INTERNET_OPTION_REFRESH /* 37 */, null(), 0);
  ```

  任一调用失败都返回明确错误，不能仅写注册表就报告 UI 成功。

- **比较后恢复**：关闭时重新读取当前值。当前值与 `sysproxy_applied` 完全一致，才恢复备份中原本存在的值或删除原本不存在的值，并再次广播；恢复和回读验证成功后清空 `sysproxy_applied` 并归档旧备份。当前值已被外部修改时保留当前值和两个快照，提示“系统代理已被其他程序修改”，提供查看备份和人工处理入口。

- **端口变更**：先提交健康的候选内核，再更新注册表和 `sysproxy_applied`；失败时按比较后恢复规则保留或恢复原值。需要复用同一控制端口时，按“停止旧实例 → 启动新实例 → 更新系统代理”执行并显示切换中状态，不提前持久化未验证端口。

- **内核故障**：短暂 `Restarting` 期间不反复切换系统代理。进入 `Crashed` 或用户停止内核后，若 `disable_system_proxy_on_core_failure=true`，调用同一个比较后恢复流程并把用户期望开关更新为关闭；恢复失败时保留醒目的网络修复入口。

- **allow-lan**：系统代理仍只写本机回环地址。开启局域网访问时单独提示局域网设备可使用代理端口；首版不自动新增持久防火墙放行规则。

### 10.2 托盘、关闭行为与自启

- 托盘：左键单击切换主窗口显示/隐藏（隐藏后再次显示需激活窗口并聚焦）；右键原生菜单（`muda`）包含：

  - 当前状态文字项（禁用态，如 `运行中 · 规则模式`）
  - 出站模式子菜单（规则 / 全局 / 直连，radio 勾选项）
  - 系统代理开关（勾选状态与设置同步）
  - TUN 模式开关（P3 开放；TUN 开启时系统代理项禁用并显示互斥说明）
  - 分隔线 → 退出

- 窗口关闭按钮（右上角 X）：若 `close_to_tray = true`（默认），只隐藏到托盘；否则调用与托盘“退出”完全相同的清理流程。清理失败时提供重试和“仍然退出”，异常退出始终留下恢复标记。

- 开机自启：`auto-launch` crate 写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，路径指向当前 exe；若发行是安装版，NSIS 安装器也提供勾选。

### 10.3 单实例与订阅深链

- `single-instance` 锁名包含当前用户 SID，避免不同 Windows 会话互相抢锁。
- 注册 `clash://` URL 协议到 HKCU `Software\Classes\clash\shell\open\command`（可选功能，默认关或首次引导开启；深链 `clash://install-config?url=<urlencoded>`）。注册命令中的 exe 路径和参数占位符必须正确加引号。
- 第二实例通过 `\\.\pipe\gpui-proxy-ui-<user_sid>` 向第一实例发送命令后退出。管道 ACL 仅允许当前用户，单帧上限 64KiB；第一实例校验命令结构和 URL 长度，收到 `import_url` 后显示主窗口并弹确认对话框，深链本身不直接触发下载或应用配置。

### 10.4 TUN 模式与特权服务（P3）

**架构目标**：只把 TUN 所需能力交给 SYSTEM 服务，同时把“普通用户输入”与“特权执行资源”分开。P3 采用 **TUN 与系统代理互斥**：进入服务模式前安全关闭系统代理，服务全程不写用户 HKCU，从而避免 UI 离线后服务故障留下死代理。

#### 安装与文件边界

```text
%ProgramFiles%\gpui-proxy\service\
├── gpui-proxy-service.exe      # Administrators/SYSTEM 可写，其他用户只读执行
└── mihomo.exe                  # 服务只允许执行此固定路径

%ProgramData%\gpui-proxy\service\
├── settings.json               # 授权用户 SID、服务版本等，普通用户不可写
├── runtime/                    # 候选、active、提交记录与 secret；普通用户不可读写
├── providers/                  # 按 profile/provider 哈希隔离；普通用户不可写
└── logs/                       # 有界滚动日志
```

- 第一次开启 TUN 时，通过 `ShellExecuteW("runas", ...)` 启动安装器，由提权过程创建目录、设置 ACL、复制并校验上述二进制，再以加引号的绝对路径注册服务。服务不得直接注册或执行 `%APPDATA%`、`%LocalAppData%` 中的二进制。
- 服务安装、服务自身或其专用内核升级、服务卸载均由提权安装器完成；日常 TUN 开关和普通 UI 升级不触发 UAC。
- 服务从固定内核路径启动，IPC 不接受 `exe_path`、`config_dir`、`config_path`。服务接收语义候选，完成最终强制层与路径改写后自行写入受保护 runtime，并分配 `config_generation`、计算最终哈希。

#### IPC 与幂等控制面

- 服务监听 `\\.\pipe\gpui-proxy-service`，安装时记录授权交互用户 SID，ACL 只允许该 SID 与 Administrators，并拒绝远程客户端。首版是单授权用户模型；同一 SID 下其他进程也被视为调用方，因此每个请求都必须完整校验，不能把管道 ACL 当作内容可信证明。
- 帧使用 4 字节小端 u32 长度 + JSON UTF-8。普通帧最大 64KiB；语义候选原始 UTF-8 最大 5MiB，JSON 转义后的完整配置帧最大 32MiB，两个限制分别检查。设置读写超时。统一 envelope 为 `{request_id, operation_id, op_seq, result|error}`，事件帧另带 `core_generation` 与 `stream_id`。
- IPC 命令如下；`core_settings_snapshot` 与源版本字段语义同 §5.4：

  ```text
  start_core { operation_id, op_seq, semantic_yaml, profile_id, source_revision,
               settings_revision, core_settings_snapshot }
  apply_config { operation_id, op_seq, expected_core_generation, semantic_yaml,
                 profile_id, source_revision, settings_revision, core_settings_snapshot }
  stop_core { operation_id, op_seq }
  restart_core { operation_id, op_seq }
  status / operation_status { operation_id }
  core_request { request_id, operation_id, op_seq, core_generation, method, path, query, body }
  subscribe_events { request_id, operation_id, op_seq, core_generation,
                     streams: [{ kind: traffic|memory|logs, level: Option }] }
  unsubscribe_events { request_id, operation_id, op_seq, stream_id }
  get_log_tail { request_id, core_generation, max_lines }
  ```

- 服务 actor 在执行入口先校验序号、原子提升 `highest_received_op_seq` 并记录请求，完成后推进 `last_completed_op_seq`；状态文件持久化这两个水位和最近 64 个 `{operation_id, op_seq, request_hash, state|result}`。新操作必须大于 highest-received；未知旧 ID 或较小序号返回 `StaleOperation` 和当前 status。已知 ID 的请求哈希不同则报 `IdempotencyConflict`；相同则已完成返回原结果，在途返回 `InProgress`，不重复排队。服务重启时把普通 InProgress 标为 Interrupted，配置 pending 先按 §5.4 恢复。结果被淘汰后仍由序号高水位阻止旧请求重新执行。IPC 超时或断连后先调用 `operation_status`/`status` 对账。
- `start_core` 在已有健康实例且 active 元数据匹配时返回当前 `core_generation`；配置不同返回 `AlreadyRunning`，调用方改用 `apply_config`。`apply_config` 必须匹配 `expected_core_generation`。`status` 返回 core/config ID、PID、实际端口、committed/pending 和 last_operation。
- 服务独立生成并独占 mihomo secret，UI 不读取它。`ServiceTransport` 通过 `core_request` 和事件流实现 §7 的 `MihomoClient` 业务接口；服务在内部完成 §5.4 的配置事务。
- `core_request` 先规范化 URL，再校验方法、路径段、query 和 body schema，防止编码或 `..` 绕过。允许健康检查、节点/规则/连接查询、切节点、测速、关闭连接和事件订阅；`PUT /proxies/{group}` 只接受合法 `name`。`PATCH /configs`、`PUT /configs`、任意路径加载和未识别路由默认拒绝，持久化设置只能走 `apply_config`。
- 流量与内存事件只保留最新帧；日志每流有界，满载丢弃最旧并累计计数。取消订阅、内核停止或 `core_generation` 变化时结束对应流。`get_log_tail` 的 max_lines 上限 100，返回前执行与服务日志相同的脱敏。

#### 服务配置路径边界

- 首版服务模式只支持明确的文件字段：`proxy-providers.*.path`、`rule-providers.*.path` 统一改写为 `providers/<profile_id>/<sha256(canonical_provider_config_without_path)>.dat`；哈希输入为规范化 provider 配置（移除原 path 后规范化序列化），不使用未经清洗的 provider 名称。缓存文件固定到受保护 runtime；`external-ui` 固定为空。
- 证书/密钥等文件参数字段只接受受支持的内联形式，否则拒绝；额外 `listeners` 和未列入白名单的文件语义字段在服务模式报“不支持”。普通模式不受这条服务能力限制。
- 所有最终路径都位于服务创建的受保护目录，禁止绝对路径、`..`、设备路径和 reparse point 跳转。provider 由内核在对应受保护目录内下载和更新，不同订阅的同名 provider 不会因文件名相同而互相覆盖。
- 服务持久化 `desired_running`。UI 显式停止先写 `desired_running=false`；服务异常重启仅在它为 true 时从 active 恢复。收到 SCM `SERVICE_CONTROL_STOP` / `SHUTDOWN` 时优雅停止内核、等待 TUN 回收，并保留 desired 值供下次服务启动判断；清理失败向 SCM 返回错误并记录状态。

#### 跨宿主切换与 TUN 配置

**跨宿主前向启动一律从当前 profile、active source revision、最新设置和 Merge 生成目标宿主新候选；失败补偿可以使用原宿主或普通宿主已提交的 active。** `tun_enabled` 只在目标提交或回滚完成后更新，不用它代替切换过程状态。

- 切换前在 `ui-state.json` 写入 `host_switch`，并按 §8.3 的已确认阶段更新 phase。关闭系统代理与持久化 `system_proxy_enabled=false` 是同一 actor 步骤；确认目标提交后先写 Committed，再协调 settings、切换 transport、清除 host_switch。失败补偿、保持原宿主或进入安全停止状态时，也必须先协调设置与两侧实际状态，再清除 host_switch。
- UI 启动时只要检测到服务已安装，就无论本地 `tun_enabled` 为何都先查询服务 `status`；若服务有运行/恢复中的内核或本地存在 host_switch，先通过 `operation_status` 确定目标操作是 Committed、InProgress 还是 Failed。Committed 可完成目标切换，InProgress 有界等待后复查，Failed 进入对应补偿。确认唯一宿主前禁止 spawn 普通内核或开启系统代理。
- 开启系统代理的后台入口也执行硬校验：服务 TUN 活跃、服务 `desired_running=true` 待恢复或 host_switch 未完成时直接拒绝，不能只依赖菜单置灰。

具体流程：

- 普通 → TUN 服务：记录普通 active 与原系统代理状态并写 Prepared → 安全关闭系统代理 → 生成强制 `tun.enable=true` 的新服务语义候选 → 停止并 wait 普通内核后写 OldStopped → 请求服务启动，确认进程存在后写 TargetStarted 并等待提交 → 提交成功后设置 `tun_enabled=true` 并切换 ServiceTransport。失败时先将服务 `desired_running=false` 落盘并确认服务侧实例退出、TUN 回收，再恢复普通宿主原 active 及其 `core_settings_snapshot`、设置 `tun_enabled=false`；若原先开启系统代理，则在普通内核健康后按 §10.1 重新读取当前注册表、建立新备份、应用本程序代理并恢复设置为 true。
- TUN 服务 → 普通：写 Prepared 并生成强制 `tun.enable=false` 的新普通候选 → 通过显式 stop 将服务 `desired_running=false`，停止内核并确认路由回收后写 OldStopped → 启动普通候选，确认进程存在后写 TargetStarted 并等待提交 → 设置 `tun_enabled=false` 并切换 LocalTransport。若服务停止失败且原内核仍健康，则保持 ServiceTransport、`tun_enabled=true` 和系统代理关闭；若服务已停止而普通候选失败，则恢复普通宿主已有 active，没有时使用 DIRECT-only bootstrap。恢复成功后写回对应设置快照，系统代理保持关闭。仍失败则进入安全停止状态并保留修复入口。

TUN 开启时注入以下默认模板；最终强制 `tun.enable=true`、`dns.enable=true` 和非空 `dns-hijack`，`stack` 取应用设置。其余 DNS 字段按 §5.2 合并：

```yaml
tun:
  enable: true
  stack: mixed
  device: gpui-proxy-tun
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - any:53
  strict-route: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - localhost.ptlogin2.qq.com
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
```

同一宿主内关闭 TUN 即切换到普通宿主，遵循上述跨宿主流程，不在 SYSTEM 内核里保留一份仅将 `tun.enable=false` 的长期运行配置。

---

## 11\. 安全与健壮性要求

1. **外部控制器只绑回环**：`external-controller` 强制 `127.0.0.1:<port>`；`allow-lan` 只影响代理监听。普通模式使用本地 secret；服务模式 secret 仅服务持有，UI 的所有控制请求经过 IPC 白名单。
2. **强随机 secret**：使用 `rand::rngs::OsRng` 或等效操作系统 CSPRNG 生成 32 字节并做 hex 编码，UUID 只用于对象 ID。普通模式设置文件位于当前用户私有目录；服务 secret 和配置位于普通用户不可读写的服务目录。
3. **特权二进制边界**：SYSTEM 服务及其内核只能从 Administrators/SYSTEM 可写目录运行。安装时验证 ACL、绝对路径和文件哈希；更新前先校验暂存文件，再由提权安装器替换。禁止从用户可写目录加载 service/core 或旁路 DLL。
4. **IPC 最小权限**：管道绑定授权用户 SID、拒绝远程连接，限制帧大小与超时。服务固定内核和 runtime 根目录，规范化并校验所有配置路径；路由白名单默认拒绝。
5. **敏感日志**：过滤 `Authorization`、secret、节点密码以及订阅 URL 的 query 和可能包含凭据的 path 段。日志默认只保留 URL 的 scheme/host 与脱敏摘要，不输出完整配置。项目默认零遥测。
6. **二进制来源与校验**：下载脚本固定内核版本和预期 SHA-256，将预期哈希提交到仓库；哈希匹配后才进入 resources。安装器记录实际分发的版本与哈希。
7. **子进程参数安全**：普通模式也使用绝对内核路径，所有 `Command` 参数直接传递且不经过 shell。普通模式 Job 的权限与同用户进程一致，Job 只用于生命周期，不被描述为安全沙箱。
8. **输入边界**：远程响应解压后上限 5MiB，Merge 上限 5MiB；YAML 解析限制嵌套深度、节点数量和处理时间，禁止无界递归。解析失败不影响当前源版本或 `active_config_generation`。
9. **系统代理保护**：写入前持久化备份，写入后保存实际快照，恢复前比较当前值。外部程序已修改注册表时不覆盖其新值。
10. **资源上限**：REST/WS、UI 事件、日志缓冲、连接快照和 IPC 均有容量或速率上限；错误重试必须有退避、取消和 `core_generation` 隔离。

---

## 12\. 工程代码结构

Cargo workspace（根目录 `gpui-proxy/`）：

```text
gpui-proxy/
├── Cargo.toml                  # workspace 与统一 profile
├── Cargo.lock                  # 应用依赖锁定，必须提交
├── rust-toolchain.toml         # P0 后固定已验证 stable 版本与 x86_64-pc-windows-msvc
├── DESIGN.md
├── crates/
│   ├── core-api/               # mihomo 业务 API、serde 类型、带 core_generation 的错误与事件模型
│   │   └── src/
│   │       ├── {lib,types,rest,ws}.rs
│   │       └── transport/{mod,local,service}.rs
│   ├── core-manager/           # 源版本、Merge、候选提交、Supervisor、原子写与恢复
│   │   └── src/
│   │       ├── {lib,profile,merge,link_parse,supervisor,paths,atomic_write}.rs
│   │       └── transaction.rs  # Prepare/Applying/Commit/Reject/Recover
│   ├── platform/               # 平台能力抽象
│   │   └── src/{lib,sysproxy,autolaunch,single_instance,deeplink,job}.rs
│   ├── app-service/            # tokio runtime、唯一共享状态 actor、有界命令与事件总线
│   │   └── src/{lib,actor,command,event}.rs
│   ├── service/                # P3 Windows 服务、管道 ACL、请求白名单、受保护路径与托管内核
│   │   └── src/{lib,main,ipc,install,service_state}.rs
│   └── app/                    # gpui-proxy.exe：GPUI + 托盘 + 业务串联
│       └── src/
│           ├── main.rs
│           ├── state/          # AppStore、ProxyStore、ConnectionStore 等领域 Entity
│           ├── views/          # proxies、connections、profiles、rules、logs、settings
│           └── theme.rs
└── resources/
    ├── icons/
    ├── core/                   # 普通模式随包资源，不进 git；下载脚本固定版本与预期 SHA-256
    └── templates/              # 基础默认值、Merge 模板与非 TUN 恢复模板
```

### 构建期内核资源准备

提供 `scripts/fetch-core.ps1`（Windows PowerShell）：从 mihomo 官方 GitHub Release 下载指定版本 `mihomo-windows-amd64-compatible-<ver>.zip`（或对应非 v3 资产名），解压校验 `mihomo.exe` 到 `resources/core/mihomo.exe`，并下载 `geoip.metadb`、`geosite.dat`、`country.mmdb`。脚本输出资产来源 URL 与 SHA-256，便于审计。开发期若 `resources/core/mihomo.exe` 缺失，UI 在启动时给出明确提示“未找到内置内核，请运行 scripts/fetch-core.ps1 或在设置中指定 mihomo.exe 路径”（支持设置自定义内核路径，方便开发调试）。

---

## 13\. 开发环境要求（新电脑搭建清单）

### 13.1 必装组件

1. **Rust stable（MSVC 工具链）**

   - `rustup-init.exe -y --default-toolchain stable --default-host x86_64-pc-windows-msvc --profile default`
   - 初次环境检查使用 stable；P0 编译运行成功后，将 `rust-toolchain.toml` 固定为实际通过验证的版本，并提交该文件与 `Cargo.lock`。后续升级工具链单独验证，避免“新电脑当前 stable”改变构建结果。
   - 自定义安装盘（可选）：`CARGO_HOME` 与 `RUSTUP_HOME` 环境变量指向非系统盘目录，避免占用 C 盘空间。Cargo 构建缓存也会落在 `CARGO_HOME` 下，项目 `target/` 目录放在项目所在盘。

2. **Visual Studio 2022 Build Tools（C++ 构建工具）**

   - 组件要求：MSVC v143 C++ x64/x86 生成工具、Windows 10 SDK 或 Windows 11 SDK（`link.exe` + `kernel32.lib`/`d3d11.lib` 等）。

   - 命令行静默安装参考（**需要本机管理员权限，会弹一次 UAC**）：

     ```powershell
     # vs_BuildTools.exe 从 https://aka.ms/vs/17/release/vs_BuildTools.exe 下载
     .\vs_BuildTools.exe --installPath D:\Tools\vs2022-buildtools `
       --add Microsoft.VisualStudio.Workload.VCTools `
       --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
       --includeRecommended --passive --norestart --wait
     ```

   - 注意：即使主体 `--installPath` 在 D 盘，微软仍会把 Windows SDK 写到 `C:\Program Files (x86)\Windows Kits\10`（约 2\~3GB），需预留 C 盘空间与管理员权限。

   - 公司电脑若锁死管理员权限：联系 IT 预装 VS Build Tools；或在有权限的情况下用便携 MSVC 解包工具替代。

3. **Git**：用于拉取依赖与版本管理。

### 13.2 网络与编译避坑（重要）

- **公司网络代理/证书**：若公司内网需要 HTTP 代理访问外网，或公司装了自签根证书拦截 HTTPS：

  - `cargo`：在 `$CARGO_HOME/config.toml` 配置 `[http] proxy = "http://..."`（或靠 HTTPS_PROXY 环境变量），并保留稀疏索引 `sparse+https://index.crates.io/`（国内可换 rsproxy 镜像加速，公司内网不通外网时以公司代理为准）。若公司自签证书导致 TLS 报错，优先把公司根证书导入 Windows 受信任根证书并给 git/系统正确配置，不要盲目全局关闭 SSL 验证。
  - 所有直接访问 mihomo `external-controller` 的 reqwest 客户端都固定 `.no_proxy()`；服务模式中该客户端位于服务进程内，UI 的 `ServiceTransport` 不经过 HTTP 环境代理。

- **Git Bash 的** `link.exe` **陷阱（实测踩坑）**：Git for Windows 的 `/usr/bin/link.exe` 是 GNU coreutils 的“创建硬链接”命令，**不是 MSVC 链接器**！在 Git Bash 里直接 `cargo run` 可能报链接错误。**请统一在 PowerShell / CMD（或 x64 Native Tools Command Prompt）中执行** `cargo build` **/** `cargo run`。若必须在 Git Bash 编译，确保 MSVC `...\VC\Tools\MSVC\<ver>\bin\Hostx64\x64` 在 PATH 中排在 `/usr/bin` 之前。

- **Windows SDK 与 rustc 链接**：确认 `where.exe link`（PowerShell 中）返回的是 MSVC 的 `link.exe` 或当前环境能找到 VS 自带 `link.exe`（rustc 会通过注册表/Visual Studio 探测自动找到 MSVC `link.exe`，即使命令行 PATH 里没加——前提是没有 GNU `link.exe` 抢先）。rustc msvc 工具链自带自动查找 Visual Studio 的能力。

### 13.3 样式开发热更新

debug 二进制默认开启沙箱开发模式，直接在 PowerShell 运行 `cargo run -p gpui-proxy --locked` 即可与日常安装版并行隔离运行（数据根目录默认 `<仓库>/target/dev-home`，`GPUI_PROXY_HOME` 可覆盖；设 `GPUI_PROXY_SANDBOX=0` 显式退出沙箱联调真实后端；Release 恒非沙箱，`#[cfg(test)]` 单元测试默认非沙箱）。需要热重载时才可选运行 `scripts/dev-watch.ps1`（或 `scripts/dev-watch.cmd`）：脚本使用 `cargo-watch` 监听 Rust 与 Cargo 文件并自动重新编译、重启应用，缺少工具时只提示手动 `cargo install cargo-watch` 而不自动安装，脚本显式设置 `GPUI_PROXY_SANDBOX=1` 并默认 `GPUI_PROXY_HOME` 为 `<仓库>/target/dev-home`。沙箱与日常安装版的隔离包括：单实例互斥体与 UI 命令管道使用独立 `sandbox` 命名空间（`gpui-proxy-sandbox-<SID>` 与 `\\.\pipe\gpui-proxy-ui-sandbox-<SID>`），系统代理/自启/`clash://`/全局热键均为沙箱内存模拟（热键如实返回未注册状态），SCM/服务管道与真实 UAC 提权安装完全隔离，UI 顶部显示沙箱提示。也可手动设置 `GPUI_PROXY_SANDBOX=1` 运行 debug 二进制（Release 编译忽略该环境变量）；非沙箱 debug 仍使用真实平台后端与固定单实例锁。`crates/app/theme-colors.json` 被排除在进程重启监听之外，由 debug 应用每 500ms 检查文件变化；合法修改直接更新主题与页面颜色，非法文件保留上一版并显示错误。JSON 支持 `#RRGGBB`、`#RRGGBBAA` 与 `0x` 前缀，未列出的 token 使用内置默认值，可用 `GPUI_PROXY_THEME_PATH` 指定其他颜色文件。Release 默认读取 exe 同目录的 `theme-colors.json`，不存在或无效时使用嵌入的默认配色，且不启动文件监听。

---

## 14\. 编译配置与打包发行

### 14.1 Cargo profile（根 Cargo.toml）

GPUI 在纯 debug（opt-level 0）下重绘很慢、鼠标拖动卡顿，必须给核心渲染 crate 开优化（下面配置已在家用机 `cargo fetch` 验证可解析）：

```toml
[profile.dev.package.gpui]
opt-level = 3

[profile.dev.package.gpui_platform]
opt-level = 3

[profile.dev.package.gpui_sum_tree]
opt-level = 3

[profile.dev.package.gpui_util]
opt-level = 3

[profile.release]
lto = "thin"
codegen-units = 1
strip = true
# 保持默认 panic = "unwind" 以便清理；局部容错需单独设计 panic 边界
```

### 14.2 发行打包

- **开发测试包**：`cargo build --release` 产物 `gpui-proxy.exe` 与 `resources/core/`。普通模式按“exe 同级 resources/core → 仓库 resources/core → 开发用自定义路径”查找内核；该自定义路径只影响普通模式。

- **普通 UI 安装包（NSIS）**：

  - 安装到 `%LocalAppData%\Programs\gpui-proxy`，使用 `RequestExecutionLevel user`。
  - 首启或升级时将普通模式 `mihomo.exe` 与 Geo 资源同步到 `<安装目录>\core`（跟随安装目录 `$INSTDIR\core`），`-d` 指向该可写数据目录；用户数据/配置/订阅/日志根目录在未设 `GPUI_PROXY_HOME` 时同样默认在安装目录（`root = $INSTDIR` = `<程序所在目录>`，`GPUI_PROXY_HOME` 可覆盖）。同步使用临时文件和哈希校验，避免覆盖到一半被启动；卸载勾选删除数据仅删除固定配置项与子目录，绝不递归删除整个 `$INSTDIR`。
  - UI 安装目录保持当前用户可写是可以接受的，因为普通模式内核也只拥有当前用户权限；这些文件路径不能传给 SYSTEM 服务执行。

- **P3 服务组件**：主安装包检测到用户选择 TUN 后，启动独立提权安装器，按 §10.4 安装到 `%ProgramFiles%` / `%ProgramData%` 并设置 ACL。服务专用内核由该安装器同步，UI 的普通模式自定义内核路径对服务无效。

- **升级与卸载**：UI 升级只更新普通组件；服务或服务专用内核升级需要再次提权并校验版本。完整卸载先停止内核、关闭 TUN 并安全恢复系统代理，再由提权卸载器删除服务及受保护二进制；自启项、用户安装目录和用户数据按用户选择清理。提权失败时明确报告服务仍安装，不能显示“完整卸载成功”。

---

## 15\. 错误处理、日志与测试计划

### 15.1 错误呈现

- 后台错误分类成用户可读信息（不要直接把 `reqwest::Error` Debug 串甩给用户）：

  - 订阅下载失败：`订阅下载失败：无法连接服务器（HTTP 403），请检查链接是否过期或尝试开启代理更新`。
  - 配置合并失败：`覆写配置格式有误：第 X 行 YAML 解析失败`。
  - 内核启动失败：展示最近 30 行脱敏日志摘要，提供“打开日志目录”和“回退到最近可用配置重试”；服务模式日志通过 IPC 获取摘要，不要求普通用户读取受保护目录。

- 非致命操作失败统一走窗口右上角 Toast（3\~5 秒自动消失）或对应页面内联提示，不弹阻塞模态框打断用户。

### 15.2 测试策略

1. **纯逻辑单元测试**（`core-manager` / `core-api`）：

   - Merge：标量覆盖、map 递归、普通列表替换、append 在末尾兜底规则前插入、所有扩展键剔除、同名项位置与重复错误、静态引用校验，以及全部应用强制字段。
   - 分享链接：SIP002 与旧式 `ss://`、`trojan://`、字符串/数字混合的 `vmess://`、Reality/WS/gRPC 等 `vless://`；必要插件或不支持传输必须返回显式跳过原因。
   - 订阅：provider-only YAML、base64/base64url、部分无效行、超限响应、`subscription-userinfo` 的零值和响应标题解析。
   - 路径：中文、空格、`+`、`/`、emoji、百分号作为节点名时，服务端收到的路径段必须与原名称一致。
   - 原子写：替换已存在文件、目标原本不存在、写入中断、损坏 JSON 与 `.bak` 恢复；测试中监控目标路径，禁止出现“先删除造成不存在”的窗口。

2. **事务与状态机故障注入**：

   - 分别在 Prepare、pending 写入、Apply、Verify、Commit、元数据协调前后模拟失败或取消，断言 active 文件始终存在且哈希不变，重启只使用已提交版本。
   - 覆盖非 2xx 且运行态未变、非 2xx 但部分生效、204 后字段不符、进程退出、回滚重载失败；验证每种情况都进入文档指定的 Reject/回滚/重启分支，恢复失败不会无限自动循环。
   - 连续快速切节点时验证同组 PUT 串行发送、未开始请求合并、最终内核选择为最后目标；旧 `selection_seq` 的结果和迟到回读不得回滚新 UI。
   - 旧 `core_generation` 的 `/version`、WS 和 `Child::wait()` 事件在新实例运行后到达，状态必须保持在新实例。
   - Stop 与 Starting/Restarting 并发时，旧 Child 完整 wait 后才允许新启动。

3. **Mock HTTP / IPC 集成测试**：

   - 模拟 `/version`、`/proxies`、切节点 204/400、JSON 与纯文本错误、超时和断线重连，验证 Bearer 头、路径编码、有界重试与取消。
   - 模拟 `ServiceTransport` 的只读请求乱序、连接中断、超限帧和旧 `core_generation` 事件；验证未识别路由、PATCH/PUT configs 默认拒绝。相同 operation_id 重试返回原结果，不同内容返回幂等冲突，断连后先对账。

4. **真实内核端到端验收**：

   - 从真实订阅到浏览器走代理；切节点后通过连接 chains 验证实际出站。
   - 注入语法错误 Merge 和端口冲突，当前代理保持可用，随后手工重启仍进入 active（最近可用版本）。
   - 强杀 mihomo：自动退避重启，连续失败触发 Crashed；强杀 UI：普通模式 Job 中内核退出，重启时检测并修复系统代理残留。
   - 本程序开启系统代理后，人工改为其他代理；退出或异常恢复不得覆盖这次外部修改。
   - 服务模式 UI 关闭再打开必须重连原实例，不得递增端口或出现第二个 mihomo；跨宿主切换使用当前源和设置的新候选，TUN 全程系统代理关闭。
   - 最小化窗口停止连接轮询；3000 条连接时验证滚动、过滤和选中保持。

5. **P3 安全与恢复验收**：

   - 普通授权用户不能改写服务目录中的 service/core；其他用户 SID、匿名和远程管道连接被拒绝。
   - 服务拒绝绝对路径、`..`、设备路径和 reparse point 跳转；UI 文件中没有服务模式 secret，直接 HTTP 无法替代 `apply_config`。
   - 服务进程异常退出后按持久化 `desired_running` 和受保护 active 恢复；在 host_switch 各阶段强杀 UI，重启先对账服务并完成/补偿切换，普通/TUN 模式全程不产生双内核。
   - 服务重启、幂等结果淘汰和旧序号重放后，旧配置不得覆盖新配置；服务正常断开或停止退出都正确写入 `last_exit_clean=true`。
   - 服务安装、升级、完整卸载分别验证 UAC、ACL、停止 TUN 和清理结果；提权取消不能报告成功。

6. **性能基准与通过阈值**：固定并记录参考硬件、电源模式、内核版本和测试配置。冷启动与交互性能场景至少运行 5 次取中位数，24 小时稳定性测试每个候选发布版至少执行一次。初始门槛为：冷启动到首帧不超过 2s；空闲 5 分钟 UI WorkingSet 不超过 80MiB，同时单列 mihomo/service；安装包不超过 45MiB；3000 连接下滚动帧率中位数不低于 50fps；24 小时运行中，除文档定义的有界缓存外没有持续内存增长。调整门槛时必须修改文档版本并保留基准结果。

---

## 16\. 分期里程碑与完成标准（DoD）

### P0：地基跑通（1\~2 天）

- Rust stable msvc、VS Build Tools 和 GPUI 示例窗口验证通过；独立 tokio runtime、有界 channel 和 UI 回写验证通过。
- 托盘图标、最小化到托盘、单实例基础流程可用。
- 提交 `Cargo.lock`，将实际通过的 Rust 版本写入 `rust-toolchain.toml`，记录首轮冷启动和内存基线。

### P1：核心可用 MVP（5\~8 天）

- `core-api` LocalTransport REST/WS；`app-service` 单 actor、有界命令和 `core_generation` 隔离。
- `core-manager`：订阅下载与规范化、确定的 Merge、不可变源版本、候选提交/拒绝/崩溃恢复、原子元数据。
- 普通模式 Supervisor：Job 生命周期、无黑窗、退避熔断、端口重试、旧事件隔离。
- 系统代理比较后恢复、WinInet 刷新和异常残留修复。
- 代理、订阅、基础设置和托盘页面；`scripts/fetch-core.ps1` 与普通模式内置资源在 P1 就可用。
- **完成标准**：真实订阅到浏览器代理全流程通过；§15.2 的事务故障注入、快速切节点与迟到回读、强杀内核/UI、注册表写入中崩溃和外部修改系统代理测试全部通过。

### P2：体验完整（5\~8 天）

- 连接、规则、日志、速率图；可见时轮询和有界 UI 合并达到性能门槛。
- 自动更新、分享链接批量导入、普通模式自定义内核路径、自启、单实例与安全深链。
- 主题、错误提示、滚动日志、普通 UI NSIS 安装包及资源同步。
- **完成标准**：24 小时稳定性、3000 连接、安装包体积、冷启动和 UI 内存达到 §15.2 阈值；普通安装/升级/卸载完成自启和资源清理，用户数据按选择保留。

### P3：TUN 与高级能力（8\~15 天）

- 受保护服务安装目录、服务专用内核、授权 SID 管道 ACL、长度前缀 IPC 与请求白名单。
- ServiceTransport、服务独占 secret、受保护配置事务、路径边界、操作高水位/幂等、host_switch 崩溃恢复与 UI 重连。
- TUN 开关、跨宿主切换、非 TUN 回退、服务组件升级和完整卸载。
- Merge 专用编辑器、模板预设、配置备份导入导出；导出时明确提示其中包含订阅凭据。
- **完成标准**：§15.2 的全部 P3 安全与恢复测试通过；服务安装、服务组件升级和卸载按需提权，日常反复开关 TUN 零 UAC、无黑窗；关闭 TUN 后回读配置并验证实际路由恢复。

---

## 附录 A：可直接使用的初始 Cargo 文件（P0 起点）

在全新目录 `gpui-proxy` 中先建最小 crate 验证环境，跑通后再重构成 §12 的 workspace 结构（推荐直接按 §12 workspace 建，或先用单 crate P0 跑通再拆，后者对第一次上手 GPUI 的人阻力最小）。

### 单 crate P0 验证版 `Cargo.toml`

```toml
[package]
name = "gpui-proxy"
version = "0.1.0"
edition = "2024"

[dependencies]
gpui-kit = "=1.1.0"
tokio = { version = "1", features = ["rt-multi-thread", "time", "sync"] }
async-channel = "2"

[profile.dev.package.gpui]
opt-level = 3

[profile.dev.package.gpui_platform]
opt-level = 3

[profile.dev.package.gpui_sum_tree]
opt-level = 3

[profile.dev.package.gpui_util]
opt-level = 3
```

（注：在 workspace 中，如果多 crate 共依赖，把 `[profile]` 段放在**workspace 根 Cargo.toml** 才生效，子 crate 里的 `[profile]` 会被 Cargo 忽略并警告。）

### `.gitignore`

```gitignore
/target
/resources/core/*.exe
/resources/core/*.metadb
/resources/core/*.dat
/resources/core/*.mmdb
/data/
```

### P0 `src/main.rs`（界面 + 后台 tokio 桥接示例，必须实际编译与交互验证）

```rust
use gpui_kit::component::button::*;
use gpui_kit::component::label::Label;
use gpui_kit::component::*;
use gpui_kit::base::StyledExt;
use gpui_kit::*;
use std::sync::OnceLock;

static GPUI_PROXY_TOKIO: OnceLock<tokio::runtime::Handle> = OnceLock::new();

pub struct DemoView {
    status: String,
    tx: async_channel::Sender<String>,
}

impl Render for DemoView {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .v_flex()
            .gap_3()
            .size_full()
            .items_center()
            .justify_center()
            .child(Label::new(self.status.clone()))
            .child(
                Button::new("ping")
                    .primary()
                    .label("触发后台任务")
                    .on_click({
                        let tx = self.tx.clone();
                        move |_, _, _| {
                            let tx = tx.clone();
                            GPUI_PROXY_TOKIO.get().unwrap().spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                let _ = tx.send("后台 tokio 已回包".to_string()).await;
                            });
                        }
                    }),
            )
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let _ = GPUI_PROXY_TOKIO.set(runtime.handle().clone());

    let (tx, rx) = async_channel::bounded::<String>(64);

    gpui_kit::application().run(move |cx| {
        gpui_kit::init(cx);

        gpui_kit::open_window(WindowOptions::default(), cx, move |_, cx| {
            let view = cx.new(|_| DemoView {
                status: "Ready".to_string(),
                tx: tx.clone(),
            });
            let view_weak = view.downgrade();
            cx.spawn(async move |cx| {
                while let Ok(msg) = rx.recv().await {
                    // WeakEntity::update 在窗口已关闭时返回 Err，退出循环即可
                    if view_weak
                        .update(cx, |v, cx| {
                            v.status = msg;
                            cx.notify();
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
            view
        })
        .detach_and_log_err(cx);
    });
}
```

> 注：`async move |cx| ...` 是 Rust 1.85 起稳定的 async closure，并非 edition 2024 专属；本项目仍统一使用 edition 2024。P0 必须以实际编译和窗口交互验证 `gpui-kit = "=1.1.0"` / `gpui = "=0.3.0"` 的 API。升级任一组件或工具链时重新编译并运行示例，不能只依据类型名称推断兼容。

---

## 附录 B：节点分享链接解析要点

1. `ss://`（Shadowsocks）

   - SIP002：`ss://<userinfo>@<host>:<port>#<name>`，其中 `<userinfo>` 可能是 base64url 编码的 `method:password`，也可能是明文 `method:password`（含 URL 编码的特殊字符，先 percent-decode）。
   - 旧格式：`ss://<base64(method:password@host:port)>#<name>`（注意 base64 串可能含 `/` 或 `+`，切分最后一个 `@` 之前先做整体 base64 检测或按 `@` 判断）。
   - 映射 mihomo 字段：`{ "name": ..., "type": "ss", "server": host, "port": port_u16, "cipher": method, "password": password }`。插件参数（`plugin`/`plugin-opts`）首版仅导入已明确支持的映射；其余节点标记为不支持并跳过，不能删除插件后按普通 SS 节点导入。

2. `trojan://`

   - `trojan://<password>@<host>:<port>?sni=...&allowInsecure=...&type=ws&path=...&host=...#name`
   - 映射：`type: trojan`、`password`、`server`、`port`（默认 443）、`sni`（或 query `peer`）、`skip-cert-verify`（`allowInsecure=1`）；若 `type=ws` 补 `network: ws` 和 `ws-opts: { path, headers: { Host } }`；`security=tls` 是默认行为。

3. `vmess://`

   - 后面整段为 base64 标准编码 JSON（去换行），字段：`ps`（名称）、`add`（server）、`port`（字符串或数字！统一解析成字符串再 parse u16）、`id`（uuid）、`aid`（alterId，字符串或数字兼容，mihomo 里为 `alterId`）、`scy`（cipher，默认 `auto`）、`net`（`tcp`/`ws`/`grpc` 等 → `network`）、`type`（header type，如 `http`）、`host`、`path`、`tls`（仅字符串 `tls` 映射为 `tls: true`，其他值显式处理）、`sni`。
   - 映射：`{ name, type: "vmess", server, port, uuid: id, alterId: aid, cipher: scy_or_auto, network: net, tls: tls=="tls", servername: sni, ws-opts: ... }`（按需附加）。

4. `vless://`

   - URL 格式 `vless://<uuid>@<host>:<port>?type=tcp&security=reality&pbk=...&fp=chrome&sni=...&sid=...&flow=xtls-rprx-vision#name`
   - 映射：`type: vless`、`uuid`、`server`、`port`、`network`（`type` query）、`udp: true`；`tls`：`security` 为 `tls` 或 `reality` 时 `tls: true`；`reality-opts: { public-key: pbk, short-id: sid }`、`client-fingerprint: fp`、`servername: sni`、`flow`（有则带）。

导入后自动按名称去重（重名追加序号），并给本地配置生成固定名为 `Proxy` 的 `type: select` 默认策略组（包含全部节点 + `DIRECT`）与规则 `MATCH,Proxy`。无可用节点时使用 §5.4 的 DIRECT-only 模板。

---

## 附录 C：参考资料链接

- mihomo 官方仓库与 Wiki（配置字段、API 说明）：[https://github.com/MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 、API 文档参考 [https://wiki.metacubex.one/](https://wiki.metacubex.one/) 及 Swagger（mihomo 仓库内 `docs/` 或在线 Swagger 页面）

- mihomo Releases（内核二进制与 Geo 资源来源）：[https://github.com/MetaCubeX/mihomo/releases](https://github.com/MetaCubeX/mihomo/releases) ；Geo 数据通常随 Release 附带或来自 `MetaCubeX/meta-rules-dat`

- GPUI 官方 crate（版本 0.3.0、pre-1.0 说明、API 文档）：[https://crates.io/crates/gpui](https://crates.io/crates/gpui) 、[https://docs.rs/gpui](https://docs.rs/gpui)

- `gpui-kit` / `gpui-component`（组件库源码、示例、Gallery 运行方式）：[https://github.com/longbridge/gpui-component](https://github.com/longbridge/gpui-component) 、文档站 [https://gpui-kit.com/docs/getting-started](https://gpui-kit.com/docs/getting-started)

  - 本地离线查组件用法最快方式：`git clone https://github.com/longbridge/gpui-component`，直接看仓库里 `examples/` 目录下的示例源码（表格、虚拟列表、图表、表单、弹窗、Dock 都有完整可跑示例）。

- Rust WinInet 系统代理刷新文档：Microsoft Learn `InternetSetOptionW`（`INTERNET_OPTION_SETTINGS_CHANGED = 39`、`INTERNET_OPTION_REFRESH = 37`）。

---

## 附录 D：带到新电脑上给 AI 编码助手的启动提示词（可直接复制）

> 下面这段话连同本文件（`DESIGN.md`）一起交给新电脑上的 Kimi Code / 编码助手即可启动开发：

```text
我要按当前目录下的 DESIGN.md 实现一款 Rust + GPUI（gpui-kit）+ mihomo sidecar 的 Windows 原生代理客户端。请先完整阅读 DESIGN.md，并严格按其中的默认决策 D1~D9、架构、目录结构、安全和节流要求执行。

本轮任务（先做环境与 P0，再视完成情况推进 P1）：
1. 只做只读环境检查：rustc/cargo/rustup 版本、当前 target 是否为 x86_64-pc-windows-msvc、是否存在 MSVC link.exe 与 Windows SDK（用 vswhere 检查）。如需安装 Rust 或 VS 2022 Build Tools，先告诉我准备装什么、装到哪里、是否会弹 UAC 或写 C 盘，得到我确认后再装。编译命令一律在 PowerShell/CMD 下执行，不要在 Git Bash 里直接 cargo build/run（避免 Git 自带 GNU link.exe 干扰）。
2. 在本目录创建 Cargo 工程（直接用 DESIGN.md §12 的 workspace 结构或附录 A 的最小起步工程，推荐先跑通附录 A 再拆 workspace），固定 gpui-kit = "=1.1.0"，并确保其 gpui 依赖对齐 =0.3.0（不要混入不同来源的 gpui）。先运行 cargo fetch 验证拉取依赖正常（中国大陆网络可配置 rsproxy 稀疏索引镜像），再编译运行 P0 示例窗口确认 GPUI 能正常渲染和交互。
3. P0 通过后按 DESIGN.md 的顺序推进 core-api、app-service 与 core-manager（订阅解析、YAML Merge、候选配置事务、原子写盘、带 Job 和 core_generation 的 Supervisor），并为纯逻辑和故障注入部分写测试（DESIGN.md §15.2）。普通模式 mihomo.exe 放 resources/core/，提供 scripts/fetch-core.ps1 固定版本并校验预期 SHA-256；P3 服务组件必须遵守受保护目录和 ServiceTransport 边界。
4. 遵守编码规范：不写多余注释、模块结构清晰、所有 UI 更新只在 GPUI 上下文内执行，长任务/网络/文件 IO 不阻塞 UI 线程。每完成一个可运行阶段，实际运行验证并告诉我验证结果和下一步。
```
