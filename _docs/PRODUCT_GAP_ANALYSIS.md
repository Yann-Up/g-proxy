# `GProxy` 产品功能成熟度评估与对标 Clash 能力差距分析

> **对标基线**：Windows 主流 mihomo 系桌面客户端（**Clash Verge Rev**、**Mihomo Party / Clash Party**、**FlClash**）。
> **评估方法**：基于当前代码仓（`main` `8ba516d`）实际落地能力逐项核对，不依赖历史设计文档臆测。

---

## 一、核心结论：工程底座已达一线，但产品体验还差“临门一脚”

- **工程与架构优势（甚至强于多数 Electron/Tauri 竞品）**：
  - 纯 Rust + GPUI 原生渲染（低常驻内存、无 WebView2/Electron 负担、3,000+ 连接虚拟列表顺滑）；
  - 严格的原子候选配置事务 + LKG 回滚 + 宿主机系统代理防误覆盖备份恢复；
  - 独立的 Windows SYSTEM 特权服务架构，实现日常零 UAC 切换 TUN、受保护目录 ACL/重解析点校验与服务侧 secret 隔离；
  - 6 个核心页面（代理、连接+60 样本实时流量图、订阅、规则、日志、设置）与托盘基础闭环已经跑通。
- **产品短板（当前作为“主力日用 Clash 替代品”的主要卡点）**：
  - **底子好，但“高频日用能力”缺口明显**：后端已经写好 826 行 YAML Merge 覆写引擎、`core-api` 已经写好 Proxy Providers API，但 UI 与 `AppActor` **完全没暴露入口**；
  - **2025–2026 现代协议覆盖不全**：单节点分享链接不支持 `hysteria2://`/`hy2://`、`tuic://`、`wireguard://`、`socks5://`，也不能导入本地 `.yaml` 文件；
  - **托盘与选节点高频动作缺失**：托盘不能切代理模式（规则/全局/直连），节点列表不能按延迟排序、不能复制终端代理环境变量命令；
  - **TUN / DNS 过于僵化**：写死了极简 `fake-ip-filter`（仅 3 条）、不支持 IPv6/Strict-Route/Fake-IP 缓存清理、不支持 UWP 应用回环豁免、不支持 Geo 数据库在线手动更新。

> **一句话战略建议**：先按既定计划走完 **Wave 1 返修 → Wave 2~5 架构重构与分包**（把地基彻底理顺、消灭巨型单体），然后在干净的模块化架构上投入 **Product Wave（P-1 高频刚需 → P-2 Windows 进阶体验）**，即可让 GProxy 真正具备替代 Clash Verge Rev / Mihomo Party 的日用竞争力，同时牢牢守住“原生轻量 + 安全”的差异化护城河。

---

## 二、逐项功能对标矩阵（GProxy 现状 vs 主流 Clash 客户端）

| 能力域 | 主流 Clash 客户端标配 | GProxy 当前实测现状 | 差距评级 |
| --- | --- | --- | :---: |
| **核心与模式** | Rule / Global / Direct 切换、热重载、异常回滚、内核切换 | ✅ 全部具备（支持自定义内核路径 + 候选配置回滚） | 已达标 |
| **系统代理** | 一键开关、Bypass 列表、退出自动恢复、防污染 | ✅ 全部具备（带安全对比恢复，优于多数竞品） | 领先 |
| **TUN 模式** | 特权服务零 UAC 开关、协议栈切换 (`mixed`/`system`/`gvisor`)、严格路由、IPv6、DNS/Fake-IP 调优、清 Fake-IP 缓存 | ⚠️ 仅支持开关与 `stack` 切换；`strict-route`/`ipv6`/DNS/`fake-ip-filter`（仅 3 条！）全部硬编码在 `host_switch.rs` 中，无清 Fake-IP 缓存 | **P1 关键短板** |
| **订阅导入** | URL 远程导入、`clash://` 深链、自动更新、流量/到期展示、本地 `.yaml` 文件导入、编辑订阅（改名/改 URL/改 UA/走代理更新） | ⚠️ 缺 **本地 `.yaml` 文件导入**、缺 **编辑已有订阅（改名/URL/UA/更新策略）**、缺 **剪贴板一键导入** | **P1 关键短板** |
| **单节点分享链接** | `ss`、`vmess`、`trojan`、`vless`、**`hysteria2`/`hy2`**、**`tuic`**、`socks5`、`wireguard` | ⚠️ 仅支持 `ss`/`vmess`/`trojan`/`vless`；**Hysteria2 / TUIC / WireGuard / SOCKS5 全部跳过** | **P1 关键短板** |
| **配置覆写（Override）** | 全局 & 单订阅 YAML Merge 覆写、查看/编辑配置文件、外部编辑器打开 | ❌ **严重落差**：`core-manager/src/merge.rs`（826 行）和 `actor.rs` 加载链已完整实现，但 **零 `AppCommand`、零 UI 入口**，用户完全用不上 | **P0 核心缺口** |
| **代理与策略组** | 节点搜索、延迟测速、**按延迟/名称排序**、**隐藏不可用/超时节点**、定位当前节点、**Proxy Providers（代理集合）展示与手动刷新**、链式策略组真实落地节点展示 | ⚠️ 缺 **延迟排序**、缺 **隐藏超时节点**、缺 **Proxy Providers 展示/刷新**（`core-api` 已有接口但未接出）、缺定位选中节点 | **P1 关键短板** |
| **托盘快捷菜单** | 显示/隐藏窗口、**切换代理模式（规则/全局/直连）**、系统代理开关、TUN 开关、快捷切节点、复制终端代理命令、退出 | ⚠️ 仅 4 项（内核/系统代理/TUN/退出），**缺代理模式切换与复制代理命令** | **P1 关键短板** |
| **连接与流量** | 虚拟滚动列表、实时速率图、按域名/IP/协议筛选、**按进程名/规则筛选与详情面板**、关闭单条/全部连接 | ✅ 基础优秀（3,000+ 连接流畅 + 60 样本图）；缺进程名筛选与连接详情抽屉 | P2 增强 |
| **规则与 Providers** | 规则列表搜索排序、**Rule Providers 查看与更新** | ⚠️ 仅有 `/rules` 列表，缺 Rule Providers 状态与更新 | P2 增强 |
| **Windows 专项工具** | 开机自启、**静默启动到托盘**、**复制终端代理命令（PS/CMD/Bash）**、**UWP 回环豁免**、**GeoIP/GeoSite 在线更新**、局域网本机 IP 展示 | ⚠️ 仅有开机自启与只读 Geo 状态卡；其余 5 项均缺失 | **P1/P2 缺口** |
| **可维护与扩展** | 多主题、中英双语、自定义快捷键、配置备份导入导出 | ⚠️ 有 4 套主题（暂未持久化）；快捷键硬编码；无配置备份导出 | P2 增强 |

---

## 三、推荐产品补齐路线图（建议在 Wave 4 模块拆解完成后切入，或穿插高 ROI 项）

> **架构协同原则**：在 Wave 4（`WP-12` ~ `WP-15`）将 `ui.rs`、`actor.rs`、`core-manager`、`subscription` 拆干净后再加新页面/新命令，开发成本可降 60% 以上，且不会再制造新的上帝文件。

### Product Wave P-1：日用核心闭环（上线前强烈建议补齐，直接决定能否替代 Clash）

1. **打通 YAML Merge 覆写能力（把已写好的 826 行后端真正交到用户手里）**
   - 后端（`app-service` + `core-manager`）：补齐单订阅 `merge.yaml` 与全局 `global-merge.yaml` 的读取、静态校验（复现有 `apply_merge_layer` + `validate_static_config`）、原子保存与热重载命令；支持在系统默认编辑器中安全打开配置目录/覆写文件并一键重新校验应用。
   - UI（订阅页卡片）：为每个订阅增加「覆写配置（Merge）」与「查看脱敏生效配置」弹窗/抽屉，内置常用快捷模板（追加直连/代理规则 `+rules`、自定义 DNS）。
2. **托盘 & 开发者高频快捷操作**
   - 托盘右键菜单新增：**代理模式子菜单（规则 / 全局 / 直连，带勾选状态）**、**打开主窗口**、**复制代理环境变量（PowerShell / CMD / Bash）**。
   - 顶栏/设置页同样提供「复制终端代理命令」按钮与「开机静默启动到托盘」开关；开启 `allow-lan` 时自动展示本机局域网 IPv4 地址 + 端口。
3. **节点页高频交互补齐**
   - 增加 **节点排序切换**（默认顺序 / 延迟升序 / 名称排序）与 **隐藏超时节点** 过滤按钮；增加 **定位到当前选中节点** 快捷按钮。
   - 接通 `core-api` 现成的 **Proxy Providers（代理集合）** 与 **Rule Providers（规则集合）**：展示每个 Provider 节点数、流量/到期、更新时间，支持单个/全部手动刷新与健康检查。
4. **订阅管理与现代协议补齐**
   - `crates/subscription`（`link_parse`）：新增 **`hysteria2://` / `hy2://`**、**`tuic://`**、**`socks5://`**（以及可选 `wireguard://`）解析器，保持“不支持参数显式跳过不静默丢弃”的安全语义。
   - 支持 **本地 `.yaml` / `.yml` 文件导入**（文件选择器或拖拽）与 **编辑已有订阅**（修改名称、URL、自定义 User-Agent、更新时直连/走代理策略）。
5. **TUN / DNS 生产级可用性补齐**
   - 扩充默认 `fake-ip-filter` 至真实 Windows 日用安全基线（涵盖 NTP `time.windows.com`/`pool.ntp.org`、Windows 网络连通性探测 `dns.msftncsi.com`、局域网/mDNS `+.lan`/`+.local`、常见 STUN/微信/QQ/游戏联机域），避免开 TUN 后误报“无 Internet”或通话断连。
   - 暴露核心 TUN / DNS 可配置项（均带严格校验，兼容服务模式特权边界）：`strict-route`、`ipv6`、`enhanced-mode`（`fake-ip` / `redir-host`）、自定义 `fake-ip-filter` 追加列表、上游 DNS 与 **清空 Fake-IP 缓存（`POST /cache/fakeip/flush`）**。

### Product Wave P-2：Windows 深度体验与运营级完善（第二梯队）

6. **GeoIP / GeoSite 安全手动更新**：在设置页「内核与 Geo 资源状态」卡片增加「检查并更新 Geo 数据」按钮（走控制面安全下载 + SHA-256 校验 + 原子替换，支持直连/经本地代理下载，更新后热重载内核）。
7. **Windows UWP 应用回环豁免工具**：在 `crates/platform` 封装 `NetworkIsolationEnumAppContainers` / `NetworkIsolationSetAppContainerConfig`（需 UAC 时通过提权辅助或按需触发），让系统代理模式下 Microsoft Store / Xbox / UWP 应用也能正常走代理。
8. **连接页与日志页进阶**：连接页增加「按进程名过滤」与「连接详情抽屉」（展示完整进程路径、规则类型/载荷、代理链）；支持导出脱敏诊断包（系统信息 + 最近脱敏日志 + 脱敏配置摘要，方便用户报 Bug）。
9. **配置备份与快捷键**：支持导出/导入用户偏好与覆写模板；支持自定义全局快捷键（增加“切换系统代理”“切换代理模式”动作）。

---

## 四、明确“不做”清单（守住 GProxy 差异化定位）

| 非目标项 | 坚持不做的理由 |
| --- | --- |
| **内嵌 JavaScript 覆写引擎** | 安全攻击面大、引入重型 JS 运行时违背轻量定位；YAML Merge 覆写已覆盖 95%+ 真实需求（对齐 `design.md` D5）。 |
| **sing-box 等多内核双栈抽象** | 维护成本翻倍且会稀释 mihomo 深度特性（Provider、Fake-IP、Group Delay、TUN 栈调优）的打磨质量。 |
| **内置广告/机场导航/云账号同步** | 破坏原生工具的纯净感与开源信任背书；配置备份采用本地加密导出或后续可选标准 WebDAV 即可。 |
