# 代码签名与发布产物校验指南

GProxy 包含原生提权服务安装器（`gpui-proxy-service-setup.exe`）、Windows SYSTEM 服务（`gpui-proxy-service.exe`）与内嵌 mihomo 内核。为了降低 Windows SmartScreen 拦截并保证供应链可验证，本项目提供完整的代码签名流水线与离线哈希校验流程。

## 1. 用户侧离线校验（无需信任中间渠道）

从 [GitHub Releases](https://github.com/Yann-Up/g-proxy/releases) 下载安装包与 `SHA256SUMS.txt` 后，在 PowerShell 中执行：

```powershell
# 1) 校验安装包 SHA-256
Get-FileHash .\gpui-proxy-0.1.0-win-x64.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt

# 2) （如已拉取源码仓）校验完整元数据、PE 版本与可选签名
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1 `
  -VerifyOnly -InstallerPath .\gpui-proxy-0.1.0-win-x64.exe
```

如该版本启用了 Authenticode 签名，附加 `-RequireSigned` 参数可强制校验证书链与时间戳有效。

## 2. 发布者启用 Authenticode 代码签名

`scripts/package.ps1` 与 `.github/workflows/release.yml` 已原生支持按顺序签名全部产物：
1. `gpui-proxy.exe`、`gpui-proxy-service.exe`、`gpui-proxy-service-setup.exe`
2. NSIS 卸载程序（经 `!uninstfinalize` 回调）
3. 最终安装包 `gpui-proxy-<version>-win-x64.exe`

### 推荐的开源免费签名方案
- **[SignPath.io](https://signpath.io/)**（Open Source 免费计划）：直接对接 GitHub Actions 构建产物，零私钥托管风险，可获得受 Windows SmartScreen 信任的组织签名。
- **自持 EV / OV 代码签名证书**：在 GitHub 仓库 Secrets 中配置：
  - `SIGN_CERT_THUMBPRINT`：证书指纹
  - `SIGN_TIMESTAMP_URL`：RFC 3161 时间戳服务器（如 `http://timestamp.digicert.com`）
  - 仓库 Variables 可选配置 `SIGNTOOL_PATH`
  然后在 Actions 手动触发 `Release` 工作流并勾选 `sign=true`。

## 3. 同步更新 Winget 与 Scoop 清单

每次正式发布生成 `SHA256SUMS.txt` 后，可执行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/update-pkg-manifests.ps1 `
  -Version 0.1.0 `
  -Sha256SumsPath target/package/Release/SHA256SUMS.txt
```

随后可将 `packaging/winget/` 提交至 `microsoft/winget-pkgs`，或将 `packaging/scoop/gproxy.json` 同步至个人/社区 Scoop Bucket。
