# DNS Shield 开发说明

面向想了解实现或自己改代码的人。普通用户请看仓库根目录的 [README.md](../README.md)。

## 技术栈

- 界面：原生 WebView2 窗口（`wry` + `tao`），前端是内嵌进 exe 的 HTML / CSS / JS（`include_bytes!` 打包，无第三方前端依赖，不联网加载任何资源）
- 托盘：`tray-icon` 原生托盘图标与菜单（左键显示 / 置前主窗口，右键快速切换服务商、测速、泄露检测、恢复、重置、退出）
- 单实例：命名互斥量；重复启动时通过 `POST /api/show_window` 唤起已有实例的窗口
- 后端：纯 Rust，DoH 使用系统 TLS（`native-tls` / SChannel），不依赖 OpenSSL
- 本地 HTTP 服务只监听 `127.0.0.1` 随机端口，使用一次性令牌（Header / Cookie）+ Host / Origin 校验，拒绝外部网页访问

## 目录结构

```
dnsshield-rs/
  Cargo.toml / Cargo.lock
  build.rs                 解码 base64 图标资源到 OUT_DIR + 图标资源嵌入（windres）+ 自动复制 WebView2Loader.dll 到输出目录
  src/
    main.rs                入口：参数解析、UAC 提权、单实例唤起、无窗口保活
    app.rs                 原生窗口（tao + wry WebView2）、关闭隐藏到托盘、托盘菜单与气泡
    core.rs                业务核心：状态机、应用/恢复/重置、测速、泄露检测编排、代理、诊断、本地 DNS 转发、开机启动状态、历史
    server.rs              本地 HTTP 服务：静态资源 + JSON API + 令牌校验
    update.rs              自动更新：启动检查 GitHub Releases、校验并下载 exe、覆盖当前程序、重启生效
    probe.rs               RFC 8484 DoH 探测（TLS + 证书校验）、错误分类与中文建议、并发测速、经代理探测、连接池与 TLS 连接复用
    proxy.rs               本地 HTTP CONNECT / SOCKS5 握手与隧道、配置脱敏、代理端口扫描、系统/环境代理读取
    localdns.rs            本地 DNS 转发：127.0.0.1:53 与 [::1]:53（UDP + TCP）→ DoH POST，固定工作线程池 + 应答缓存
    autostart.rs           开机启动：通过 Windows 计划任务（任务名 DNSShield，登录触发、最高权限）实现
    diagnose.rs            网络诊断：直连 / 经代理对照与建议
    leakcheck.rs           DNS 泄露检测 8 项检查 + 出口比对
    system_backend.rs      Windows 后端（PowerShell 快照/应用/恢复/重置、SMHNR 注册表、能力探测）与模拟后端
    ps_scripts.rs          内嵌 PowerShell 脚本模板
    providers.rs           10 家 DoH 服务商
    dns.rs                 DNS 报文构造 / 解析 / SERVFAIL / 缓存 TTL 解析（含单元测试）
    region.rs              公网位置判断（国内 / 境外）
    store.rs               state.json 原子写入、损坏备份、30 条历史
    util.rs / logging.rs / paths.rs
  web/
    index.html             控制台页面（DNS 设置 / 测速 / 泄露检测 / 代理与诊断 / 使用说明）
    app.js / style.css / favicon.svg
  assets/                  图标资源（以 base64 文本 .b64 保存，构建时由 build.rs 解码到 OUT_DIR）
  docs/
    DEVELOPMENT.md         本文件
    GUIDE*.md              五种语言的图文使用说明书
    screenshots/           README 与使用说明书配图（实际界面，网络名和 IP 已隐藏）
```

## 构建

环境：Rust（GNU 工具链 `x86_64-pc-windows-gnu`）+ MinGW-w64（提供 `windres` / 链接器）。

```powershell
$env:PATH = "$env:USERPROFILE\.mingw\mingw64\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
cd dnsshield-rs
cargo build --release
```
（首次构建需要联网下载依赖；依赖已缓存后可加 `--offline`。）

产物：

- `target\release\DNSShield.exe`
- `target\release\WebView2Loader.dll`（`build.rs` 自动复制；**分发时必须与 exe 放在同一目录**）

单元测试：

```powershell
cargo test --offline
```

## 运行参数

| 参数 | 说明 |
| --- | --- |
| `--simulate` | 模拟演示模式（内存模拟系统 DNS，不修改任何真实系统设置）；也可用 `DNSSHIELD_SIMULATE=1` |
| `--serve` | 只启动本地 HTTP 服务（默认随机选择或用 `--port` 指定），不创建窗口与托盘，启动后打印带令牌 URL |
| `--port N` | 指定本地服务端口 |
| `--no-window` | 启动后不自动打开控制台窗口 |
| `--autostart` | 开机自启时由计划任务调用：只在托盘后台启动，不弹窗口；已有实例在运行时静默退出 |
| `--no-tray` | 不创建托盘图标（关闭窗口即退出） |
| `--no-elevate` | 不请求管理员权限 |
| `--data-dir PATH` | 指定数据目录（默认 `%APPDATA%\DnsShield`；也可用 `DNSSHIELD_DATA_DIR`） |
| `--verbose` | 同时把日志输出到标准错误（也可用 `DNSSHIELD_LOG_STDERR=1`） |
| `--version` / `--help` | 版本 / 帮助 |

## 实现要点与注意事项

- 真实模式（非 `--simulate`）需要管理员权限。系统级加密 DNS 要求 Windows 11（Build 22000 及以上，21H2 起的所有版本），并且启动时会在运行时探测 PowerShell 是否存在 `Add-DnsClientDohServerAddress` 命令；Windows 10 会明确提示系统没有系统级 DoH。开机启动在 Windows 10 / 11 均可用。
- 本地 DNS 转发会占用 `127.0.0.1:53` 和 `[::1]:53`（UDP + TCP），运行期间程序需要保持开启，退出时会自动恢复原系统 DNS。
- 界面版本号在 `src/main.rs` 的 `VERSION` 常量中，改版本时同步改 `Cargo.toml`、`web/index.html` 和 `web/app.js` 里的默认值。
- WebView2 的 runtime 缓存固定放在数据目录下的 `webview2` 子目录（`app.rs` 里通过 `WebContext::new` 指定），不会在 exe 旁边生成 `DNSShield.exe.WebView2`。
- 窗口「关闭即隐藏到托盘」通过拦截窗口 `WM_CLOSE` 消息实现；`--no-tray` 调试模式下关闭窗口直接退出。
- 本地 DNS 转发到上游 DoH 会复用加密连接（按上游 IP + 主机名 + 代理缓存，空闲 25 秒有效），并带 TTL 应答缓存（5 秒～10 分钟）；更换上游或代理会清空缓存。
- 数据目录默认 `%APPDATA%\DnsShield`，`state.json` 字段用 `serde(default)`，旧版本文件缺字段会自动取默认值。
- 自动更新：程序启动 1.5 秒后在后台请求 GitHub `releases/latest`，用 `tag_name` 与 `VERSION` 比较；发现更新版本且发布包含 `DNSShield.exe` 资产时进入 `available` 阶段，由前端弹窗确认。下载后会校验 MZ 头和最小文件大小，把当前 exe 改名为 `.old` 再写入新文件，完成后提示重启；重启由独立 `cmd` 延迟 1 秒拉起新程序并退出旧进程。下次启动时清理 `.old`。HTTPS 客户端基于 `native-tls` 实现，支持系统/环境变量 HTTP 代理。环境变量 `DNSSHIELD_UPDATE_API` 可覆盖检查地址（供本地模拟测试），`DNSSHIELD_UPDATE_DISABLE=1` 可关闭自动检查；发布新版本时需同步提升 `VERSION` 并上传包含 `DNSShield.exe` 的 Release。

## 模拟模式自测

```powershell
.\target\release\DNSShield.exe --simulate --serve --no-window --no-tray --port=8791 --data-dir=C:\Temp\ds-test
```

启动后读取数据目录下的 `runtime.json`，里面有带令牌的本地地址。常用接口：`/api/state`、`/api/test`、`/api/apply`、`/api/leakcheck`、`/api/proxy`、`/api/proxy/scan`、`/api/diagnose`、`/api/local_proxy`、`/api/autostart`、`/api/refresh`、`/api/restore`、`/api/reset`、`/api/update`、`/api/update/check`、`/api/update/download`、`/api/update/restart`、`/api/quit`。