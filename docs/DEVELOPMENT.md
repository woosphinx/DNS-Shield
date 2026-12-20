# DNS Shield 开发说明

面向想了解实现或自己改代码的人。普通用户请看仓库根目录的 [README.md](../README.md)。

## 技术栈

- 界面：原生 WebView2 窗口（`wry` + `tao`），前端是内嵌进 exe 的 HTML / CSS / JS（`include_bytes!` 打包，无第三方前端依赖，不联网加载任何资源）；窗口只是控制前端，不承担 DNS 转发
- 后台核心：独立常驻的 daemon 角色，负责本地 DNS 转发、智能分流、代理探活、系统 DNS 维护、泄露检测与网络事件自愈；看门狗角色在后台核心异常退出且系统 DNS 仍指向本地转发时尝试恢复 DNS 快照
- 托盘：`tray-icon` 原生托盘图标与菜单（左键显示 / 置前主窗口，右键快速切换服务商、测速、泄露检测、恢复、重置、退出）
- 单实例：界面使用命名互斥量；重复启动时通过 `POST /api/show_window` 唤起已有界面，并自动连接正在运行的后台核心；`--daemon` 独立运行后台核心
- 后端：纯 Rust，DoH 使用系统 TLS（`native-tls` / SChannel），不依赖 OpenSSL
- 本地 HTTP 服务只监听 `127.0.0.1` 随机端口，使用一次性令牌（Header / Cookie）+ Host / Origin 校验，拒绝外部网页访问；界面隐藏或最小化时暂停状态轮询与 CSS 动画

## 目录结构

```
dnsshield-rs/
  Cargo.toml / Cargo.lock
  build.rs                 解码 base64 图标资源到 OUT_DIR + 图标资源嵌入（windres）+ 自动复制 WebView2Loader.dll 到输出目录
  src/
    main.rs                入口：参数解析、UAC 提权、单实例、角色分发（界面 / --daemon 后台核心 / --watchdog 看门狗）
    app.rs                 原生窗口（tao + wry WebView2）、关闭隐藏到托盘、窗口隐藏/最小化时暂停渲染、托盘菜单与气泡
    client.rs              界面与后台核心之间的连接与保活、自动拉起后台核心
    core.rs                后台核心业务：状态机、应用/恢复/重置、测速、泄露检测编排、代理、诊断、本地 DNS 转发、网络变化/睡眠恢复自愈、开机启动状态、历史
    watchdog.rs            看门狗：后台核心异常退出后，若系统 DNS 仍指向本地转发则恢复启用前 DNS 快照
    webrtc_guard.rs        可选浏览器 WebRTC 防护：Chrome / Edge / Brave 策略 + Windows 防火墙出站规则、备份与恢复
    server.rs              本地 HTTP 服务：静态资源 + JSON API + 令牌校验
    update.rs              自动更新：启动检查 GitHub Releases、校验并下载 exe、覆盖当前程序、重启生效
    probe.rs               RFC 8484 DoH 探测（TLS + 证书校验）、错误分类与中文建议、并发测速、经代理探测、连接池与 TLS 连接复用
    proxy.rs               本地 HTTP CONNECT / SOCKS5 握手与隧道、配置脱敏、代理端口扫描、系统/环境代理读取
    localdns.rs            本地 DNS 转发：127.0.0.1:53 与 [::1]:53（UDP + TCP）→ DoH POST，固定工作线程池、应答缓存、智能分流、Fail Closed 与应急兜底
    autostart.rs           开机启动：通过 Windows 计划任务（任务名 DNSShield，登录触发、最高权限）实现
    diagnose.rs            网络诊断：直连 / 经代理对照与建议
    leakcheck.rs           DNS 泄露检测：本机配置检测 + DNS 出口检测，四项状态（安全 / 警告 / 失败 / 未知）
    system_backend.rs      Windows 后端（PowerShell 快照/应用/恢复/重置、原生 DoH、IPv6、SMHNR、能力探测）与模拟后端
    ps_scripts.rs          内嵌 PowerShell 脚本模板
    providers.rs           10 家 DoH 服务商
    dns.rs                 DNS 报文构造 / 解析 / SERVFAIL / 缓存 TTL 解析（含单元测试）
    region.rs              公网位置判断（国内 / 境外）
    store.rs               state.json 原子写入、损坏备份、30 条历史
    util.rs / logging.rs / paths.rs
  web/
    index.html             控制台页面（首页 / DNS 设置 / 测速 / 泄露检测 / 代理与诊断 / 使用说明）
    app.js / style.css / i18n.js / favicon.svg
  assets/                  图标资源（以 base64 文本 .b64 保存，构建时由 build.rs 解码到 OUT_DIR）
  docs/
    DEVELOPMENT.md         本文件
    GUIDE*.md              五种语言的图文使用说明书
    AUTOMATION_TESTS.md    自动化测试场景矩阵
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
| `--autostart` | 开机自启时由计划任务调用：界面在托盘后台启动，不弹窗口；已有实例在运行时静默退出 |
| `--daemon` | 只运行独立后台核心（不创建窗口与托盘），由界面自动拉起或用于调试后台 DNS 转发 |
| `--watchdog` | 看门狗内部角色：监测后台核心，异常退出且系统 DNS 仍指向本地转发时恢复 DNS 快照（通常由程序自动启动） |
| `--no-tray` | 不创建托盘图标（关闭窗口即退出） |
| `--no-elevate` | 不请求管理员权限 |
| `--data-dir PATH` | 指定数据目录（默认 `%APPDATA%\DnsShield`；也可用 `DNSSHIELD_DATA_DIR`） |
| `--verbose` | 同时把日志输出到标准错误（也可用 `DNSSHIELD_LOG_STDERR=1`） |
| `--version` / `--help` | 版本 / 帮助 |

## 实现要点与注意事项

- 真实模式（非 `--simulate`）需要管理员权限。系统级加密 DNS 要求 Windows 11（Build 22000 及以上，21H2 起的所有版本），并且启动时会在运行时探测 PowerShell 是否存在 `Add-DnsClientDohServerAddress` 命令；Windows 10 会明确提示系统没有系统级 DoH。开机启动在 Windows 10 / 11 均可用。
- 界面与后台核心分离：界面进程负责托盘、窗口和本地控制服务，可通过 `client.rs` 自动拉起并连接 `--daemon` 后台核心；关闭窗口或隐藏到托盘只影响界面，后台核心与本地 DNS 转发继续运行。主动调用 `/api/quit` 时会停止本地转发、恢复原始 DNS 并退出后台核心；看门狗在后台核心异常退出时尝试恢复 DNS 快照。
- 本地 DNS 转发占用 `127.0.0.1:53` 与 `[::1]:53`（UDP + TCP）。IPv6 仅当 UDP 和 TCP 均成功绑定时才对外显示已监听并写入系统 IPv6 DNS；监听失败会明确报告。固定工作线程池 16 个 UDP worker、队列 1024，本地缓存上限 512 条，TTL 夹在 5 秒～10 分钟。
- 本地转发决策：支持单上游与智能分流（国内上游始终直连，境外上游按代理配置）；未知域名默认 `ForeignFirst`，可选 `DomesticFirst` = 先问国内，IP 非国内再问国外，NXDOMAIN / 空结果可回原结果，否则失败不返回可疑 IP；`PrivacyFirst` = 绝不询问国内，国外失败直接失败。上游或代理失败返回 `SERVFAIL`，原上游失败后最多做一次阿里 DoH 加密直连应急尝试。系统网络变化、Wi-Fi / 以太网切换、VPN、虚拟网卡、睡眠恢复和服务重启会触发重检与自愈；监听重建最多连续尝试 3 次，仍失败则 Fail-Safe 改回 DHCP 自动 DNS。未受管理的虚拟网卡只警告，不修改其 DNS。
- 界面版本号在 `src/main.rs` 的 `VERSION` 常量中，改版本时同步改 `Cargo.toml`、`web/index.html` 和 `web/app.js` 里的默认值。
- WebView2 的 runtime 缓存固定放在数据目录下的 `webview2` 子目录（`app.rs` 里通过 `WebContext::new` 指定），不会在 exe 旁边生成 `DNSShield.exe.WebView2`。
- 窗口「关闭即隐藏到托盘」通过拦截窗口 `WM_CLOSE` 消息实现；`--no-tray` 调试模式下关闭窗口直接退出。窗口隐藏或最小化时前端暂停状态轮询、暂停 CSS 动画并隐藏 WebView2 渲染区域；首页呼吸 / 脉冲动画只在操作进行中播放；重新显示窗口时立即刷新一次状态。后台核心不依赖界面渲染。
- 浏览器 WebRTC 防护（`webrtc_guard.rs`）默认关闭，仅对 Chrome、Edge、Brave 写入 `WebRtcIPHandling` / `WebRtcLocalhostIpHandling` 策略（`disable_non_proxied_udp`），并对已安装浏览器的 UDP 流量及常见 STUN/TURN 端口（TCP `3478-3479,5349,19302-19305`）添加 Windows 防火墙出站阻止规则；原策略与规则名备份到数据目录 `webrtc_guard_backup.json`，关闭时恢复。
- 本地 DNS 转发到上游 DoH 会复用加密连接（按上游 IP + 主机名 + 代理缓存，空闲 25 秒有效），并带 TTL 应答缓存（5 秒～10 分钟）；更换上游、代理或规则会清空缓存。
- 数据目录默认 `%APPDATA%\DnsShield`，包含 `state.json`、`runtime.json`、`logs\dnsshield.log`（512 KB 轮转、2 个备份）和 `webrtc_guard_backup.json`；`state.json` 字段用 `serde(default)`，旧版本文件缺字段会自动取默认值。可用 `--data-dir` 或 `DNSSHIELD_DATA_DIR` 覆盖。
- 泄露检测（`leakcheck.rs`）分为本机配置检测与 DNS 出口检测，每项四态：安全 / 警告 / 失败 / 未知；聚合规则为有失败→失败、有警告→警告、有未知或 0 安全→未知，未知不会当作安全。DNS 出口检测通过 `whoami.akamai.net` 观察实际递归解析器，通过 `1.1.1.1/cdn-cgi/trace` 对照地区；递归解析器 IP 不是浏览器公网出口 IP，地区不一致不等于泄露。源码保留环境变量门控的权威 DNS 测试能力（`DNSSHIELD_AUTHORITATIVE_DOMAIN` / `DNSSHIELD_AUTHORITATIVE_API`），普通界面不依赖用户自建服务。
- 外部请求清单：DNS 查询发给所选上游（智能分流时分别发给国内 / 境外上游）；自动更新访问 `api.github.com/repos/woosphinx/DNS-Shield/releases/latest` 及 GitHub 资产（支持应用内 / 环境 / 系统代理，`DNSSHIELD_UPDATE_API` 可覆盖地址，`DNSSHIELD_UPDATE_DISABLE=1` 可禁用）；分流规则来自 `raw.githubusercontent.com` / `cdn.jsdelivr.net` / `github.com` 的 Loyalsoldier `v2ray-rules-dat` 与 `geoip`（启动后约每 6 小时检查、24 小时内不重复下载，也可手动 `/api/rules/update`）；地区判断可能访问 `ip-api.com`（HTTP 80）、`api.ip.sb`、`ipwho.is`、`myip.ipip.net`；诊断与测速探测当前上游、AliDNS 与 Cloudflare DoH（固定 `example.com`）。源码未发现遥测、统计或自建后端。
- 自动更新：程序启动 1.5 秒后在后台请求 GitHub `releases/latest`，用 `tag_name` 与 `VERSION` 比较；发现更新版本且发布包含 `DNSShield.exe` 资产时进入 `available` 阶段，由前端弹窗确认。下载后会校验响应体最小大小与 MZ 头（不包含签名或哈希校验），把当前 exe 改名为 `.old` 再写入新文件，完成后提示重启；重启由独立 `cmd` 延迟 1 秒拉起新程序并退出旧进程，下次启动时清理 `.old`。HTTPS 客户端基于 `native-tls` 实现，支持系统/环境变量 HTTP 代理。发布新版本时需同步提升 `VERSION` 并上传包含 `DNSShield.exe` 的 Release。

## 模拟模式自测

```powershell
.\target\release\DNSShield.exe --simulate --serve --no-window --no-tray --port=8791 --data-dir=C:\Temp\ds-test
```

启动后读取数据目录下的 `runtime.json`，里面有带令牌的本地地址。常用接口：`/api/state`、`/api/test`、`/api/apply`、`/api/auto`、`/api/leakcheck`、`/api/proxy`、`/api/proxy/test`、`/api/proxy/scan`、`/api/diagnose`、`/api/local_proxy`、`/api/rules/update`、`/api/webrtc_guard`、`/api/autostart`、`/api/refresh`、`/api/restore`、`/api/reset`、`/api/region`、`/api/health`、`/api/show_window`、`/api/update`、`/api/update/check`、`/api/update/download`、`/api/update/restart`、`/api/update/open`、`/api/quit`。