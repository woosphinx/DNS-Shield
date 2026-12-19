# DNS Shield — Encrypted DNS for Windows, Made Simple

[简体中文](README.md) | **English** | [Français](README.fr.md) | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**One switch encrypts Windows DNS lookups. Set it up, verify it works, and get back online with one click if anything goes wrong.**

![DNS Shield main window](docs/screenshots/01-home.png)

---

## What DNS Shield is

DNS Shield does one thing: **it lets people who want encrypted DNS use it on Windows without fighting system settings, and tells them whether protection is actually working.**

Windows 11 has built-in encrypted DNS (DoH), but the settings are buried, each provider uses a different template URL, and you still have to deal with IPv4/IPv6, multiple adapters, and plaintext fallback. In mainland China, overseas resolvers such as Cloudflare and Google are often unreachable directly. DNS Shield puts those steps behind one switch, checks the result, and provides recovery.

It is not an all-in-one DNS toolbox, not a VPN, and it does not encrypt web traffic. It does not hide your public IP and does not replace a proxy. It protects the address-lookup step: DNS queries are sent through the encrypted path you choose, and the app clearly tells you when queries may be going out in plaintext, bypassing protection, or cannot be verified.

---

## Problems it solves

- **You don't want to study Windows DoH configuration.** Pick a provider and click Enable — template URLs, IPv4/IPv6 DNS on active adapters, and blocking plaintext fallback are handled at once.
- **You enabled encrypted DNS but don't know if it works.** The home page shows four simple statuses: DNS encryption, DNS proxy, IPv6 DNS, and DNS leak check. Technical details stay under Advanced info.
- **You want overseas encrypted DNS in mainland China.** Send system queries through an existing local HTTP / SOCKS5 proxy or a transparent proxy / TUN such as Clash, with smart routing between domestic and overseas domains.
- **Encrypted DNS broke your connection.** “Back to automatic DNS” is always easy to find and takes priority over other operations, so getting online comes first and encryption second.

---

## Features

### Five interface languages, kept in sync

Switch between 简体中文, 繁體中文（香港）, English, Français, and Español from the top-right menu. Your choice is remembered without restarting. UI text, leak-check reports, error messages, and READMEs are updated together; provider names keep their official brands.

### 10 encrypted DNS providers, domestic and overseas

| Domestic (mainland China) | Overseas |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- One-click concurrent speed test, sorted by latency, recommending the fastest reachable provider for your current network.
- Failures explain the actual cause (timeout, connection reset, certificate error, proxy unreachable) and where to look.
- Manual selection is always available, with a reminder that no speed-test data supports that choice.

### Windows native encrypted DNS (system-wide)

- Uses Windows 11 built-in encrypted DNS, covering every app rather than just browsers.
- Configures IPv4 and IPv6 on active physical adapters.
- Forces `AllowFallbackToUdp` off: when encrypted DNS fails, Windows returns an error instead of silently falling back to ISP plaintext DNS.
- Disables Windows Smart Multi-Homed Name Resolution to reduce leaks through other adapters.
- Checks at startup whether the system supports it and says so clearly instead of pretending protection is active.

### Local DNS forwarding and smart routing

- Listens on `127.0.0.1:53` and `[::1]:53` (UDP + TCP) and forwards queries to upstream over HTTPS.
- Supports local **HTTP / SOCKS5** proxies (including username/password auth) and **transparent proxy / TUN** without a local port.
- **Smart routing**: domestic domains go to a domestic DoH resolver directly, overseas domains go to an overseas DoH resolver; unknown domains prefer overseas by default (sent directly to the overseas DoH resolver), and can be switched to prefer domestic or privacy (never sent to a domestic DNS resolver first).
- Routing lists come from `Loyalsoldier/v2ray-rules-dat` and `Loyalsoldier/geoip`, with automatic and manual updates.
- Built-in local proxy scanner fills in common Clash, v2rayN, and similar ports.
- If the upstream, proxy, or TUN path fails, it returns `SERVFAIL` instead of silently using plaintext. On primary upstream failure it makes one encrypted emergency attempt with Alibaba DoH; if that also fails, it still returns `SERVFAIL`.

### Leak check: local configuration and DNS egress

Leak Check is split into **Local configuration** and **DNS egress**, each with one of four states: **Safe / Warning / Failed / Unknown**. Checks that cannot be completed are marked Unknown, never assumed safe. When IPv6 is not enabled, IPv6 is not checked and never creates an “Unknown” item.

- **Local configuration**: scans IPv4 DNS on all active adapters (and IPv6 DNS when the system has IPv6 enabled), Windows native DoH configuration, `AllowFallbackToUdp`, local DNS listener state, unmanaged adapters, and unprotected DNS settings.
- **DNS egress**: shows the DNS upstream provider, actual recursive resolver IP, resolver network/region, whether it matches expectations, and whether the DNS egress region differs from the proxy egress region. The address observed is the **recursive resolver's source IP**, not the public IP your browser uses to reach websites; the two are never conflated.

> Dedicated authoritative DNS path testing would require ordinary users to run their own test domain and service, so it is not a built-in check and no longer shows “Unknown” when unavailable.

### IPv6 protection

- System IPv6 DNS is pointed to `::1` only after the local `[::1]:53` UDP and TCP listeners both start successfully; if either fails, the failure is reported and no invalid `::1` DNS is configured.
- When IPv6 is enabled, tests IPv6 UDP 53 and TCP 53 separately and checks whether active adapters have unprotected IPv6 DNS.
- When IPv6 is enabled, checks whether the IPv6 default route could bypass the transparent proxy.
- If IPv6 is not enabled on the system, IPv6 is not involved in the check and no warning or “Unknown” is generated; it does not force IPv6 on.

### Network change monitoring

Rescans and rechecks after adapters come up, DNS addresses change, Wi-Fi and Ethernet switch, a VPN connects or disconnects, a virtual adapter appears, the system resumes from sleep, or the DNS Shield service restarts. It warns about unmanaged active adapters and does not automatically change DNS on VPN, Clash TUN, Hyper-V, WSL, or other virtual adapters.

### Action feedback and emergency recovery

- Enable, disable, speed test, leak check, diagnostics, proxy settings, startup option, and updates all show a progress dialog with steps, animation, and elapsed time.
- The dialog keeps an “Back to automatic DNS now” button; clicking it stops other work and restores automatic DNS first. Staying online comes before encryption.
- DNS recovery is handled on normal exit, abnormal exit/crash, upgrade, and uninstall: normal exit restores original DNS, abnormal exit is recovered by the watchdog, and the recovery state is shown clearly on the home page.
- Explains why public Wi-Fi login pages may not open and includes manual `netsh` recovery commands.

### Automatic updates

- Checks GitHub Releases in the background at startup, or manually via Check for updates.
- When a new version is found, it can download and replace the current program after validating the file and keeping a backup.
- If automatic installation is not possible, a dialog offers “Update now” to open the GitHub Releases page in your browser; it never pretends the update succeeded.

### Other details

- **Compact window**: default `1000×700`, minimum `760×560`; regular users only need the four status cards and the main switch.
- **Start with Windows**: uses Task Scheduler, launches silently to the tray at login, works on Windows 10 and 11.
- **Tray resident**: closing the window keeps protection running; the tray menu can switch providers, run speed tests, run leak checks, restore DNS, and quit.

---

## Screenshots

> These screenshots were captured using the built-in demo mode (`--simulate`) and do not modify your real network settings.

| Speed test | Leak check |
| --- | --- |
| ![Speed test](docs/screenshots/02-speed.png) | ![Leak check](docs/screenshots/03-leak.png) |

| Proxy & diagnostics | Guide |
| --- | --- |
| ![Proxy & diagnostics](docs/screenshots/04-proxy.png) | ![Guide](docs/screenshots/05-guide.png) |

---

## Download and use

### Requirements

| Item | Requirement |
| --- | --- |
| OS | Windows 11 (21H2 / Build 22000 or later) for full functionality. Windows 10 lacks system-level encrypted DNS and will report it as unsupported; local forwarding, speed test, diagnostics, and recovery still work. |
| Runtime | WebView2 Runtime (included with Windows 11; available from Microsoft for older systems) |
| Permissions | Changing system DNS requires administrator rights |

### Getting started

1. Download the ZIP from the repository's **Releases** page.
2. Extract it and keep `DNSShield.exe` and `WebView2Loader.dll` in the **same folder**.
3. Right-click `DNSShield.exe` → **Run as administrator**.
4. On first launch, open **Speed test** to see which providers are reachable and fastest.
5. Go to **DNS Settings**, choose a provider and click **Enable**, or flip the main switch to test and select automatically.
6. Run **Leak check** once. Regular users only need the four statuses and the overall result; expand **Advanced info** for details.

### FAQ

**How is this different from my browser's Secure DNS?**
Browser Secure DNS only covers that browser. DNS Shield configures Windows system-level encrypted DNS for all apps, but it cannot see a browser's own Secure DNS, a VPN, or apps that ship their own DNS. Check those apps separately.

**What do Safe / Warning / Failed / Unknown mean in Leak check?**
Safe means the check passed; Warning means a configuration issue or region mismatch; Failed means an explicit plaintext or bypass path was found; Unknown means verification could not be completed. Unknown is not safe — follow the explanation on the page.

**What if IPv6 is not enabled? Why is there no IPv6 item?**
If IPv6 is not enabled, IPv6 is not involved: the check does not generate IPv6 items and does not show “Unknown” or a warning. IPv6 DNS, UDP/TCP 53 listeners and IPv6 default routes are checked only when IPv6 is actually enabled.

**Is the recursive resolver IP my public IP?**
No. It is the source IP a recursive DNS resolver uses when querying an echo domain. It only shows which resolver handled your lookup; your browser's public egress IP is a separate thing.

**Will it show a mismatch between DNS egress and proxy egress regions?**
Yes. The DNS egress check shows the resolver's network/region alongside the current proxy egress region. When regions can be reliably identified it reports whether they match; when not, it shows Unknown instead of guessing.

**Can I use Cloudflare or Google in mainland China?**
Usually not directly. Configure a local HTTP / SOCKS5 proxy or transparent proxy / TUN in **Proxy & diagnostics**, then enable local DNS forwarding with an overseas upstream. The five domestic providers work directly with system-level encrypted DNS.

**I enabled it and lost internet. What now?**
Open DNS Shield and click **Back to automatic DNS** or **Restore automatic DNS**, or use the emergency button at the bottom of the progress dialog. It prioritizes restoring automatic DNS so you get online first. If the app won't start, use the `netsh` command shown in the UI.

**Hotel Wi-Fi login page won't appear?**
Click **Reset to DHCP**, complete the login and confirm you are online, then re-enable encrypted DNS.

**Does it upload my data?**
No. There is no author-operated server; settings and logs stay in `%APPDATA%\DnsShield`. Update checks only request GitHub release information and never upload your settings or usage history.

**How do I completely uninstall it?**
Turn off encrypted DNS in the app and restore original DNS, disable Start with Windows, quit the app, and delete its folder. You can also delete `%APPDATA%\DnsShield`.

---

## Build from source

Requirements: Rust (GNU toolchain `x86_64-pc-windows-gnu`) plus MinGW-w64 (for `windres` and the linker).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

The first build downloads dependencies; once cached, add `--offline`. Outputs in `target\release\`: `DNSShield.exe` and `WebView2Loader.dll` (copied by the build script; both must ship in the same folder).

For project layout, CLI flags, and development notes, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Version history

**v1.3.0** (2026-12-19) — security and usability update over v1.2.0 on GitHub.

New features:

- **DNS leak check**: split into local configuration and DNS egress. Local configuration covers active adapter IPv4 DNS (plus IPv6 DNS when IPv6 is enabled), Windows native DoH, AllowFallbackToUdp, local DNS listener status, unmanaged adapters and unprotected DNS; DNS egress shows the upstream provider, recursive resolver IP and network/region, whether it matches expectations, and whether DNS egress matches proxy egress. Unverifiable checks show “Unknown” instead of defaulting to safe; IPv6 is not checked when IPv6 is disabled, and there is no built-in authoritative DNS path test that requires users to run their own service.
- **IPv6 DNS protection**: in local forwarding mode, system IPv6 DNS is set to ::1 only after both IPv6 UDP 53 and TCP 53 listeners are confirmed running; listener failures are reported explicitly and no broken DNS is written. When IPv6 is enabled, checks unprotected IPv6 DNS and IPv6 default routes that may bypass the proxy; disabled IPv6 is not treated as a risk.
- **Dynamic network adapter monitoring**: automatically rescans and rechecks when a new adapter appears, adapter DNS changes, Wi-Fi/Ethernet switches, VPN connects or disconnects, a virtual adapter is added, the system resumes from sleep, or the DNS Shield service restarts. Physical and virtual adapters are distinguished so Clash, VPN, Hyper-V and WSL networks are not modified blindly.
- **Fail Closed and emergency recovery**: never silently falls back to plaintext DNS when the DoH upstream fails, an HTTP/SOCKS5 proxy breaks, Clash TUN is off, the network drops, IPv6 listening fails, or the local DNS service exits unexpectedly. Local forwarding returns SERVFAIL; system-level DoH keeps AllowFallbackToUdp=false and verifies it; original DNS is restored on normal exit, crash, upgrade and uninstall; “Back to automatic DNS” preempts and cancels other operations to restore connectivity first.
- **Progress feedback**: long-running actions such as enabling, disabling, speed tests and leak checks show a progress dialog with steps, animation, elapsed time and an emergency “Back to automatic DNS” button.
- **Auto-update and version check**: compares with GitHub Releases on startup and on manual check, can download and replace automatically, and falls back to opening the Releases page when needed.
- **Five languages kept in sync**: Simplified Chinese, Traditional Chinese (Hong Kong), English, French and Spanish UI, leak reports, error messages and READMEs.

Fixes:

- Fixed proxied DoH handshakes being broken by a second DNS resolution even when the local proxy worked.
- Fixed Quad9 DoH requiring HTTP/2 but being marked failed on HTTP 505.
- Fixed untranslated dynamic strings, inconsistent Traditional Chinese wording and corrupted i18n dictionary entries.
- Fixed IPv6 being counted as protected before the IPv6 DNS listener was actually running.
- Fixed long operations giving no visual feedback while waiting.

Improvements:

- Home screen simplified to four status cards: DNS encryption, DNS proxy, IPv6 DNS and DNS leak check; technical details moved to Advanced info.
- Rewrote all five READMEs as a plain-language product introduction explaining what it solves and what it is not.

**v1.2.0** (2026-12-18) — domestic/overseas smart DNS routing, compact home window, transparent proxy / TUN support, automatic routing-list updates.

**v1.1.1** (2026-12-18) — fixed missing tray icon after auto-start and window activation; repairs stale startup task paths.

**v1.1.0** (2026-12-18) — five UI languages (Simplified Chinese, Traditional Chinese (Hong Kong), English, French, Spanish) with matching READMEs.

**v1.0.0** (2026-12-17) — first public release: 10 encrypted DNS providers, speed test and auto-selection, Windows 11 system-level DoH, local DNS forwarding with local proxies, leak check, emergency recovery, start with Windows, and tray integration.

---

## A note on scope

DNS Shield changes system DNS settings and is not a universal privacy tool. Encrypted DNS only hides which **domains** you look up; it does not encrypt page content or hide your public IP. Websites, device fingerprints, and traffic patterns can still reveal information.

The app modifies network settings. Recovery is designed to be one click away, but it is still worth knowing where “Back to automatic DNS” is before you start. If DNS Shield helps you, a Star is appreciated.