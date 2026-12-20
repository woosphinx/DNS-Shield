# DNS Shield — Encrypted DNS for Windows, Made Simple

[简体中文](README.md) | **English** | [Français](README.fr.md) | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**One switch to encrypt Windows DNS queries — easy to set up, verifiable, and one click away from restoring automatic DNS.**

![DNS Shield home screen](docs/screenshots/01-home.png)

---

## What DNS Shield is

DNS Shield does one thing well: **it makes encrypted DNS usable without digging through Windows settings, and shows whether it is actually working.**

Windows 11 has built-in DNS-over-HTTPS (DoH), but the option is buried, every provider uses a different template address, and IPv4 / IPv6, multiple adapters and plaintext fallback all need handling. In mainland China, overseas DoH providers such as Cloudflare and Google usually cannot be reached directly. DNS Shield wraps these steps into a simple switch, verifies the result, and keeps a recovery path ready.

It is not an all-in-one DNS toolkit, not a VPN, and does not encrypt page traffic or hide your public IP. It protects the domain-lookup step: system DNS queries go through the encrypted channel you choose, and the app clearly reports when plaintext fallback, bypassing, or an unverifiable state is possible.

---

## Key features

### 10 encrypted DNS providers with speed testing

| Domestic (mainland China) | Overseas |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- One-click concurrent speed test, sorted by latency, with an automatic recommendation for the fastest reachable provider.
- Clear failure reasons (timeout, connection reset, certificate error, proxy unreachable, etc.).
- Manual provider selection is still available, with a note that no speed-test data is available for that choice.

### Windows native encrypted DNS (system-wide)

- Uses Windows 11 native DoH, covering all apps rather than only the browser.
- Configures both IPv4 and IPv6 on active physical adapters.
- Forces `AllowFallbackToUdp` off: if encrypted lookup fails, it returns an error instead of silently falling back to ISP plaintext DNS.
- Disables Windows smart multi-homed name resolution to reduce leaks through other adapters.
- Checks system support on startup and reports honestly when unsupported.

### Local DNS forwarding and smart routing

- Listens on `127.0.0.1:53` and `[::1]:53` (UDP + TCP) and forwards queries upstream over HTTPS.
- Supports local **HTTP / SOCKS5** proxies (with username/password auth) and **transparent proxy / TUN** without a local port.
- **Smart routing**: domestic domains go to a domestic DoH resolver directly; overseas domains go to an overseas DoH resolver. Unknown domains default to **prefer overseas**, and can be switched to prefer domestic or privacy (privacy never sends them to a domestic resolver first).
- Pick domestic / international DNS directly on the home screen; switch to single-DNS mode ("do not use smart routing") to send every domain through one encrypted resolver.
- Routing lists come from `Loyalsoldier/v2ray-rules-dat` and `Loyalsoldier/geoip`, with automatic and manual updates.
- Built-in local proxy port scan fills in common proxy ports with one click.

### DNS leak check

Leak Check is split into **Local configuration** and **DNS egress**, each with four states: **Safe / Warning / Failed / Unknown**. Checks that cannot be completed are marked Unknown, never assumed safe.

- **Local configuration**: active adapter IPv4 DNS (and IPv6 DNS when IPv6 is enabled), Windows native DoH settings, `AllowFallbackToUdp`, local DNS listener state, unmanaged adapters, and unprotected DNS settings.
- **DNS egress**: shows the upstream provider, actual recursive resolver IP and its network / region, whether it matches expectations, and whether the DNS egress region matches the proxy egress region. The address observed is the recursive resolver's source IP, not the browser's public egress IP.
- When IPv6 is not enabled, IPv6 is not involved and does not produce warnings or “Unknown” items.
- No built-in authoritative DNS path test that requires ordinary users to deploy their own test domain and server.

### IPv6 protection and fail-closed behavior

- System IPv6 DNS is pointed to `::1` only after both UDP and TCP listeners on `[::1]:53` succeed; any failure is reported explicitly.
- When IPv6 is enabled, checks active adapter IPv6 DNS and IPv6 default routes that could bypass a transparent proxy; when IPv6 is disabled, unrelated IPv6 checks are skipped.
- If the upstream, proxy, or TUN path fails, it returns `SERVFAIL` instead of silently using plaintext DNS. On primary upstream failure it makes one encrypted emergency attempt with Alibaba DoH; if that also fails, it still returns `SERVFAIL`.
- Rescans automatically after adapter changes, DNS changes, Wi-Fi / Ethernet switching, VPN connect/disconnect, sleep resume, and service restart. It does not modify virtual adapters such as Clash, VPN, Hyper-V, or WSL.
- “Restore automatic DNS” and “Reset to DHCP (automatic)” stay on the DNS Settings page and preempt other operations so network connectivity is restored first.
- Original DNS is restored on normal exit, crash, upgrade, and uninstall.

### Browser WebRTC leak protection (off by default)

- The home screen has a **Browser WebRTC leak protection** switch, **off by default**.
- Applies to **Chrome, Edge, and Brave**: browser policies disallow non-proxied UDP exposing the public IP, backed by Windows Firewall rules blocking browser UDP and common STUN/TCP ports, fixing Edge versions that ignore the policy.
- Takes effect after restarting the browser; turning it off restores original browser policies and removes the firewall rules.
- While enabled, direct browser UDP is restricted, so some web audio/video calls may be affected; turn the switch off to restore them.

### Standalone background core; the window is only a front end

- Local DNS forwarding, smart routing, proxy probing, and system DNS maintenance run in a standalone background core; closing the window or a UI crash does not stop DNS forwarding.
- Reopening the app connects to the running background core automatically; only an explicit Quit lets the core clean up and restore system DNS.
- After sleep / hibernation, network changes, or a failed listener, the core probes and rebuilds local DNS automatically; repeated failures trigger Fail-Safe automatic DNS so the adapter never stays stuck on `127.0.0.1`.

### Usability and automatic updates

- Long-running actions (enable, disable, speed test, leak check, diagnostics, apply configuration) show a progress dialog with steps, animation, and elapsed time.
- Compares versions with GitHub Releases on startup and on manual check. New versions can be downloaded and replaced automatically; when automatic installation is unavailable, a dialog opens the Releases page.
- Five interface languages: Simplified Chinese, Traditional Chinese (Hong Kong), English, French, and Spanish, with UI, reports, error messages, and READMEs kept in sync and the choice remembered.

---

## Screenshots

> These screenshots come from the actual v1.3.0 interface; network names and IP addresses are masked.

| Speed test | Leak check |
| --- | --- |
| ![Speed test](docs/screenshots/02-speed.png) | ![Leak check](docs/screenshots/03-leak.png) |

| Proxy & diagnostics | Local DNS forwarding & split |
| --- | --- |
| ![Proxy and diagnostics](docs/screenshots/04-proxy.png) | ![Local DNS forwarding and split](docs/screenshots/08-local-dns.png) |

| DNS Settings | How it works |
| --- | --- |
| ![DNS Settings](docs/screenshots/06-dns-settings.png) | ![How it works](docs/screenshots/05-guide.png) |

See the illustrated **[User Guide](docs/GUIDE.en.md)** for step-by-step instructions on where each feature is, how to use it, and how to recover if something goes wrong.

---

## Download and use

> For illustrated step-by-step instructions, see the **[User Guide](docs/GUIDE.en.md)**.

### Requirements

| Item | Requirement |
| --- | --- |
| System | Windows 11 (21H2 / Build 22000 or later) for all features; Windows 10 lacks system-level encrypted DNS and will be reported as unsupported, while local forwarding, speed test, diagnostics, and recovery still work |
| Runtime | WebView2 Runtime (included in Windows 11; installable from Microsoft on older systems) |
| Permissions | Administrator rights are required to change system DNS and enable WebRTC leak protection |

### Getting started

1. Download the archive from the repository **Releases** page.
2. Extract and confirm `DNSShield.exe` and `WebView2Loader.dll` are in the **same folder**.
3. Right-click `DNSShield.exe` → **Run as administrator**.
4. Run **Speed test** first to see which providers are reachable and fastest.
5. Choose DNS and enable it on the home screen, or just turn on the main switch and let it pick automatically.
6. Run **Leak check**. If you also need browser WebRTC protection, turn on its switch and restart the browser.

### FAQ

**How is this different from the browser's Secure DNS?**  
Browser Secure DNS only covers browser requests. DNS Shield configures Windows system-level encrypted DNS so all apps are covered; it cannot see Secure DNS enabled inside a browser, VPN, or another app with built-in encrypted DNS.

**Why is there no IPv6 check item when IPv6 is disabled?**  
IPv6 is not involved when disabled, so no IPv6 item or “Unknown” warning is generated.

**Is the recursive resolver IP shown in Leak check my public IP?**  
No. It is the source IP the recursive resolver uses to reach an echo domain, showing which resolver handled the query; your browser's public egress IP is separate.

**Can Cloudflare / Google be used directly in mainland China?**  
Usually not. Configure a local HTTP / SOCKS5 proxy or transparent proxy / TUN under Proxy & diagnostics, then enable local DNS forwarding with an overseas upstream. The five domestic providers work directly with system-level encrypted DNS.

**What if the network stops working after enabling it?**  
Go to **DNS Settings** and click **Reset to DHCP (automatic)** or **Restore automatic DNS**, or use the emergency entry in the progress dialog; it restores system automatic DNS first. If the app cannot be opened, run the `netsh` command shown in the UI.

**Does the app upload my data?**  
No. There is no author server; configuration and logs stay locally under `%APPDATA%\DnsShield`. Update checks only request GitHub release metadata.

---

## Build from source

Requirements: Rust (`x86_64-pc-windows-gnu` toolchain) + MinGW-w64 (for `windres` and the linker).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

The first build downloads dependencies. Output is in `target\release\`: `DNSShield.exe` and `WebView2Loader.dll` (copied automatically by the build script; both must stay in the same folder when distributing).

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for project structure, CLI flags, and development notes.

---

## Release notes

### What changed in v1.3.2 since v1.3.1

**Idle UI optimization:**

- Always-on home animations now play only while an operation is running, so the idle screen stops redrawing continuously.
- When the window is hidden to the tray or minimized, UI polling and animations pause and the WebView2 is hidden; reopening refreshes the state immediately.
- The background core, local DNS forwarding, and smart routing are unchanged.

### What changed in v1.3.1 since v1.3.0

**Added and improved:**

- **Standalone background core**: local DNS forwarding, smart routing, proxy probing, and system DNS maintenance now live in a separate background process, while the window is only a control front end; closing the window or a UI crash does not interrupt DNS forwarding, and reopening the app reconnects automatically.
- **Sleep / hibernation self-healing**: the core probes the local DNS listener and rebuilds it automatically after sleep or hibernation or network changes; after 3 consecutive rebuild failures it applies Fail-Safe automatic DNS so the adapter is not left stuck on `127.0.0.1`.
- **Clearer exit behavior**: closing the window only closes the UI; explicit Quit lets the background core clean up local forwarding and restore original DNS.
- UI and docs kept in sync across all five languages.

### What changed in v1.3.0 since v1.2.0

**Added:**

- **Upgraded DNS leak check**: split into local configuration and DNS egress checks, showing resolver ownership, expectation match, and consistency with proxy egress region; unverifiable checks are marked Unknown, disabled IPv6 is not involved, and no self-hosted authoritative test service is required.
- **IPv6 DNS protection**: writes `::1` only after IPv6 UDP / TCP 53 listeners succeed, and checks unprotected IPv6 DNS and IPv6 default routes that could bypass the proxy.
- **Dynamic network adapter monitoring**: rechecks after adapter or DNS changes, Wi-Fi / Ethernet switching, VPN connect/disconnect, sleep resume, and service restart.
- **Fail-closed protection and emergency recovery**: upstream, proxy, or TUN failures return `SERVFAIL` instead of falling back to plaintext; exit, crash, upgrade, uninstall, and “Restore automatic DNS” restore the original configuration.
- **Operation progress dialogs**: long-running actions show steps, animation, elapsed time, and an emergency recovery entry.
- **Automatic updates and version check**: compares versions with GitHub Releases and can download and replace automatically; falls back to a prompt and the Releases page when needed.
- **Browser WebRTC leak protection**: an off-by-default home-screen switch that blocks non-proxied UDP public-IP exposure for Chrome, Edge, and Brave using browser policies plus Windows Firewall rules.
- **Single-DNS mode toggle**: one click on the home screen to disable smart routing and send all domains to one encrypted resolver.

**Improvements and fixes:**

- Unknown-domain policy in smart routing now defaults to **prefer overseas**, with domestic-first and privacy-first still selectable.
- Home screen focuses on four core status cards and DNS selection; advanced settings live on their pages and under Advanced info.
- Fixed DoH handshake DNS rebinding through local proxies, Quad9 HTTP/2 false failures, false proxy-egress Unknown with domestic DNS in single mode, and IPv6 listeners being counted as protected before ready.
- Fixed “Unknown” warnings when IPv6 is disabled, untranslated dynamic text, and inconsistent Traditional Chinese wording.
- UI and docs kept in sync across Simplified Chinese, Traditional Chinese (Hong Kong), English, French, and Spanish.

---

## A note on scope

DNS Shield changes system DNS settings; it is not a universal privacy tool. Encrypted DNS hides which **domains** you look up, but does not encrypt page contents or hide your public IP; websites, device fingerprints, and traffic patterns can still reveal information. WebRTC leak protection only stops browsers from exposing the public IP over non-proxied channels and does not replace a proxy or VPN.

For a tool that changes system network settings, remember where **Restore automatic DNS** and **Reset to DHCP (automatic)** are on the DNS Settings page before enabling it.