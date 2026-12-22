# DNS Shield — System-Wide DNS Encryption and Leak Protection for Windows

**Put DNS queries on an encrypted channel and keep name resolution under control.**

[简体中文](README.md) | [繁體中文（香港）](README.zh-TW.md) | **English** | [Français](README.fr.md) | [Español](README.es.md)

![DNS Shield home screen](docs/screenshots/01-home.png)

DNS Shield is a DNS encryption and leak-protection tool for Windows. It wraps the steps needed to use Windows 11 native encrypted DNS into a simple switch, and also provides local DNS forwarding, smart domestic / overseas split routing, DNS leak checks, IPv6 protection, and failure recovery for Windows 10 and 11. If you want encrypted DNS to work reliably on a mainland China network, or want to confirm where DNS queries go while using a proxy such as Clash / mihomo, it saves you from editing the registry, assembling DoH templates, and checking every setting by hand.

Unlike a plain DNS changer, DNS Shield does more than replace DNS addresses: it checks the actual resolution path, reports an error when encrypted queries fail or the proxy disconnects, and restores system settings after an abnormal exit. Unlike a browser's Secure DNS, it manages Windows system-level DNS for programs that use the system resolver; a browser's own Secure DNS, a VPN, or an app with built-in encrypted DNS can still operate independently. It is not a VPN or a full-traffic proxy: it does not carry web or app traffic and does not change your public IP.

## When to use it

- You want to use Alibaba AliDNS, Tencent DNSPod, Cloudflare, Google, or another encrypted DNS on Windows without configuring templates and adapters manually.
- You want domestic domains resolved by a domestic DNS and overseas domains by an encrypted overseas DNS, with unknown domains preferring overseas by default.
- You run an HTTP / SOCKS5 proxy or a transparent proxy / TUN locally and do not want DNS to silently fall back to plaintext ISP DNS when the proxy goes down.
- You want to confirm whether system DNS still points to local forwarding, whether any IPv6 DNS is unprotected, and whether the actual recursive resolver matches expectations.
- You want to check for Windows multi-adapter, IPv6, or browser WebRTC exposure and use optional auxiliary protection.
- Your PC sleeps or hibernates, and you want local DNS to recover automatically on wake instead of leaving the adapter stuck on `127.0.0.1`.

> DNS Shield is not intended to hide your public IP, bypass network access restrictions, or encrypt page contents.

## Key features

### A. Ten public DNS providers with concurrent speed testing

**What you can do:** Choose from 10 DoH providers: Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS Pure, and AdGuard Private (Ningping) in mainland China; Cloudflare, Google Public DNS, Quad9, AdGuard DNS, and OpenDNS overseas. One click on **Speed Test** tests all providers concurrently, sorts them by latency, and recommends the fastest reachable one on the current network.

**Why it matters:** No need to look up DoH addresses, test connectivity one by one, or guess which provider is faster.

**Details and limits:** Results reflect latency on your network, proxy, and ISP at that moment, not a permanent ranking. If you manually pick a provider with no speed-test data, the UI tells you so. Overseas DNS may not be directly reachable on some networks and requires a proxy plus local DNS forwarding.

### B. Windows system-level DoH (Windows 11)

**What you can do:** On the **DNS Settings** page, choose a provider and enable encrypted DNS. Windows 11 native DoH takes over IPv4 and IPv6 DNS on active physical adapters. Windows smart multi-homed name resolution can also be disabled to reduce leaks through other adapters.

**Why it matters:** System queries use DoH without relying on a local forwarding process, and Windows can keep using the configured encrypted DNS if the app exits abnormally.

**Details and limits:** Requires Windows 11 Build 22000 or later and the system's `Add-DnsClientDohServerAddress` capability. Windows 10 does not support this mode and should use local DNS forwarding. Strict mode disallows fallback to plaintext UDP DNS. A snapshot of DNS settings is saved before enabling and restored on disable, explicit quit, **Restore automatic DNS**, or **Reset to DHCP (automatic)**.

### C. Local DNS forwarding and proxy support

**What you can do:** On **Proxy & Diagnostics**, enable local DNS forwarding so Windows sends queries to `127.0.0.1:53` and `[::1]:53`, and the background core forwards them over HTTPS to your encrypted DNS upstream. It supports direct connections, local HTTP CONNECT proxies, SOCKS5 proxies (with optional username and password), and transparent proxy / TUN. You can use a single upstream or enable smart split routing. A built-in scanner finds common local proxy ports.

**Why it matters:** Windows 10 can use encrypted DNS; overseas DoH can be reached through a local proxy; domestic and overseas domains can use different upstreams; and if the proxy or upstream fails, DNS Shield does not quietly switch to plaintext DNS.

**Details and limits:** Local forwarding uses UDP and TCP on `127.0.0.1:53` and `[::1]:53`, so startup fails if another program holds port 53. Transparent proxy / TUN mode checks the TUN environment and the actual DoH path first; if it cannot confirm traffic goes through TUN, it will not connect directly to an overseas upstream. Local forwarding runs in a standalone background core, so closing the window or exiting the UI does not stop it. Choosing **Quit** stops forwarding and restores the original DNS.

### D. Smart domestic / overseas split routing

**What you can do:** Pick a domestic DNS and an international DNS on **Home → DNS Selection** or under **Proxy & Diagnostics → Local DNS forwarding**. Matching domestic domains go directly to the domestic upstream; overseas domains go through the configured proxy route to the overseas upstream. Unknown domains default to **prefer overseas**, and can be switched to **prefer domestic** or **privacy first**. Home also offers a one-click **Don't use smart split** single-DNS mode that sends every domain to one encrypted resolver.

**Why it matters:** Domestic domains get faster resolution and more accurate regional answers, while overseas domains use encrypted overseas resolution. Privacy-conscious users can choose privacy first so unknown domains are never sent to a domestic DNS first.

**Details and limits:** Routing lists come from Loyalsoldier's `v2ray-rules-dat` domain lists and `geoip` China IP database. The app checks for updates after startup (about every 6 hours, without re-downloading within 24 hours), and you can also click **Update split rules** manually. In prefer-domestic mode, if the domestic upstream returns a non-mainland-China IP, the query is sent to the overseas upstream; in privacy-first mode only the overseas upstream is asked, and failure stays a failure with no domestic fallback. Rule lists inevitably contain misclassifications; switch to single-DNS mode if needed.

### E. DNS leak check and egress inspection

**What you can do:** On **Leak Check**, view **Local configuration** and **DNS egress** separately. Every item has one of four states: **Safe / Warning / Failed / Unknown**. The page lists each issue, its advice, and information about the upstream provider and actual recursive resolver.

**Why it matters:** It finds adapter DNS reverted to automatic, unprotected IPv6 DNS, a stopped local forwarder, unmanaged adapters, or a fallback from encrypted mode; it also shows whether the recursive resolver handling queries matches expectations.

**Details and limits:** When IPv6 is disabled, no IPv6 item is generated and no warning or “Unknown” is shown for it. Checks that cannot be completed stay **Unknown** and are never treated as safe. This feature cannot see DNS settings configured separately inside every browser, VPN, or app.

### F. IPv6 protection and failure recovery

**What you can do:** When local forwarding is enabled, DNS Shield points system IPv6 DNS to `::1` only after both UDP and TCP listeners on `[::1]:53` succeed. Listener failure is reported explicitly and no stale `::1` is left behind. When IPv6 is enabled, the leak check inspects active-adapter IPv6 DNS and IPv6 default routes that could bypass a transparent proxy.

**Why it matters:** It reduces the chance that IPv4 is encrypted while IPv6 queries bypass encryption or the proxy, without forcing IPv6 on when it is disabled.

**Details and limits:** The design is Fail Closed: when the upstream, proxy, or TUN fails, local forwarding returns `SERVFAIL` instead of silently falling back to plaintext DNS. After the primary upstream fails, it makes one encrypted emergency attempt with Alibaba DoH; if that also fails, it still returns `SERVFAIL`. If automatic local-listener rebuilds keep failing, Fail-Safe resets system DNS to automatic (DHCP) so the PC stays online. For emergencies, use **Restore automatic DNS** or **Reset to DHCP (automatic)** on **DNS Settings**; the progress dialog also has an emergency entry.

### G. Standalone background core and network self-healing

**What you can do:** Once local DNS forwarding is enabled, a standalone background core stays resident and handles local DNS forwarding, smart routing, proxy probing, and system DNS maintenance; the window is only a front end. Closing the window, hiding it to the tray, or a UI crash does not stop forwarding, and reopening the app reconnects to the running core. The core monitors adapter up/down events, DNS changes, Wi-Fi / Ethernet switches, VPN connect/disconnect, new virtual adapters, and sleep / hibernation resume, rebuilding the local listener and resynchronizing managed-adapter DNS when needed. If the core exits abnormally while system DNS still points to local forwarding, a watchdog process tries to restore the saved pre-enable DNS snapshot.

**Why it matters:** You do not need to keep a window open to keep DNS resolution working, and the PC does not lose internet access simply because local forwarding died after sleep or a network switch. Resource use does not depend on how many web pages are open.

**Details and limits:** The background core handles DNS queries only and does not proxy web or app traffic. The local cache holds at most 512 entries with TTL clamped to 5 seconds–10 minutes; logs rotate at 512 KB with 2 backups, so memory and disk use stay bounded over long runs. When Clash, VPN, Hyper-V, WSL, or other virtual adapters are found, DNS Shield only warns and never modifies their DNS.

### H. Optional browser WebRTC leak protection (off by default)

**What you can do:** Turn on **Browser WebRTC leak protection** at the bottom of the **DNS Selection** card on Home. It applies only to **Chrome, Edge, and Brave**. Restart the browser after enabling; turning it off restores the original browser policies and removes the firewall rules that were added.

**Why it matters:** For supported browsers it reduces WebRTC exposing your real public IP over non-proxied UDP channels. For some Edge versions that ignore browser policies, Windows Firewall rules also block browser UDP and common STUN/TURN ports.

**Details and limits:** It is off by default; enable it only if you need it. While active it restricts direct browser UDP, so some web audio/video calls, online games, or pages using STUN/TURN may be affected; turn the switch off to restore them. It covers only WebRTC behavior in Chrome, Edge, and Brave, not Firefox or other apps, and does not replace a proxy or VPN or completely hide your public IP.

### Everyday operation and automatic updates

- Long-running actions (enable, disable, speed test, leak check, apply configuration, WebRTC protection, start at login, and updates) show a progress dialog with step hints, animation, elapsed time, and an emergency recovery entry.
- The app compares its version with GitHub Releases at startup and when you click manually. If a new release can be installed automatically, it downloads, replaces, and restarts; otherwise it shows a prompt and opens the Releases page.
- Five interface languages are supported: Simplified Chinese, Traditional Chinese (Hong Kong), English, French, and Spanish, and your choice is remembered.
- Home stays focused on four core status cards (DNS encryption, DNS proxy, IPv6 DNS, DNS leak check) and the main switch; advanced parameters live under **Advanced info** and on their own pages.

## What the DNS leak check actually inspects

The leak check is not a single result; it looks at three layers:

1. **Local DNS configuration:** whether active physical adapter DNS points to the selected encrypted DNS or local forwarding (`127.0.0.1`), whether Windows native DoH is enabled as required without plaintext fallback, whether the local DNS listener is running, and whether there are unmanaged adapters or unprotected DNS settings. IPv6 DNS is checked when IPv6 is enabled.
2. **Actual recursive resolver egress:** a test-domain lookup shows the IP of the recursive resolver that actually handled the query, along with its ownership, network / region, and whether it matches expectations. This IP is the resolver's egress IP, **not your browser's public egress IP**.
3. **DNS egress vs. proxy egress region:** when a proxy is used, it compares the DNS egress region with the current proxy / public egress region. A region mismatch only means the egress regions differ; **it is not automatically a DNS leak**, because anycast, CDN behavior, GeoIP accuracy, or test endpoints can affect the result. When no conclusion is possible, it stays **Unknown**.

DNS Shield does not require ordinary users to deploy their own authoritative DNS test service, and never shows “Unknown” merely because such a service is not deployed. Note that the check only covers the system resolution path: DoH / DoT configured inside a browser or app, DNS inside a VPN, or hard-coded resolvers are outside its view.

## What it is not

- **Not a VPN or full-traffic proxy.** DNS Shield does not carry web, app, or game traffic, does not change your public IP, and cannot bypass network access restrictions.
- **Not webpage encryption.** DoH encrypts only the domain lookup between your PC and the DNS provider; the provider can still see which domains you look up, and the destination site and network path can still see your connection.
- **Does not hide your public IP.** Whether you use native DoH or local forwarding, websites still see your current public egress IP.
- **Cannot guarantee coverage of every program.** A browser's Secure DNS, a VPN, or an app's built-in encrypted DNS may bypass system DNS depending on that program's settings.
- **WebRTC protection is not complete IP hiding.** It is an optional aid for Chrome, Edge, and Brave only, not a VPN, proxy, or comprehensive anti-leak solution.
- **No absolute guarantee of zero leaks.** DNS Shield aims to make encrypted DNS usable, verifiable, and recoverable while reducing silent downgrade and misconfiguration risks; actual security still depends on your network, proxy software, and system state.

## Download and quick start

Download the latest release from [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases/latest). The current stable version is **v1.3.4**.

### Requirements

- **Windows 11** (21H2 / Build 22000 or later): supports all features, including Windows native encrypted DNS.
- **Windows 10:** does not support Windows native encrypted DNS; local DNS forwarding, smart split routing, speed tests, leak checks, WebRTC protection, and recovery still work.
- **WebView2 Runtime:** usually included in Windows 11; older systems can install it from Microsoft.
- **Administrator rights:** required to change system DNS, set start at login, and enable WebRTC protection.
- After downloading, `DNSShield.exe` and `WebView2Loader.dll` must be in the same folder; right-click `DNSShield.exe` and run as administrator.

### Getting started

1. Extract the Release archive (or download `DNSShield.exe` and `WebView2Loader.dll` separately and put them in one folder), then run as administrator.
2. On first launch, review the Home status and notices. Run **Speed Test** first to see which DNS providers are reachable and their latency.
3. Choose a provider in **DNS Settings**, or configure domestic / international DNS under **DNS Selection** on Home. If you need local forwarding or already have a local proxy, configure HTTP / SOCKS5 or transparent proxy / TUN under **Proxy & Diagnostics** first.
4. Return to Home and turn on the main switch in the core control section. If you use local forwarding, wait for the configuration to apply.
5. Run **Leak Check**. Follow the advice for any **Warning** or **Failed** item; **Unknown** means the check could not be completed at the time, so try again later.
6. For browser WebRTC protection, enable its switch on Home and restart Chrome / Edge / Brave. It is off by default.
7. To start silently in the tray at login, turn on **Start at login** in **DNS Settings** (uses a Windows scheduled task named `DNSShield`).

### Closing, quitting, and recovery

- Clicking the window close button only hides the window to the tray; the background core and local DNS forwarding keep working. Only **Quit** from the tray menu stops the background core, restores the original DNS, and exits.
- If you cannot get online, click **Reset to DHCP (automatic)** in **DNS Settings** to restore connectivity first, or **Restore automatic DNS** to restore the pre-enable DNS snapshot; while a long operation is running, use the emergency recovery entry in the progress dialog.
- If the app cannot be opened or has already exited while adapter DNS still points to `127.0.0.1`, open Windows **Network & Internet → current adapter → DNS server assignment** and set it back to automatic (DHCP), or enter a working DNS server manually.
- For illustrated step-by-step instructions, see the **[User Guide](docs/GUIDE.en.md)**; other languages: [繁體中文（香港）](docs/GUIDE.zh-TW.md), [简体中文](docs/GUIDE.md), [Français](docs/GUIDE.fr.md), [Español](docs/GUIDE.es.md).

## Privacy

DNS Shield **has no author-operated backend server and includes no telemetry, analytics, or advertising SDK**. Configuration, state, and logs are stored locally under `%APPDATA%\DnsShield` (overridable with `--data-dir` or the `DNSSHIELD_DATA_DIR` environment variable), including `state.json`, `runtime.json`, and `logs\dnsshield.log`. Logs rotate at 512 KB with 2 backups. Browser WebRTC protection's backup of original policies and firewall rules is stored in `webrtc_guard_backup.json` in the same folder.

To provide its features, the app makes the following network requests:

- **DNS queries:** sent to the upstream DNS provider you select. In smart split mode, domestic domain queries go to the domestic upstream and overseas domain queries go through the configured proxy route to the overseas upstream. The upstream provider can see the queried domains.
- **Automatic updates and version checks:** accesses the GitHub API (`api.github.com/repos/woosphinx/DNS-Shield/releases/latest`) and may download release assets from GitHub, using the in-app proxy, environment proxy, or system proxy if configured. Automatic checks can be disabled with `DNSSHIELD_UPDATE_DISABLE=1`.
- **Split-rule updates:** fetches Loyalsoldier's `v2ray-rules-dat` and `geoip` resources from `raw.githubusercontent.com`, `cdn.jsdelivr.net`, or `github.com`, and caches them in the local data folder.
- **Region and egress checks:** region detection may contact `ip-api.com` (HTTP 80), `api.ip.sb`, `ipwho.is`, and `myip.ipip.net`. DNS egress inspection queries `whoami.akamai.net` and retrieves a reference egress via `1.1.1.1/cdn-cgi/trace`. Diagnostics and speed tests send probe queries to the current upstream and to Alibaba / Cloudflare DoH (fixed query `example.com`).
- **Local control service:** listens only on a random port on `127.0.0.1`, uses a one-time token (header / cookie), and validates Host / Origin, rejecting external web pages.

Apart from these necessary requests, DNS Shield does not upload your configuration or usage records.

## FAQ

**How is it different from browser Secure DNS?**  
Browser Secure DNS affects only that browser's own name resolution; DNS Shield configures Windows system-level DNS. A browser with its own Secure DNS, a VPN, or a built-in resolver may still bypass system settings, and DNS Shield cannot see or force-take-over those paths.

**How do I use Cloudflare / Google or another overseas DNS in mainland China?**  
Usually configure a local HTTP / SOCKS5 proxy or transparent proxy / TUN under **Proxy & Diagnostics**, then enable local DNS forwarding (or use single-DNS mode with an overseas provider). Alibaba AliDNS, Tencent DNSPod, 360 Secure DNS, OneDNS, and AdGuard Private generally work directly with Windows native DoH.

**Is the recursive resolver IP shown in Leak Check my public IP?**  
No. It is the source IP the DNS resolver uses to reach an echo domain, showing which resolver handled the query. Your browser's public egress IP is a different thing.

**Why is there no IPv6 check item when IPv6 is disabled?**  
Because IPv6 resolution is not involved, DNS Shield does not generate IPv6 check items or manufacture warnings or “Unknown” for them.

**Does the background keep working after I close the window? How do I really quit?**  
Yes. Closing the window only hides the UI; the background core keeps providing local DNS forwarding and system DNS maintenance. To stop the background core and restore the original DNS, use **Quit DNS Shield** from the tray menu or the app UI.

**What happens if the proxy disconnects?**  
Local forwarding does not silently switch to plaintext ISP DNS. If the overseas upstream query fails, it makes at most one encrypted direct Alibaba DoH emergency attempt; if that also fails, it returns `SERVFAIL` and pages report resolution failure. Restore the proxy connection or disable local forwarding to recover.

**What if I cannot get online after enabling it?**  
Go to **DNS Settings** and click **Reset to DHCP (automatic)** first, which prioritizes restoring automatic DNS so you can get back online. You can also click **Restore automatic DNS** to restore the original snapshot once you know the cause. If the app cannot be opened, set the current adapter's DNS back to automatic in Windows network settings.

**What impact does WebRTC protection have?**  
It is off by default, applies only to Chrome, Edge, and Brave, and requires a browser restart. While enabled, direct browser UDP and common STUN/TURN ports are restricted, which may affect some web audio/video calls; turn the switch off and restart the browser if you have trouble.

## Build from source

Requirements: Rust (`x86_64-pc-windows-gnu` toolchain) and MinGW-w64 (for `windres` and the linker).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

Output is in `target\release\`: `DNSShield.exe` and `WebView2Loader.dll` (the build script copies the DLL automatically; keep both in the same folder when distributing). See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for architecture, modules, CLI flags, and implementation notes, and [docs/AUTOMATION_TESTS.md](docs/AUTOMATION_TESTS.md) for the automated test matrix.

This project is licensed under the [MIT License](LICENSE).

## Release history

| Version | Highlights |
| --- | --- |
| **v1.3.4** | On startup or network change, verify that the configured local or transparent proxy is ready before taking over DNS with `127.0.0.1`; while the proxy is not ready, keep DHCP and show “Waiting for local proxy”, then automatically restore split DNS once it becomes available; local DNS health checks now require two consecutive probe failures before rebuilding; fixed PowerShell scripts exceeding the command-line length limit that caused automatic DNS reset failures. |
| **v1.3.3** | Automatically detect captive portals (hotel / airport / public Wi-Fi), fall back to DHCP temporarily and show “Waiting for network sign-in”, then restore local DNS forwarding automatically after sign-in or network recovery; raised the autostart backend wait limit from 20 to 90 seconds to fix the UI exiting too early at logon. |
| **v1.3.2** | Home idle animations now play only during operations; UI rendering and polling pause when the window is hidden or minimized and refresh immediately when reopened; background DNS forwarding is unaffected; multilingual docs synchronized. |
| **v1.3.1** | Local DNS forwarding moved into a standalone background core, so closing the window or exiting the UI does not interrupt DNS; after sleep / hibernation, the local listener is probed and rebuilt automatically; repeated failures trigger Fail-Safe automatic DNS; close-window and explicit-quit behavior are clearly separated. |
| **v1.3.0** | DNS leak check upgraded to “local configuration + DNS egress”; IPv6 DNS protection and dynamic adapter monitoring strengthened; Fail Closed and emergency recovery; optional browser WebRTC leak protection (off by default); Home DNS selection and single-DNS mode; unknown domains now default to prefer overseas. |

For complete release notes, see [GitHub Releases](https://github.com/woosphinx/DNS-Shield/releases). Per-version files are kept in the repository: [v1.3.4](RELEASE_NOTES_v1.3.4.md), [v1.3.3](RELEASE_NOTES_v1.3.3.md), [v1.3.2](RELEASE_NOTES_v1.3.2.md), [v1.3.1](RELEASE_NOTES_v1.3.1.md), [v1.3.0](RELEASE_NOTES_v1.3.0.md). Future feature updates will increment the minor version.