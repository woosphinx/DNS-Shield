# DNS Shield — Encrypted DNS (DoH) and DNS Leak Testing for Windows 11

[简体中文](README.md) | **English** | [Français](README.fr.md) | [Español](README.es.md) | [繁體中文（香港）](README.zh-TW.md)

**Stop your ISP and public Wi-Fi from seeing where you go online. One switch locks down DNS lookups for your entire PC.**

![DNS Shield main window](docs/screenshots/01-home.png)

---

## What it does

DNS Shield fills in the last missing piece of your privacy setup: **DNS leaks**.

It's built for questions like these:

- **How do I enable encrypted DNS (DoH) on Windows 11?** The setting is buried several menus deep, and every provider uses a different template address.
- **DNS leak test:** You've turned on encrypted DNS or a VPN, but are your lookups still slipping out through another adapter, your ISP, or your router?
- **Clash Verge / v2rayN is running, so why is DNS still leaking?** How do you make Windows' own system-wide lookups go through your proxy and an encrypted overseas resolver?
- **ISP DNS hijacking, DNS poisoning, or ads popping up on web pages:** How do you encrypt the address lookup itself and stop it being tampered with?
- **Which public DNS is fastest?** AliDNS, Tencent DNSPod, 360, Google, or Cloudflare — which one should you actually use?
- **Encrypted DNS broke my internet, or a hotel Wi-Fi login page won't open:** How do you restore your original DNS in one click?

Every time you open a website, watch a video, or send a message, your PC first has to look up an address — turning a domain like `example.com` into an IP address. That's a **DNS query**.

Traditional DNS queries are sent in **plaintext**, like a postcard. Which sites you visit, when, and how often can be read by anyone along the way, from your router to your ISP. Your ISP or a public Wi-Fi hotspot can also tamper with the answer — redirecting you to an ad page or returning a fake address.

**Encrypted DNS (DoH, or DNS over HTTPS)** wraps those lookups in HTTPS, like putting the postcard in a sealed envelope. Browsers have supported it for years, but Windows system-level setup is hidden deep in settings, every provider has a different URL, one wrong character breaks your connection, and in mainland China services like Cloudflare and Google are often unreachable directly. Most people give up halfway.

**DNS Shield turns all of that into flipping a single switch.**

It configures Windows 11's built-in system-level encrypted DNS, tells you whether it's actually working and whether lookups are leaking anywhere else, and — when you're in mainland China — can forward DNS requests through your local proxy (Clash, v2rayN, and other common tools) to an encrypted overseas resolver. If something goes wrong, one button on the home page restores your original settings, so you never get stuck offline without knowing how to undo it.

---

## Problems it solves

- **"I enabled encrypted DNS — is it actually working?"**
  No guessing. The home page shows which DNS is active, whether queries are encrypted, and whether Windows might silently fall back to plaintext. Leak Check runs eight checks, including a real encrypted DNS query to prove the path works end to end.

- **"I can't find or fill in the Windows 11 encrypted DNS settings."**
  Pick a provider and hit Enable. DNS Shield registers the DoH template, sets IPv4 and IPv6 on every active adapter, blocks plaintext fallback, and disables Windows' multi-adapter querying in one go.

- **"Cloudflare / Google encrypted DNS doesn't work from mainland China."**
  The app detects whether your public IP is in mainland China. Pick an overseas provider there and it explains what to do: configure a local HTTP or SOCKS5 proxy first, then turn on Local DNS Forwarding. Windows sends lookups to DNS Shield on local port 53, and DNS Shield encrypts them and sends them through your proxy. You can see at a glance whether the upstream is reachable and whether traffic is going through the proxy.

- **"After enabling encrypted DNS, hotel Wi-Fi login pages won't open / I lost internet."**
  Captive portals at hotels, airports, and campuses rely on DNS hijacking to pop up their login page. DNS Shield keeps a recovery area on the home page with one-click Restore original DNS and Back to automatic (DHCP), plus manual `netsh` commands in case you need them.

- **"Which provider should I choose, and which is fastest?"**
  Ten encrypted DNS providers are built in (five domestic, five overseas). Run the speed test once and it measures each twice, keeps the fastest result, and recommends the best reachable server for your current network. You can also pick one manually — the app will just remind you that there's no speed-test evidence behind that choice.

---

## Features

### Five interface languages

Switch between 简体中文, 繁體中文（香港）, English, Français, and Español from the top-right menu. Your choice is remembered. No restart required — UI text and messages redraw in the selected language, while provider names stay as their official brands.

### 10 encrypted DNS providers, domestic and overseas

| Domestic (mainland China) | Overseas |
| --- | --- |
| Alibaba AliDNS | Cloudflare |
| Tencent DNSPod | Google Public DNS |
| 360 Secure DNS | Quad9 |
| OneDNS Pure (ThreatBook) | AdGuard DNS |
| AdGuard Private (Ningping) | OpenDNS |

- Each entry lists its region, ad-blocking status, description, and test status.
- One-click speed test, sorted by latency, with a recommendation for the fastest reachable node.
- When a test fails, you get the actual reason (timeout, connection reset, certificate error, proxy unreachable…) and where to look, instead of a generic "failed".

### System-level encrypted DNS (Windows 11)

- Uses Windows 11's native encrypted DNS support, so it covers every app, not just browsers.
- Configures both IPv4 and IPv6 on all active network adapters.
- Disables plaintext fallback (if the encrypted resolver is unreachable, you get an error instead of a silent leak).
- Turns off Windows' Smart Multi-Homed Name Resolution to prevent queries escaping through another adapter.
- Checks at startup whether your Windows build supports it and explains clearly if it doesn't.

### Local DNS forwarding: use overseas encrypted DNS from mainland China

- Listens on `127.0.0.1:53` and `[::1]:53` (UDP and TCP), then forwards queries to your chosen overseas resolver over HTTPS.
- Supports forwarding through a local **HTTP** or **SOCKS5** proxy, including username/password authentication.
- Built-in local proxy scanner finds common Clash, v2rayN, and similar ports already running on your PC.
- If the upstream can't be reached, it returns an error — it never silently falls back to plaintext.
- Includes response caching and encrypted connection reuse to keep everyday lookups fast.

### Leak Check: don't fool yourself

Leak Check verifies, item by item:

- Whether the system's current DNS is actually encrypted;
- Whether every network adapter's DNS has been updated;
- Whether Windows' encrypted DNS rules are correct;
- Whether Windows will fall back to plaintext when encryption fails;
- Whether multiple adapters can query at the same time;
- Whether firewall rules allow unencrypted DNS;
- A real encrypted DNS query to confirm the full path works (in local forwarding mode it uses the same proxy, so it won't produce false alarms);
- Whether your actual egress matches the provider you selected — so you know you're really using A and not B.

### Speed test and automatic selection

- Concurrently tests all 10 providers, twice per endpoint, keeping the fastest result.
- Results show latency, availability, and whether the test went direct or via proxy.
- When you flip the main switch without existing results, DNS Shield tests first and picks the fastest reachable provider automatically.
- Manual selection always works, with a warning that no measured data supports that choice.

### Emergency recovery and public Wi-Fi tips

- Fixed recovery area on the home page: **Restore automatic DNS** and **Reset to DHCP**.
- Explains why hotel, airport, and campus Wi-Fi login pages fail and how to get online.
- Includes manual recovery commands, so you can fix DNS even if the app is gone.
- If Local DNS Forwarding is active when you exit, the app restores your original DNS automatically.

### Start with Windows

- One toggle, backed by Windows Task Scheduler; launches silently into the notification area at login with no window.
- No UAC prompt at login.
- Restores Local DNS Forwarding if it was running previously.
- Works on both Windows 10 and Windows 11.

### Tray resident

- Closing the window just hides it to the tray; protection keeps running in the background.
- Tray menu lets you switch DNS providers, run a speed test, run Leak Check, restore DNS, or quit.
- Status balloons keep you informed during switching (switching / verifying / connected / failure reason), so clicks never feel like they did nothing.

### Automatic updates

- On every launch, DNS Shield checks GitHub Releases in the background for a newer version and prompts you when one is available.
- Once you confirm, it downloads the update, checks that the file is a valid Windows program, and replaces the running program in place while keeping a backup of the previous build.
- When the replacement is complete, it offers to restart: choose **Restart now** to close and reopen DNS Shield straight away, or **Later** to use the new version the next time you start the app.
- The update check only requests release information from GitHub and never uploads your settings or usage history.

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
| OS | Windows 11 (21H2 / Build 22000 or later) for full functionality. Windows 10 lacks system-level encrypted DNS and will report that system-level DoH is unsupported. |
| Runtime | WebView2 Runtime (included with Windows 11; available from Microsoft for older systems) |
| Permissions | Changing system DNS requires administrator rights — just click Yes when prompted |

### Getting started

1. Download the ZIP from the **Releases** page of this repository.
2. Extract it and make sure `DNSShield.exe` and `WebView2Loader.dll` are in the **same folder** (the app won't start without the DLL).
3. Right-click `DNSShield.exe` → **Run as administrator**.
4. On first launch, open **Speed test** in the top-right corner to see which providers are reachable and which is fastest on your network.
5. Go back to **DNS Settings**, choose a provider, and click **Enable** — or just flip the main switch and let it test and pick the fastest one for you.

### FAQ

**What does DNS Leak Check actually test? What does "risk" mean?**
It checks whether system DNS is encrypted, whether every adapter was updated, whether plaintext fallback is possible, whether multiple adapters can query at once, whether the firewall allows plaintext DNS, and it sends a real encrypted query to verify egress matches your chosen provider. If you see a "risk" item, follow the suggestion on the page. Different egress IPs from the same provider (for example, different Google exit IPs) are not flagged as leaks.

**How do I set up encrypted DNS (DoH) on Windows 11?**
Windows 11 has native system-level encrypted DNS, but you need to fill in the DNS server IP, the DoH template URL, set "Require encryption", and handle IPv4/IPv6 and multiple adapters. DNS Shield configures all of it in one step and shows the real status on the home page. Unlike a browser's Secure DNS setting, it covers every app on the PC.

**What about ISP DNS hijacking, DNS poisoning, or injected ads?**
Switch your system DNS to a public encrypted DNS provider. Queries become ciphertext, so your ISP or a public Wi-Fi hotspot can't easily read or alter them. In mainland China, start with AliDNS, Tencent DNSPod, or 360 Secure DNS; to use Cloudflare or Google, combine an overseas provider with Local DNS Forwarding through your proxy.

**I'm running Clash / v2rayN. Can DNS still leak?**
Yes. Proxy clients usually only intercept the browser or apps using the system proxy. Windows' own DNS and other apps may still send plaintext queries to your ISP. DNS Shield's Local DNS Forwarding points the adapter DNS at `127.0.0.1`, encrypts the query, and sends it through your local HTTP/SOCKS5 proxy to the overseas resolver — closing that gap.

**Which domestic public DNS is fastest — Ali, Tencent, 360, Google, or Cloudflare?**
It depends on your location and ISP. The speed test page measures all 10 encrypted providers concurrently, twice per endpoint, sorted by latency, and marks which ones are reachable directly and which require a proxy.

**Does it support Windows 10?**
Windows 10 itself has no encrypted DNS (DoH) support, so the app will say system-level encrypted DNS is unavailable. Local DNS Forwarding, proxy support, speed testing, diagnostics, and emergency recovery still work for troubleshooting. Full functionality requires Windows 11 (21H2 / Build 22000+).

**Why does it need administrator rights?**
Changing system DNS and per-adapter DoH settings requires elevation. DNS Shield only touches DNS-related settings.

**I'm in mainland China — can I use Cloudflare or Google directly?**
Usually not. In **Proxy & diagnostics**, enter your local proxy's HTTP or SOCKS5 port (or click **Scan local proxy**), save and test the connection, then enable **Local DNS Forwarding** and choose an overseas upstream. The five domestic providers work directly.

**I enabled it and lost internet. What now?**
Open DNS Shield and click **Restore automatic DNS** or **Reset to DHCP** on the home page. If the app won't start, use the `netsh` command shown in the home page's recovery section to reset DNS manually.

**Hotel Wi-Fi login page won't appear?**
Click **Reset to DHCP**, complete the login and confirm you're online, then come back and re-enable encrypted DNS.

**How is this different from my browser's Secure DNS?**
Browser Secure DNS only covers that browser. DNS Shield configures Windows system-level encrypted DNS, so lookups from every app — WeChat, games, command-line tools — are encrypted too.

**Does it upload my data?**
No. There is no author-operated server. Settings and logs stay on your PC (default `%APPDATA%\DnsShield`). DNS queries go directly to the provider you selected, just like any other DNS lookup. The startup update check only requests release information from GitHub and does not upload your settings or usage history.

**How do I completely uninstall it?**
Turn off encrypted DNS in the app and restore your original DNS, disable Start with Windows, quit the app, and delete its folder. You can also delete `%APPDATA%\DnsShield`.

---

## Build from source

Requirements: Rust (GNU toolchain `x86_64-pc-windows-gnu`) plus MinGW-w64 (for `windres` and the linker).

```powershell
git clone https://github.com/woosphinx/DNS-Shield.git
cd DNS-Shield
cargo build --release
```

The first build downloads dependencies; once cached, you can add `--offline`.

Build outputs in `target\release\`:

- `DNSShield.exe`
- `WebView2Loader.dll` (copied automatically by the build script; must ship next to the EXE)

For architecture, project layout, command-line flags, and development notes, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

---

## Version

**v1.1.1** (2026-12-18) — fix startup auto-launch and window activation.

- Fixed missing tray icon and main window after startup and failure to activate the window on relaunch.
- Automatically repairs a stale startup task path when launched as administrator.

**v1.1.0** (2026-12-18) — adds five interface languages and automatic updates.

- The interface is available in Simplified Chinese, Traditional Chinese (Hong Kong), English, French, and Spanish, with matching READMEs.
- Checks GitHub for a new release at startup; after you confirm, it downloads and replaces the current program and can restart DNS Shield to apply the update.

**v1.0.0** (2026-12-17) — first public release.

Includes all core features: 10 encrypted DNS providers, speed test and auto-selection, Windows 11 system-level encrypted DNS, Local DNS Forwarding with local proxy support, Leak Check, network diagnostics, emergency recovery and captive-portal help, launch at login, tray integration, and status notifications.

---

## A note on privacy

DNS Shield changes system DNS settings, and there is no silver bullet for online privacy. Encrypted DNS hides which **domains** you look up, but websites themselves, device fingerprints, and traffic patterns can still reveal information.

The app modifies network settings. It makes recovery easy, but it's still worth knowing where the restore buttons are before you start. If DNS Shield solves a problem for you, a Star is always appreciated.