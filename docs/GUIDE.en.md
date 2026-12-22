# DNS Shield v1.4.1 User Guide

[简体中文](GUIDE.md) | [繁體中文（香港）](GUIDE.zh-TW.md) | **English** | [Français](GUIDE.fr.md) | [Español](GUIDE.es.md)

[Back to README](../README.en.md)

This is a step-by-step manual organized in the order you use the app. Every feature explains where the control is, what to click, what you should see, and how to recover if something goes wrong. Screenshots come from the actual v1.3.2 interface; network names and IP addresses are masked.

---

## 1. Install and launch

### Requirements

| Item | Details |
| --- | --- |
| Windows | Windows 11 (21H2 / Build 22000 or later) supports all features. Windows 10 has no system-level encrypted DNS and will say so clearly; local DNS forwarding, speed test, diagnostics and restore still work |
| Runtime | WebView2 Runtime (normally included with Windows 11) |
| Permission | Administrator rights are required to change system DNS settings and enable browser WebRTC leak protection |

### Launch steps

1. Download `DNSShield-v1.4.1-windows-x64.zip` from GitHub Releases and extract it.
2. Make sure `DNSShield.exe` and `WebView2Loader.dll` are in the **same folder**. The app will not start if the DLL is missing.
3. Right-click `DNSShield.exe` and choose **Run as administrator**.
4. The main window opens. Closing the window only closes the UI; the background core keeps local DNS forwarding and system DNS protection running.
5. For your first run, follow the three-step quick start below.

![Home overview](screenshots/01-home.png)

> The left sidebar contains **Home, DNS Settings, Speed Test, Leak Test, Proxy & Diagnostics, and How It Works**. The top-right corner has the language picker, current network, update check, refresh, and **Speed Test**.

> **Background core and UI:** a standalone background core handles local DNS forwarding, smart routing, proxy probing, and system DNS. Closing the window or a UI crash does not stop DNS; reopening the app reconnects automatically. Only Quit in the tray menu or UI stops the core and restores original DNS. After sleep / hibernation the core probes and rebuilds local DNS, and repeated failures trigger Fail-Safe automatic DNS so the adapter is not left on 127.0.0.1.

---

## 2. Three-step quick start

### Step 1: Run a speed test

1. Click **Speed Test** in the top-right corner, or in the left sidebar.
2. Wait for all 10 DNS providers to finish. Each node is tested twice and the fastest result is kept.
3. The top card shows the recommendation for your current network. Click **Enable fastest node** to use it, or check the latency ranking below first.

![Speed test](screenshots/02-speed.png)

### Step 2: Turn on the main switch on Home

1. Go back to **Home** and find the **Core control** card at the top.
2. Click the **Encrypted DNS switch** on the right and wait for the progress dialog to finish.
3. Once it shows **On**, the four status cards below report DNS encryption, DNS proxy, IPv6 DNS, and DNS leak test results.
4. If you already configured a proxy and smart split, Home shows **Smart split enabled**. You can change the domestic and international DNS directly in the **DNS Selection** card.

![Home DNS selection and WebRTC switch](screenshots/10-home-dns-panel.png)

### Step 3: Run a leak test

1. Click **Leak Test** in the left sidebar, or click **Start test / Test again** on the Home status card.
2. If you see **No DNS leak found**, both the local configuration and DNS egress checks passed.
3. If there are warnings or failures, follow the advice under each item. If IPv6 is not enabled on your system, **IPv6 DNS: Off** is normal and needs no action.

![Leak test passed](screenshots/03-leak.png)

---

## 3. Home controls

### 3.1 Core control and main switch

- The middle of the card shows the current conclusion, such as **Smart split enabled**, **Encrypted DNS enabled**, or **Protection failed**.
- The **Encrypted DNS switch** on the right is the master switch. Turning it on enables the current DNS choice; turning it off restores your original system DNS settings.
- Every switch, enable or disable operation opens a progress dialog showing the steps. If the network stays unreachable, the progress dialog also offers an emergency restore button.

### 3.2 DNS Selection: smart split (domestic + international)

- The card title is **DNS Selection**, in **Smart split** mode by default.
- **Domestic DNS** on the left handles domestic domains directly, defaulting to Alibaba AliDNS. You can also choose Tencent DNSPod, 360 Secure DNS, OneDNS, or AdGuard Private.
- **International DNS** on the right handles foreign domains through the local proxy, such as Cloudflare, Google Public DNS, or Quad9.
- Changing a dropdown while smart split is running immediately reapplies the configuration; when it is not running, the choice is saved and takes effect the next time you enable it.
- The small text **Unknown domains: Foreign first** at the bottom shows the current unknown-domain policy. To change it, go to **Local DNS forwarding** in **Proxy & Diagnostics** (section 6).

### 3.3 Single DNS mode: Don't use smart split

1. Click **Don't use smart split** at the top-right of the **DNS Selection** card.
2. The card switches to **Single DNS mode** and leaves one **Single DNS** dropdown.
3. Pick one provider. All domains go to it; there is no domestic/international split.
   - Choosing a domestic DNS (such as AliDNS or DNSPod) uses it as system-level encrypted DNS.
   - Choosing an international DNS (such as Cloudflare or Google) requires a configured proxy first; if none is configured, a dialog points you to **Proxy & Diagnostics**.
4. Click **Use smart split** at the top-right of the card to switch back.

> You can also open **Proxy & Diagnostics → Local DNS forwarding**, set **Forwarding mode** to **Single upstream (foreign only)**, and click **Apply split settings**. That option lists foreign providers only.

### 3.4 Browser WebRTC leak protection

- The switch is on the bottom row of the **DNS Selection** card: **Browser WebRTC leak protection**.
- It is **off by default**. Turn it on only when needed. It applies to **Chrome, Edge, and Brave**.
- Restart the browser after turning it on or off. Turning it off restores the original browser policies and removes the firewall rules.
- While enabled, direct browser UDP is restricted, so some web audio/video calls may be affected. Turn the switch off if calls misbehave.
- It only stops WebRTC from exposing your public IP through non-proxy paths; it is not a replacement for a proxy or VPN.

### 3.5 The four status cards and Advanced info

| Card | When normal | Meaning |
| --- | --- | --- |
| DNS encryption | Protected | Current queries use encrypted DNS |
| DNS proxy | Verified / No proxy | Whether the proxy path is confirmed working |
| IPv6 DNS | Off / Protected | Shows **Off** when IPv6 is not enabled; this is not an error |
| DNS leak test | Pass | Result of the most recent leak test |

Click **Advanced info** to expand the current upstream, actual resolvers, query path, proxy egress, IPv4/IPv6, and unmanaged adapters.

---

## 4. DNS Settings page

![DNS Settings](screenshots/06-dns-settings.png)

### 4.1 System-level encrypted DNS

1. Click **DNS Settings** in the left sidebar.
2. The top of the page shows the current DNS, upstream provider, multi-adapter leak protection, and the main switch.
3. Scroll down to **Choose a DNS provider**. Use **All 10 / Domestic 5 / Foreign 5** to filter and **Default / Latency first** to sort.
4. Click **Enable** at the bottom-right of a provider card. The app applies it to system DNS and automatically runs a leak test.
5. If local DNS forwarding is already running, click **Manage local forwarding** to jump to **Proxy & Diagnostics**.

![DNS providers](screenshots/07-providers.png)

> In mainland China, AliDNS, DNSPod, 360 Secure DNS, OneDNS, and AdGuard Private can be used directly as system-level encrypted DNS. International providers such as Cloudflare and Google usually need a local or transparent proxy and **Local DNS forwarding**. The app detects your region and shows a prompt automatically.

### 4.2 Start at login

1. On **DNS Settings**, scroll down to the **Start up** card.
2. Click **Turn on start at login**. On future Windows logins, DNS Shield starts silently in the tray without a window.
3. Click **Turn off start at login** if you no longer want it to start automatically.
4. This uses Windows Task Scheduler and works on both Windows 10 and Windows 11.

![Start at login](screenshots/11-autostart.png)

### 4.3 Restore automatic DNS when you cannot get online

At the top of **DNS Settings** and inside the **Trouble getting online? & Public Wi-Fi sign-in help** card there are two recovery buttons:

- **Restore automatic DNS**: restores the original DNS and system encrypted DNS settings from the snapshot saved before enabling.
- **Reset to DHCP (automatic)**: immediately resets adapter DNS to automatic with highest priority, getting you back online first.

If a hotel, airport, or campus Wi-Fi sign-in page will not open, click either button first, finish signing in, confirm the network works, then re-enable encrypted DNS.

---

## 5. Speed Test page

![Latency ranking](screenshots/09-speed-ranking.png)

1. Click **Speed Test** in the top-right corner or the left sidebar to start.
2. The top card shows the fastest provider for the current network and its latency. Click **Enable fastest node** to use it.
3. **Test environment** shows test time, adapter, current DNS, test route, and available nodes.
4. **Latency ranking** sorts from fastest to slowest; unreachable nodes go last. Click **Enable** on any row.
5. If the proxy or network route changes, previous results are cleared and should be tested again.
6. Manually choosing a provider with no speed data shows a warning that no data is available for reference.

---

## 6. Proxy & Diagnostics: local DNS forwarding and smart split

Use this page when you need domestic domains to use a domestic DNS and foreign domains to use an overseas DNS, or when you need DNS forwarding on this machine.

### 6.1 Configure the connection method first

![Proxy and connection method](screenshots/04-proxy.png)

1. Click **Proxy & Diagnostics** in the left sidebar.
2. Under **Proxy / connection method**, choose one:
   - **Local HTTP / SOCKS5 proxy**: choose proxy type (HTTP or SOCKS5), host (e.g. `127.0.0.1`), port (e.g. `7890`), and credentials if required; save the configuration.
   - **Transparent proxy / TUN**: no port needed. Save and the app verifies whether overseas DNS traffic really passes through TUN; if it cannot confirm this, direct overseas DNS connections are blocked.
3. Use **Test connection** or **Scan local proxy** to confirm the proxy works.
4. While local DNS forwarding is running, proxy settings are locked. To change them, first click **Close and restore original DNS** in **Local DNS forwarding** below, edit the proxy, then enable it again.

### 6.2 Enable local DNS forwarding / smart split

![Local DNS forwarding](screenshots/08-local-dns.png)

1. On the same page, scroll down to the **Local DNS forwarding** card.
2. Check **Running status** and **Listen address**: `127.0.0.1:53 / [::1]:53`.
3. In the configuration area at the bottom of the card (shown below), set:
   - **Forwarding mode**: **Smart split (domestic + foreign)** or **Single upstream (foreign only)**.
   - **Domestic upstream (direct)**: a domestic DoH such as Alibaba AliDNS.
   - **Foreign upstream (via proxy)**: an overseas DoH such as Google Public DNS or Cloudflare.
   - **Unknown domain policy**: defaults to **Foreign first (go abroad directly)**. You can switch to **Domestic first (ask domestic first, go abroad if the IP is not in mainland China)** or **Privacy first (never send to domestic DNS; fail if foreign fails)**.
4. Click **Enable smart split** (or **Apply split settings** when already running) and wait for the progress dialog.
5. It checks the domestic upstream and proxy first, then points system DNS to local forwarding. Home will then show **Smart split enabled**.

![Local DNS forwarding configuration](screenshots/13-local-dns-config.png)

### 6.3 Running details and updating split rules

![Local DNS forwarding details](screenshots/12-local-dns-more.png)

- The card shows forwarding mode, domestic/foreign upstreams, unknown-domain policy, query distribution, query route, forwarded query count, last latency, and last error.
- Rules come from the Loyalsoldier domain lists and GeoIP China IP database. The app checks for updates at startup; you can also click **Update split rules** manually.
- Click **Restart** to restart the local DNS service, or **Close and restore original DNS** to stop forwarding and restore the system DNS.

### 6.4 Switch directly on Home

While smart split is running, you do not need to enter this page every time: the **DNS Selection** card on Home lets you change domestic and international DNS directly, and **Don't use smart split** at the top-right switches to Single DNS mode.

---

## 7. Reading the DNS leak test

![Leak test result](screenshots/03-leak.png)

1. Click **Leak Test** in the left sidebar. The top of the page shows the conclusion: normal, warning, failure, or unable to confirm.
2. Click **Test again** to rerun manually; the app also tests automatically after enabling, switching, or restoring DNS.
3. Results are split into local configuration checks and DNS egress checks:
   - **Local configuration**: active adapters' IPv4 DNS (and IPv6 DNS if IPv6 is enabled), Windows native DoH, AllowFallbackToUdp, local DNS listener, unmanaged adapters, and unprotected DNS.
   - **DNS egress**: upstream provider, actual recursive resolver IP and its network/region, and whether DNS egress and proxy egress regions match.
4. Every item has one of four states: **Safe / Warning / Failed / Unknown**.
   - **Safe**: the check passed.
   - **Warning**: insecure configuration or a possible bypass; follow the advice.
   - **Failed**: a clear leak or protection is not active; reapply or restore.
   - **Unknown**: the check could not be completed in this environment. Unknown is not proof of safety, but it is not a reason to panic either.
5. If IPv6 is not enabled, no IPv6 checks are generated and no IPv6 warning or unknown appears.
6. The **actual recursive DNS resolver IP** is the source IP seen when the resolver queries the echo domain. It is **not your public egress IP**.

---

## 8. Turning on WebRTC leak protection

1. Go to **Home**.
2. Find **Browser WebRTC leak protection** below the **DNS Selection** card.
3. Toggle it on. The interface notes it applies to Chrome, Edge, and Brave and takes effect after restarting the browser.
4. Fully close and reopen Chrome, Edge, or Brave, then test again on a WebRTC test site.
5. Turn it off when not needed: browser policies and firewall rules are restored. If a web video call misbehaves, turn it off first and test again.

---

## 9. Updates, language, and quitting

### Check for updates

- The app checks GitHub Releases at startup.
- **Check for updates** is at the bottom of the left sidebar; the round-arrow button at the top-right also checks manually.
- When a new version is found, the app offers to install it. It can download, replace, and restart automatically; if it cannot auto-install, it opens the Releases page for manual download.

### Switch interface language

- Click the language button at the top-right: 简体中文, 繁體中文（香港）, English, Français, Español.
- Your choice is remembered for the next launch.

### Close window and quit

- Clicking the window close button only hides the app to the tray; DNS protection keeps running.
- Right-click the tray icon to switch DNS providers, run a speed test, open the window, restore automatic DNS, or quit.
- Normal quit, watchdog recovery after a crash, and upgrades restore the original DNS from the saved snapshot. If system DNS still points to `127.0.0.1` and web pages will not open, go to **DNS Settings** and click **Restore automatic DNS** or **Reset to DHCP (automatic)**.

---

## 10. FAQ and troubleshooting

**Q: I cannot get online after turning it on.**  
Go to **DNS Settings** and click **Reset to DHCP (automatic)** or **Restore automatic DNS**. If a long operation is running, the progress dialog also has an emergency restore button. Confirm the network works, then reconfigure.

**Q: Cloudflare / Google keeps failing when connected directly in mainland China.**  
That is a network restriction, not a broken app. Configure a local HTTP/SOCKS5 proxy or transparent proxy/TUN in **Proxy & Diagnostics**, then enable local DNS forwarding with an overseas upstream. Domestic DNS providers work directly as system-level encrypted DNS.

**Q: Local DNS forwarding fails, saying port 53 is in use.**  
Another DNS program already occupies port 53. Close that program, or use system-level encrypted DNS in **Proxy & Diagnostics**.

**Q: IPv6 is not enabled; why does Home show "IPv6 DNS Off"?**  
That is normal, not an error. IPv6 is not involved when it is not enabled, so no IPv6 checks or IPv6 leak items are generated.

**Q: Why are some items "Unknown"?**  
In demo mode, offline environments, or when certain probes cannot complete, some checks cannot be verified. Unknown means "could not confirm this time", not that you have leaked. Click **Test again** later.

**Q: Why can't I edit proxy settings?**  
While local DNS forwarding is running, proxy settings are locked to prevent accidental disconnection. Click **Close and restore original DNS** in **Local DNS forwarding**, edit the proxy, then enable it again.

**Q: Web video calls have issues after turning on WebRTC protection.**  
WebRTC leak protection restricts direct browser UDP and may affect some web audio/video. Turn **Browser WebRTC leak protection** off on Home and restart the browser.

**Q: How does it relate to proxy software or a VPN?**  
DNS Shield only handles whether DNS queries are encrypted and split by rule. It does not proxy web traffic or hide your public IP. A proxy's TUN mode can carry all traffic, but DNS queries still need to be checked for encrypted upstream use. This app does not replace a proxy or VPN.