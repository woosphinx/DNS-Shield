# DNS Shield

Encrypted DNS for Windows, enabled with one switch. Choose **Single DoH** if you want all domains resolved by one provider. Choose **Smart Split** if you want domestic domains resolved directly and foreign domains resolved through your proxy.

## Start from the home page

1. Put `DNSShield.exe` and `WebView2Loader.dll` in the same folder and run the program. Changing system DNS requires administrator privileges.
2. Choose a mode on the home page. On first use, **Single DoH · Alibaba AliDNS** is selected by default. You can also pick providers such as **Tencent DNSPod** from the dropdown.
3. Turn on the switch on the right. Wait until the home page shows **Protected**, then check the provider currently in use. For further checks, open **Security Check**.

When protection is off, selecting a mode only changes the option used next time you turn protection on. When protection is on, clicking the other mode switches immediately without turning it off first. The program remembers the last applied mode and stores the Single DoH provider and the two Smart Split upstreams separately.

## Which mode to choose

| | Single DoH | Smart Split |
| --- | --- | --- |
| Best for | Everyday browsing with minimal setup | Users who already have a proxy and want upstreams chosen by domain |
| Query path | With Alibaba or DNSPod, Windows sends DoH queries directly to that provider | The local DNS service picks domestic direct or foreign proxy upstreams by rules |
| Proxy required? | Not for domestic providers. A proxy is required when selecting an overseas upstream on the home page | Requires a working local HTTP, SOCKS5, or transparent proxy |
| Where to change | Home page dropdown | Home page → Split settings |

DoH is a way to send DNS queries over HTTPS. DNS Shield only handles domain-name resolution. Web pages, downloads, and other application traffic still use your existing network settings. If a browser sets its own Secure DNS, it may bypass system settings.

### Configure Smart Split

In **DNS Settings → Proxy & Diagnostics**, enter the address and port provided by your proxy software, or choose Transparent Proxy / TUN. Save and test the connection, then choose **Smart Split** on the home page. The program checks whether the proxy can complete encrypted queries and takes over system DNS once the local listener is ready.

In **DNS Settings**, you can specify domestic and foreign providers separately. For domains not covered by rules, choose domestic-first, foreign-first, or privacy-first. Under privacy-first, if the foreign query for an unknown domain fails, the failure is returned instead of sending the query to a domestic upstream.

If the proxy is temporarily unavailable, check the actual status on the home page. Under the normal policy, the program may temporarily use a domestic encrypted DNS. If you only want to use a domestic upstream, choose **Single DoH** directly.

## Troubleshooting

| Symptom | Suggested action |
| --- | --- |
| Hotel or airport Wi-Fi requires authentication | Click **Open login page** and complete authentication in the browser. When interception is confirmed and automatic DNS was originally used, the program can temporarily release the current managed Wi-Fi. Encrypted protection may pause during sign-in. |
| A single provider is unstable | Check the results for the current network under **DNS Settings → Speed Test**, then choose another provider. |
| Cannot resolve after enabling Smart Split | Check that the proxy is running, the proxy port is correct, and port 53 on this machine is not occupied by another program. |
| Want to undo DNS Shield changes | Click **Restore original settings** to restore from the pre-enable snapshot. Prefer this option if you originally used manual DNS. |
| No snapshot is available and the network allows automatic DNS | In **Security Check**, choose **Revert to automatic (DHCP)**. This changes manual DNS settings. |

Before exiting or upgrading, use **Exit** in the system tray menu and wait for restoration to complete. When local forwarding is in use, adapters may point to `127.0.0.1` or `::1`; do not end the background process directly.

## Build from source

Use Windows x64, Rust, and Cargo. The interface requires the WebView2 runtime. The GNU toolchain needs MinGW `dlltool` and `windres`. From a directory containing the root `Cargo.toml`, `src`, and `web`, run:

```powershell
cargo test --locked -- --test-threads=1
cargo build --release --locked
```

The built program is in `target\release`. You can first try simulation mode with an isolated data directory to avoid changing real network adapters.

```powershell
.\target\release\DNSShield.exe --simulate --no-elevate --data-dir "$env:TEMP\DNSShield-Demo"
```

The default data directory is `%APPDATA%\DnsShield`; use `--data-dir` to specify another location. Configuration, restore snapshots, and logs may contain local network information. Do not upload the entire data directory to repositories or issue reports.

[License](LICENSE)