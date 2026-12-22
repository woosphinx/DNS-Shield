use super::*;
use crate::connectivity::{self, Http};

#[derive(Default)]
pub(super) struct Link {
    pub(super) label: &'static str,
    wifi: Option<(i32, String, Vec<String>)>,
    released: bool,
    opened: bool,
    successes: u8,
    checked: Option<Instant>,
}

fn eligible_wifi(live: &LiveSystem) -> Option<&Adapter> {
    let mut candidates = live
        .adapters
        .iter()
        .filter(|a| a.manageable && a.role == "wifi" && !a.gateway.is_empty());
    candidates.next().filter(|_| candidates.next().is_none())
}

fn original_auto(snapshot: Option<&Value>, a: &Adapter) -> bool {
    snapshot
        .and_then(|v| v["adapters"].as_array())
        .is_some_and(|items| {
            items.iter().any(|s| {
                s["index"] == a.index
                    && s["name"] == a.name
                    && s["source_v4"] == "dhcp"
                    && s["source_v6"] == "dhcp"
            })
        })
}

impl Core {
    // Called before automatic takeover with op_lock held (or before workers start).
    pub(super) fn wait_for_network(&self, live: &LiveSystem, epoch: u64) -> bool {
        if self.simulated {
            return false;
        }
        let snapshot = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            if !st.managed {
                return false;
            }
            st.snapshot.clone()
        };
        let wifi = eligible_wifi(live);
        let key = wifi.map(|a| (a.index, a.gateway.clone(), a.ips.clone()));
        let released = {
            let mut link = self.link.lock();
            if link.wifi != key {
                *link = Link {
                    wifi: key.clone(),
                    ..Link::default()
                };
            }
            link.checked = Some(Instant::now());
            link.released
        };
        if !live_has_manageable_uplink(live)
            && !live.adapters.iter().any(|a| a.manageable && a.has_v6_route)
        {
            let mut link = self.link.lock();
            link.label = "offline";
            link.successes = 0;
            return true;
        }
        let online = crate::captive::direct_internet_available();
        let http = if wifi.is_some() {
            wifi.and_then(connectivity::probe).unwrap_or(Http::Unknown)
        } else {
            Http::Unknown
        };
        if self.superseded(epoch) {
            return true;
        }
        // When a hotspot permits selected TLS hosts, ask Windows for a second signal.
        let restricted = if online && !released && http == Http::Intercepted {
            let index = wifi.unwrap().index;
            let script = format!(
                r#"$p=Get-NetConnectionProfile -InterfaceIndex {index} -ErrorAction Stop
if ($p -and $p.IPv4Connectivity -ne 'Internet' -and $p.IPv6Connectivity -ne 'Internet') {{ 'restricted' }}"#
            );
            crate::system_backend::run_powershell(&script, 4.0)
                .is_ok_and(|v| v.trim() == "restricted")
        } else {
            false
        };
        if self.superseded(epoch) {
            return true;
        }
        if http == Http::Intercepted && (!online || restricted || released) {
            let a = wifi.unwrap();
            // A second independent sample is required before changing DNS.
            let confirmed = released || connectivity::probe(a) == Some(Http::Intercepted);
            let can_release = original_auto(snapshot.as_ref(), a);
            let owned = {
                let inner = self.inner.lock();
                let st = inner.store.state();
                let provider = st.managed_provider.as_deref().and_then(get_provider);
                let local = st
                    .local_proxy
                    .as_ref()
                    .is_some_and(|v| v["enabled"] == true);
                let owned_ip = |ip: &String| {
                    (local && (ip == "127.0.0.1" || ip == "::1"))
                        || provider.is_some_and(|p| p.all_servers().contains(&ip.as_str()))
                        || st.touched_doh_servers.contains(ip)
                };
                (a.source_v4 == "dhcp" || a.ipv4.iter().all(owned_ip))
                    && (a.source_v6 == "dhcp" || a.ipv6.iter().all(owned_ip))
            };
            let mut changed = released;
            if confirmed && !released && can_release && owned && a.index > 0 {
                let Some(_write) = self.write_guard(epoch) else {
                    return true;
                };
                // Refuse stale interface indices when switching networks.
                let Some(ip) = a
                    .ips
                    .iter()
                    .find_map(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                else {
                    return true;
                };
                let Ok(now) = self.backend.read_system() else {
                    return true;
                };
                if !eligible_wifi(&now).is_some_and(|b| {
                    b.manageable
                        && b.role == "wifi"
                        && b.index == a.index
                        && b.name == a.name
                        && b.gateway == a.gateway
                        && b.ips == a.ips
                        && b.ipv4 == a.ipv4
                        && b.ipv6 == a.ipv6
                        && b.source_v4 == a.source_v4
                        && b.source_v6 == a.source_v6
                }) || self.superseded(epoch)
                {
                    return true;
                }
                if self.inner.lock().store.save().is_err() {
                    self.link.lock().label = "portal";
                    return true;
                }
                let script = format!(
                    r#"$ErrorActionPreference = 'Stop'
$nic=Get-NetIPAddress -InterfaceIndex {0} -AddressFamily IPv4
if ($nic.IPAddress -notcontains '{1}') {{throw 'Network changed'}}
Set-DnsClientServerAddress -InterfaceIndex {0} -ResetServerAddresses
Clear-DnsClientCache
Write-Output 'OK'"#,
                    a.index, ip
                );
                changed = crate::system_backend::run_powershell(&script, 6.0)
                    .is_ok_and(|s| s.trim() == "OK");
            }
            if self.superseded(epoch) {
                return true;
            }
            let open = {
                let mut link = self.link.lock();
                link.released = changed;
                link.label = if changed { "login" } else { "portal" };
                link.successes = 0;
                let open = confirmed && changed && !link.opened;
                link.opened |= open;
                open
            };
            if open {
                let _ = crate::update::open_external_url(connectivity::LOGIN);
            }
            return true;
        }
        let mut link = self.link.lock();
        if released
            && !connectivity::ready_for_resume(
                &mut link.successes,
                online && http == Http::Expected,
            )
        {
            link.label = "login";
            return true;
        }
        if !online {
            link.label = "limited";
            return true;
        }
        link.label = "online";
        link.released = false;
        link.successes = 0;
        false
    }

    pub(super) fn check_captive_fallback(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        let (managed, waiting, live) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (st.managed, st.captive_fallback, inner.live.clone())
        };
        if !managed {
            *self.link.lock() = Link::default();
            return;
        }
        let previous = {
            let link = self.link.lock();
            let seconds = if waiting || link.released {
                5
            } else if link.label == "online" {
                45
            } else {
                12
            };
            if link
                .checked
                .is_some_and(|t| t.elapsed() < Duration::from_secs(seconds))
            {
                return;
            }
            link.label
        };
        let Some(guard) = self.op_lock.try_lock() else {
            return;
        };
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        if self.wait_for_network(&live, epoch) {
            if self.link.lock().label != previous {
                self.notify()
            }
            return;
        }
        if self.superseded(epoch) {
            return;
        }
        if waiting && self.captive_fallback_active() {
            if self.recover_captive_fallback_locked(epoch) {
                self.refresh_locked(true);
                self.notify();
            }
        } else if previous != "online" {
            drop(guard);
            if !self.handle_network_event("重新确认网络连接", true) {
                self.link.lock().label = "limited";
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_unambiguous_wifi_is_eligible() {
        let mut live = LiveSystem::default();
        let a = Adapter {
            index: 6,
            name: "WLAN".into(),
            role: "wifi".into(),
            manageable: true,
            gateway: "192.0.2.1".into(),
            ..Default::default()
        };
        live.adapters.push(Adapter {
            role: "ethernet".into(),
            ..a.clone()
        });
        assert!(eligible_wifi(&live).is_none());
        live.adapters.push(a.clone());
        assert_eq!(eligible_wifi(&live).unwrap().name, "WLAN");
        live.adapters.push(Adapter { index: 7, ..a });
        assert!(eligible_wifi(&live).is_none());
    }
    #[test]
    fn static_or_missing_snapshot_never_released() {
        let a = Adapter {
            index: 6,
            name: "WLAN".into(),
            ..Default::default()
        };
        assert!(!original_auto(None, &a));
        for (v4, v6, allowed) in [
            ("dhcp", "dhcp", true),
            ("static", "dhcp", false),
            ("dhcp", "static", false),
        ] {
            let snap =
                json!({"adapters":[{"index":6,"name":"WLAN","source_v4":v4,"source_v6":v6}]});
            assert_eq!(original_auto(Some(&snap), &a), allowed);
            assert!(!original_auto(
                Some(&snap),
                &Adapter {
                    index: 7,
                    ..a.clone()
                }
            ));
        }
    }
}
