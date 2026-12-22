//! Network events, service health and proxy fallback.
use super::*;

impl Core {
    /// 本地 DNS 转发接管系统 DNS 前，确认配置的本地代理 / 透明代理已经可用。
    /// Direct 直连模式不需要等代理；Local 会实际通过代理做一次 DoH 探测，
    /// 避免开机时 Clash Verge 等代理尚未启动就把网卡 DNS 指到 127.0.0.1 导致网页打不开。
    pub(super) fn local_proxy_takeover_ready(
        &self,
        provider: &'static Provider,
        route: &ProxyRoute,
        timeout: f64,
    ) -> Result<(), String> {
        if matches!(route, ProxyRoute::Direct) {
            return Ok(());
        }
        let status = self.verify_local_route_now(provider, timeout, route.clone());
        let verified = status
            .get("verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verified {
            // 这次探测刚验证了代理路径可用，直接同步到代理出口状态缓存。
            // 这样自动恢复本地 DNS 后立刻显示“已保护”，不会先短暂显示“保护失效”
            // 再等后台监控线程下一轮探测才恢复。
            {
                let mut cur = self.transparent_egress.lock();
                if *cur != status {
                    *cur = status;
                }
            }
            Ok(())
        } else {
            Err(status
                .get("reason")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("本地代理尚未启动或还连不上加密上游")
                .to_string())
        }
    }

    /// 后台定时调用：检查透明代理 / 本地代理 / 直连上游的实际可用性，并更新保护状态。
    pub(super) fn captive_fallback_active(&self) -> bool {
        let inner = self.inner.lock();
        let st = inner.store.state();
        let local_enabled = st
            .local_proxy
            .as_ref()
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        local_enabled && st.captive_fallback
    }

    // Proxy failure never authorizes a DHCP reset.
    pub(super) fn engage_captive_fallback_locked(
        &self,
        kind: &str,
        reason: &str,
        epoch: u64,
    ) -> Result<(), String> {
        if self.simulated || kind != "proxy" {
            return Ok(());
        }
        {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let Some(cfg) = st.local_proxy.as_ref() else {
                return Ok(());
            };
            if cfg["enabled"] != true || st.captive_fallback {
                return Ok(());
            }
            if st.snapshot.is_none() {
                return Err("缺少恢复快照".into());
            }
            if cfg["mode"] == "split"
                && UnknownPolicy::parse(cfg["unknown_policy"].as_str())
                    == UnknownPolicy::PrivacyFirst
            {
                return Err("隐私优先，未切换到国内 DNS".into());
            }
        }
        let p = get_provider("alidns").ok_or("缺少备用服务商")?;
        if !p.effective_probe_ips().iter().any(|ip| {
            probe::probe_once(ip, p.probe_host, p.probe_path, 1.8, &ProxyRoute::Direct).is_ok()
        }) {
            return Err("备用加密 DNS 不可用，已保留当前设置".into());
        }
        let _write = self.write_guard(epoch).ok_or("操作已取消")?;
        let r = self.backend.apply_provider(p, true)?;
        if !r.ok {
            return Err(r.error.unwrap_or_else(|| "备用 DNS 设置失败".into()));
        }
        {
            let mut inner = self.inner.lock();
            let st = inner.store.state_mut();
            for ip in r.doh_registered {
                if !st.touched_doh_servers.contains(&ip) {
                    st.touched_doh_servers.push(ip);
                }
            }
            st.captive_fallback = true;
            st.captive_fallback_since = Some(now_iso());
            st.captive_fallback_reason = Some(reason.into());
            st.captive_fallback_kind = Some("proxy".into());
            Self::bump(&mut inner);
            inner.store.save()?;
        }
        self.stop_local_service_only();
        self.link.lock().label = "backup";
        Ok(())
    }
    /// 网络恢复后重新启动本地 DNS 转发并把系统 DNS 指回 127.0.0.1。
    /// 调用方必须持有 op_lock，且不在紧急恢复中。返回 true 表示已成功恢复。
    pub(super) fn recover_captive_fallback_locked(&self, epoch: u64) -> bool {
        if self.simulated {
            return true;
        }
        if !self.captive_fallback_active() {
            return true;
        }
        if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        self.try_restore_local_from_state_with_options(true, true);
        let (cleared, wait_kind) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            (
                !st.captive_fallback,
                st.captive_fallback_kind.as_deref().map(|s| s.to_string()),
            )
        };
        if !cleared {
            // 仍在等待（通常是从等待网络登录切换成等待本地代理就绪，或代理仍未起来）。
            // 切换原因时 engage 已经记录过日志，这里不再每 5 秒重复刷日志。
            self.stop_local_service_only();
            if local_wait_kind(wait_kind.as_deref()) != "proxy" {
                self.log("网络已经恢复，但重新启用本地 DNS 转发失败，继续保持自动 DNS（DHCP）等待下次重试");
            }
        }
        cleared
    }

    pub(super) fn monitor_transparent_egress(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        {
            let inner = self.inner.lock();
            if inner.store.state().captive_fallback {
                return;
            }
        }
        let (is_transparent, local_active, route) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (st.proxy.is_transparent(), local_enabled, st.proxy.route())
        };
        let local_active = local_active || {
            let slot = self.local.lock();
            slot.service.is_some() || slot.sim_running.is_some()
        };
        let status = if is_transparent {
            let provider = self.transparent_target_provider();
            self.verify_transparent_now(provider, 2.5).1
        } else if local_active {
            let provider = self.transparent_target_provider();
            self.verify_local_route_now(provider, 2.2, route)
        } else {
            proxy::not_applicable_status()
        };
        let changed = {
            let mut cur = self.transparent_egress.lock();
            // 采样时间、延迟变化无需重新读取 Windows 设置。
            let changed = [
                "mode",
                "status",
                "verified",
                "label",
                "reason",
                "tun_adapters",
                "routes",
            ]
            .iter()
            .any(|key| cur.get(*key) != status.get(*key));
            *cur = status;
            changed
        };
        if changed {
            let _ = self.refresh_locked(false);
            self.notify();
        }
    }

    /// 本地 DNS 监听连续自动重建的最大尝试次数；超过后按 Fail-Safe 恢复自动 DNS，避免 127.0.0.1 长期黑洞。
    const MAX_LOCAL_AUTO_RESTART_ATTEMPTS: u32 = 3;

    pub(super) fn local_service_healthy(&self) -> bool {
        if self.simulated {
            return self.local.lock().sim_running.is_some();
        }
        let healthy = {
            let slot = self.local.lock();
            match slot.service.as_ref() {
                Some(s) => s.is_running() && s.probe_ipv4_tcp(),
                None => false,
            }
        };
        healthy
    }

    /// 自动重建本地 DNS 转发（调用方必须已持有 op_lock，且不在紧急恢复中）。
    /// 返回 true 表示重建后探活成功；连续失败达到上限时返回 false，由调用方执行 Fail-Safe。
    pub(super) fn auto_restart_local_service_locked(&self, reason: &str) -> bool {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        let enabled = {
            let inner = self.inner.lock();
            inner
                .store
                .state()
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        if !enabled {
            return false;
        }
        if self.local_service_healthy() {
            let mut slot = self.local.lock();
            slot.auto_restart_attempts = 0;
            slot.last_auto_restart = None;
            slot.health_probe_failures = 0;
            return true;
        }
        // 不管旧服务是线程退出还是仅 TCP 探活失败，都先摘下来再重建，避免覆盖赋值时持锁 stop。
        let old = {
            let mut slot = self.local.lock();
            slot.service.take()
        };
        if let Some(s) = old {
            s.stop();
        }
        let (attempts, should_wait) = {
            let slot = self.local.lock();
            let attempts = slot.auto_restart_attempts;
            let should_wait = slot
                .last_auto_restart
                .map(|t| t.elapsed() < Duration::from_secs(2 * attempts as u64))
                .unwrap_or(false);
            (attempts, should_wait)
        };
        if attempts >= Self::MAX_LOCAL_AUTO_RESTART_ATTEMPTS || should_wait {
            return false;
        }
        {
            let mut slot = self.local.lock();
            slot.auto_restart_attempts = attempts + 1;
            slot.last_auto_restart = Some(std::time::Instant::now());
            slot.runtime_fault = Some("本地 DNS 转发服务异常退出，正在自动重建".into());
        }
        self.log(&format!(
            "{}：正在自动重建本地 DNS 转发（第 {} 次尝试）",
            reason,
            attempts + 1
        ));
        self.try_restore_local_from_state_with_mode(true);
        let healthy = self.local_service_healthy();
        if healthy {
            self.log("本地 DNS 转发已自动重建并恢复监听");
        } else {
            let err = {
                let slot = self.local.lock();
                slot.restart_error
                    .clone()
                    .or_else(|| slot.runtime_fault.clone())
                    .unwrap_or_else(|| "未知原因".into())
            };
            self.log(&format!(
                "本地 DNS 自动重建第 {} 次失败：{}",
                attempts + 1,
                err
            ));
        }
        healthy
    }

    /// 检测本地 DNS 服务的监听线程是否异常退出；异常退出时尝试自动重建，
    /// 连续失败则按 Fail-Safe 改回自动 DNS，避免系统 DNS 一直指向已停止的 127.0.0.1。
    pub(super) fn check_local_service_health(&self) {
        if matches!(
            self.link.lock().label,
            "login" | "portal" | "limited" | "offline"
        ) {
            return;
        }
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        if self.captive_fallback_active() {
            // 等待网络登录期间本地转发本来就被主动停止，不能当成故障反复重建或触发 Fail-Safe。
            return;
        }
        let mut probe_only_failure = false;
        let dead = {
            let mut slot = self.local.lock();
            let mut dead = false;
            if let Some(s) = slot.service.as_ref() {
                if !s.is_running() {
                    dead = true;
                    slot.runtime_fault = Some("本地 DNS 转发服务异常退出：监听线程已停止".into());
                } else if !s.probe_ipv4_tcp() {
                    // 开机 / 唤醒时系统可能短暂繁忙，单次 loopback TCP 探活超时不能直接判定
                    // 服务死亡；连续两次失败才重建，避免把健康的本地 DNS 转发误杀。
                    slot.health_probe_failures = slot.health_probe_failures.saturating_add(1);
                    if slot.health_probe_failures >= 2 {
                        dead = true;
                        slot.runtime_fault =
                            Some("本地 DNS 转发服务异常退出：本机 TCP 53 连续两次探活失败".into());
                    } else {
                        probe_only_failure = true;
                    }
                } else {
                    slot.health_probe_failures = 0;
                }
            }
            if dead {
                slot.health_probe_failures = 0;
                slot.service = None;
            }
            dead
        };
        if probe_only_failure {
            return;
        }
        let alive = self.local_service_healthy();
        {
            let mut nm = self.network_monitor.lock();
            nm["local_service_alive"] = Value::Bool(alive);
        }
        if !dead {
            return;
        }
        self.log("检测到本地 DNS 转发服务异常退出，准备自动重建（不会改用明文 DNS）");
        let mut need_fail_safe = false;
        {
            let Some(_guard) = self.op_lock.try_lock() else {
                let _ = self.refresh_locked(false);
                self.notify();
                return;
            };
            let epoch = self.emergency_epoch.load(Ordering::Acquire);
            if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
                let _ = self.refresh_locked(false);
                self.notify();
                return;
            }
            let healthy = self.auto_restart_local_service_locked("系统健康检查发现本地 DNS 停止");
            if !healthy {
                let attempts = self.local.lock().auto_restart_attempts;
                if attempts >= Self::MAX_LOCAL_AUTO_RESTART_ATTEMPTS {
                    need_fail_safe = true;
                }
            }
        }
        let _ = self.refresh_locked(false);
        self.notify();
        if need_fail_safe {
            self.log(
                "本地 DNS 转发连续自动重建失败，为避免系统 DNS 一直指向 127.0.0.1，正在恢复原始 DNS",
            );
            let _ = self.restore();
        }
    }

    /// 系统级 DoH 模式：定期重新读取 Windows 实际 DoH 配置，核验 AllowFallbackToUdp、全局模式和网卡 DNS。
    /// 发现配置被外部改动（例如被改成允许回退明文）时立即更新保护状态并通知界面。
    pub(super) fn monitor_native_protection(&self) {
        if self.simulated || self.emergency_active.load(Ordering::Acquire) {
            return;
        }
        let (managed, local_active) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (st.managed, local_enabled)
        };
        if !managed || local_active {
            return;
        }
        let before = {
            let inner = self.inner.lock();
            json!({
                "protection_status": inner.runtime.get("protection_status").cloned().unwrap_or(Value::Null),
                "leak_protected": inner.runtime.get("leak_protected").cloned().unwrap_or(Value::Null),
                "encrypted": inner.runtime.get("encrypted").cloned().unwrap_or(Value::Null),
                "fallback_disabled": inner.runtime.get("fallback_disabled").cloned().unwrap_or(Value::Null),
                "doh_ok": inner.runtime.get("doh_ok").cloned().unwrap_or(Value::Null),
                "doh_mode": inner.runtime.get("doh_mode").cloned().unwrap_or(Value::Null),
                "warnings": inner.runtime.get("warnings").cloned().unwrap_or(Value::Null),
            })
        };
        let after = self.refresh_locked(false);
        let after_sig = json!({
            "protection_status": after.get("protection_status").cloned().unwrap_or(Value::Null),
            "leak_protected": after.get("leak_protected").cloned().unwrap_or(Value::Null),
            "encrypted": after.get("encrypted").cloned().unwrap_or(Value::Null),
            "fallback_disabled": after.get("fallback_disabled").cloned().unwrap_or(Value::Null),
            "doh_ok": after.get("doh_ok").cloned().unwrap_or(Value::Null),
            "doh_mode": after.get("doh_mode").cloned().unwrap_or(Value::Null),
            "warnings": after.get("warnings").cloned().unwrap_or(Value::Null),
        });
        {
            let mut nm = self.network_monitor.lock();
            nm["last_full_check_at"] = Value::String(now_iso());
        }
        if before != after_sig {
            self.notify();
        }
    }

    pub(super) fn current_network_fingerprint(&self) -> Option<String> {
        if self.simulated {
            return None;
        }
        crate::system_backend::network_fingerprint().ok()
    }

    pub(super) fn update_network_monitor_state(&self, event: Option<&str>, result: &str) {
        let mut nm = self.network_monitor.lock();
        nm["active"] = Value::Bool(true);
        nm["last_checked_at"] = Value::String(now_iso());
        nm["last_result"] = Value::String(result.to_string());
        if let Some(ev) = event {
            nm["last_event"] = Value::String(ev.to_string());
            let n = nm.get("last_changes").and_then(|v| v.as_u64()).unwrap_or(0);
            nm["last_changes"] = json!(n + 1);
        }
    }

    /// 后台监控循环：每 2 秒取一次轻量网络指纹（原生 API，不启动 PowerShell）。
    /// 指纹变化时分类原因并触发重新检查；系统休眠恢复（墙上时钟跳变远大于单调时钟）时强制重检。
    pub(super) fn network_monitor_loop(self: Arc<Self>) {
        self.update_network_monitor_state(None, "网络适配器监控已启动");
        // 服务启动/重启后立即做一次完整重新检查（只刷新状态与警告，不主动改动系统网络）。
        let _ = self.handle_network_event("DNS Shield 服务启动/重启，重新检查网络适配器", true);
        let mut last_fp = self.current_network_fingerprint();
        let mut last_wall = SystemTime::now();
        let mut last_tick = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let now_wall = SystemTime::now();
            let now_tick = Instant::now();
            let wall_gap = now_wall.duration_since(last_wall).unwrap_or_default();
            let tick_gap = now_tick.duration_since(last_tick);
            // 正常轮询间隔是 2 秒。Windows 休眠/睡眠时：
            // - 如果 Instant 包含睡眠时间，tick_gap 会异常增大；
            // - 如果 Instant 暂停计数，wall_gap 会明显大于 tick_gap。
            // 两种情况下都触发一次完整重检。
            let resumed = gap_indicates_resume(tick_gap, wall_gap);
            last_wall = now_wall;
            last_tick = now_tick;

            if resumed {
                self.log("检测到系统从休眠/睡眠恢复，重新检查网络适配器");
                if self.handle_network_event("系统从休眠/睡眠恢复，重新检查网络适配器", true)
                {
                    last_fp = self.current_network_fingerprint();
                }
                continue;
            }
            if self.simulated {
                continue;
            }
            let fp = self.current_network_fingerprint();
            let changed = match (&last_fp, &fp) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if !changed {
                if fp.is_some() {
                    last_fp = fp;
                }
                continue;
            }
            // 用完整快照对比上一次已知状态，生成具体原因（新网卡 / DNS 变化 / 切换 / VPN 等）。
            let reason = match self.backend.read_system() {
                Ok(cur) => {
                    let prev = self.inner.lock().live.clone();
                    describe_network_diff(&prev, &cur)
                }
                Err(_) => "网络配置发生变化".to_string(),
            };
            if self.handle_network_event(&reason, true) {
                last_fp = self.current_network_fingerprint();
            }
        }
    }

    /// 处理一次网络变化/恢复事件。返回 false 表示另一个操作正在占用 op_lock，稍后重试。
    pub(super) fn handle_network_event(&self, reason: &str, auto_apply: bool) -> bool {
        if self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        let Some(_guard) = self.op_lock.try_lock() else {
            return false;
        };
        let epoch = self.emergency_epoch.load(Ordering::Acquire);
        if self.superseded(epoch) || self.emergency_active.load(Ordering::Acquire) {
            return false;
        }
        self.log(&format!("网络适配器变化：{}", reason));
        crate::proxy::invalidate_transparent_snapshot();
        if self.simulated {
            let _ = self.refresh_locked(false);
            self.update_network_monitor_state(Some(reason), "已重新检查（演示模式）");
            self.notify();
            return true;
        }
        let (
            managed,
            local_enabled,
            provider_id,
            mut snapshot,
            _touched,
            captive_fallback,
            wait_kind_raw,
        ) = {
            let inner = self.inner.lock();
            let st = inner.store.state();
            let local_enabled = st
                .local_proxy
                .as_ref()
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (
                st.managed,
                local_enabled,
                st.managed_provider.clone(),
                st.snapshot.clone(),
                st.touched_doh_servers.clone(),
                st.captive_fallback,
                st.captive_fallback_kind.clone(),
            )
        };
        let wait_kind = local_wait_kind(wait_kind_raw.as_deref());
        let live_before = self.backend.read_system().ok();
        if (managed || local_enabled) && auto_apply {
            let Some(live) = live_before.as_ref() else {
                return false;
            };
            if self.wait_for_network(live, epoch) {
                self.refresh_locked(false);
                self.notify();
                return true;
            }
        }
        if local_enabled && !captive_fallback && !self.simulated && !self.local_service_healthy() {
            // 休眠/休眠恢复后监听可能已经失效：先自动重建，再把网卡 DNS 同步回本地转发。
            // 等待网络登录期间服务是主动停掉的，不在此自动重建。
            self.auto_restart_local_service_locked(reason);
        }
        let _ = &live_before;
        let mut result_text = "已重新检查网络适配器".to_string();

        if auto_apply && (managed || local_enabled) {
            if let Some(live) = live_before.as_ref() {
                if let Some(snap) = snapshot.as_mut() {
                    if append_new_adapters_to_snapshot(snap, live) {
                        let Some(_wg) = self.write_guard(epoch) else {
                            return false;
                        };
                        let mut inner = self.inner.lock();
                        let old = inner.store.state().snapshot.clone();
                        inner.store.state_mut().snapshot = Some(snap.clone());
                        if inner.store.save().is_err() {
                            inner.store.state_mut().snapshot = old;
                            return false;
                        }
                    }
                }
                if local_enabled {
                    let local_info = self.local_runtime_info();
                    if captive_fallback {
                        result_text = local_wait_message(wait_kind);
                        self.log(&format!("{}：{}", reason, result_text));
                    } else if !local_info.running {
                        result_text =
                            "检测到本地 DNS 转发未运行，未自动改动网卡 DNS，请重新开启或恢复"
                                .into();
                        self.log(&format!("{}：{}", reason, result_text));
                    } else {
                        let needs_apply =
                            managed_adapters_need_local_apply(live, local_info.ipv6.ready);
                        let has_uplink = live_has_manageable_uplink(live);
                        if !has_uplink {
                            result_text = if needs_apply {
                                "当前没有已连接的物理网络，暂不改动网卡 DNS，等待网络连接".into()
                            } else {
                                "已重新检查网络适配器，当前没有已连接的物理网络".into()
                            };
                            self.log(&format!("{}：{}", reason, result_text));
                        } else {
                            let route = {
                                let inner = self.inner.lock();
                                inner.store.state().proxy.route()
                            };
                            let provider = self.transparent_target_provider();
                            if let Err(proxy_reason) =
                                self.local_proxy_takeover_ready(provider, &route, 1.8)
                            {
                                // 新网络已经能上网，但配置的本地代理 / 透明代理还没就绪：
                                // 不能把网卡 DNS 指到 127.0.0.1，否则代理启动前网页会打不开。
                                let wait_reason =
                                    format!("{}：本地代理尚未就绪（{}）", reason, proxy_reason);
                                match self.engage_captive_fallback_locked(
                                    "proxy",
                                    &wait_reason,
                                    epoch,
                                ) {
                                    Ok(()) => {
                                        result_text = format!(
                                            "{}：代理暂不可用，恢复后会自动重新启用分流",
                                            reason
                                        );
                                        self.log(&result_text);
                                    }
                                    Err(e) => {
                                        result_text = format!(
                                            "{}：本地代理尚未就绪，且无法切换备用 DNS：{}",
                                            reason, e
                                        );
                                        self.log(&result_text);
                                    }
                                }
                            } else {
                                if needs_apply {
                                    let res = {
                                        let Some(_wg) = self.write_guard(epoch) else {
                                            return false;
                                        };
                                        self.backend.apply_local_dns(local_info.ipv6.ready)
                                    };
                                    if self.superseded(epoch) {
                                        return false;
                                    }
                                    match res {
                                        Ok(r) if r.ok => {
                                            result_text =
                                                "已重新检查并把受管理网卡的 DNS 同步到本地转发"
                                                    .into();
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                        Ok(r) => {
                                            let why = r.error.unwrap_or_else(|| "原因不明".into());
                                            result_text = format!(
                                                "重新检查完成，但同步网卡 DNS 失败：{}",
                                                friendly_error(&why)
                                            );
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                        Err(e) => {
                                            result_text = format!(
                                                "重新检查完成，但同步网卡 DNS 失败：{}",
                                                friendly_error(&e)
                                            );
                                            self.log(&format!("{}：{}", reason, result_text));
                                        }
                                    }
                                } else {
                                    result_text =
                                        "已重新检查网络适配器，受管理网卡 DNS 正常".into();
                                    self.log(&format!("{}：{}", reason, result_text));
                                }
                            }
                        }
                    }
                } else {
                    // 系统级 DoH（直连模式）保持原有逻辑。
                    let needs_apply = provider_id
                        .as_deref()
                        .and_then(get_provider)
                        .map(|p| managed_adapters_need_provider_apply(live, p))
                        .unwrap_or(false);
                    if needs_apply {
                        let res = {
                            let Some(_wg) = self.write_guard(epoch) else {
                                return false;
                            };
                            if let Some(p) = provider_id.as_deref().and_then(get_provider) {
                                self.backend.apply_provider(p, true)
                            } else {
                                Ok(ApplyResult {
                                    ok: true,
                                    ..Default::default()
                                })
                            }
                        };
                        if self.superseded(epoch) {
                            return false;
                        }
                        match res {
                            Ok(r) if r.ok => {
                                result_text = format!(
                                    "已重新检查并把受管理网卡的 DNS 同步到 {}",
                                    provider_id
                                        .as_deref()
                                        .and_then(get_provider)
                                        .map(|p| p.name)
                                        .unwrap_or("当前服务商")
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                            Ok(r) => {
                                let why = r.error.unwrap_or_else(|| "原因不明".into());
                                result_text = format!(
                                    "重新检查完成，但同步网卡 DNS 失败：{}",
                                    friendly_error(&why)
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                            Err(e) => {
                                result_text = format!(
                                    "重新检查完成，但同步网卡 DNS 失败：{}",
                                    friendly_error(&e)
                                );
                                self.log(&format!("{}：{}", reason, result_text));
                            }
                        }
                    } else {
                        result_text = "已重新检查网络适配器，受管理网卡 DNS 正常".into();
                        self.log(&format!("{}：{}", reason, result_text));
                    }
                }
            }
        } else if auto_apply {
            // 未启用托管：只刷新状态、重新评估警告，不改系统配置。
            result_text = "已重新检查网络适配器（当前未启用 DNS Shield 托管）".into();
        } else {
            result_text = "已完成启动/重启后的网络适配器检查".into();
        }

        if self.superseded(epoch) {
            return false;
        }
        let _ = self.refresh_locked(true);
        self.update_network_monitor_state(Some(reason), &result_text);
        self.notify();
        true
    }
}
