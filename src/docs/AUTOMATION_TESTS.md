# DNS Shield 自动化测试矩阵

测试代码位于 `src/automation_tests.rs`，覆盖 15 个指定安全场景。每个场景分别记录并断言四个维度，不能用其中一个维度通过替代其他维度：

- **功能**：组件/流程按设计工作。
- **DNS 配置**：系统或策略配置处于什么状态（正常 / 异常 / 未验证 / 不适用）。
- **DNS 实际链路**：请求是否真正经过预期上游并得到结果。
- **代理出口**：流量是否被确认经过预期代理 / TUN。

结果取值：`正常`、`异常`、`阻断`、`未验证`、`不适用`。`异常` 或 `阻断` 不是测试失败，而是场景预期要检出或阻断的状态；测试只有在四个观察值都等于该场景预期元组时才通过。

## 运行

```powershell
cargo test --offline automation_tests -- --nocapture --test-threads=1
```

查看完整测试报告：`cargo test --offline`。

## 场景与四维结果

| # | 场景 | 功能 | DNS 配置 | DNS 实际链路 | 代理出口 |
|---|------|------|----------|--------------|----------|
| 1 | 正常 IPv4 DNS 查询 | 正常 | 正常 | 正常 | 不适用 |
| 2 | 正常 IPv6 DNS 查询 | 正常 | 正常 | 正常 | 不适用 |
| 3 | 未知境外域名遵循所选隐私策略 | 正常 | 正常 | 正常 | 不适用 |
| 4 | 国外 DoH 上游失效返回 SERVFAIL | 正常 | 正常 | 阻断 | 不适用 |
| 5 | HTTP/SOCKS5 代理断开不静默直连 | 正常 | 正常 | 不适用 | 阻断 |
| 6 | Clash TUN 关闭标记代理路径失效 | 正常 | 不适用 | 未验证 | 阻断 |
| 7 | IPv6 监听失败不配置无效 `::1` DNS | 正常 | 正常 | 阻断 | 不适用 |
| 8 | 新增网卡重新扫描和检查 | 正常 | 异常（已检出） | 未验证 | 不适用 |
| 9 | VPN 连接重新检测 DNS 路径 | 正常 | 异常（未受管 VPN 网卡告警） | 未验证 | 正常 |
| 10 | 系统休眠恢复重新验证保护状态 | 正常 | 异常（DNS 被重连改回） | 未验证 | 不适用 |
| 11 | DNS Shield 异常退出恢复检查 | 正常 | 正常 | 未验证 | 不适用 |
| 12 | IPv4 UDP 53 不得意外直连 | 正常 | 正常 | 阻断 | 阻断 |
| 13 | IPv4 TCP 53 不得意外直连 | 正常 | 正常 | 阻断 | 阻断 |
| 14 | IPv6 UDP 53 不得意外直连 | 正常 | 正常 | 阻断 | 阻断 |
| 15 | IPv6 TCP 53 不得意外直连 | 正常 | 正常 | 阻断 | 阻断 |

## 各场景验证要点

1. **正常 IPv4 查询**：`www.google.com` A 查询命中明确国外规则，只调用国外上游，应答 A 记录解析正确。
2. **正常 IPv6 查询**：`www.google.com` AAAA 查询命中明确国外规则，只调用国外上游，应答 AAAA 记录解析正确。
3. **未知境外域名策略**：IPv4/IPv6 分别验证隐私优先、国外优先、国内优先的目标上游调用顺序；隐私优先即使国内上游可用也绝不调用国内，国外失败直接失败关闭；已有明确国内/国外规则保持不变。
4. **国外 DoH 失效**：隐私优先下国外上游超时、国内上游可用时仍不回退国内，最终映射为 RCODE=2 SERVFAIL。
5. **代理断开**：HTTP 与 SOCKS5 各用关闭的代理端口，`connect_via_proxy` 均失败；同时启动本地靶标 TCP 监听计数，确认靶标连接数为 0。
6. **Clash TUN 关闭**：TUN 断开或流量未经过 TUN 时，即使 DoH 探测成功，最终状态仍为 `failed`、`verified=false`、`代理路径未验证`；只有 TUN 活跃且路由经过 TUN 时才验证成功。
7. **IPv6 监听失败**：仅 UDP 或仅 TCP 成功都不算 ready，并清理半残监听；系统运行时 `v6_synced=false`、`leak_protected=false` 且告警说明没有配置 `::1`；同时检查 PowerShell 应用脚本存在 `wantV6` 守卫、`IPV6_LOCAL_DNS_NOT_CONFIGURED` 告警及清理失效 `::1` 的分支。
8. **新增网卡**：前后快照差异识别"新增以太网卡"，新网卡写入原始 DNS 快照，检测到新网卡 DNS 未指向本地转发并触发重新应用判断。
9. **VPN 连接**：前后快照识别"VPN/代理网卡 Mihomo 已连接或上线"；运行时对未受管 VPN 网卡发出告警且不自动改其 DNS；模拟 TUN 活跃且路由经过 TUN 时透明出口验证通过。
10. **休眠恢复**：轮询时钟间隔判定覆盖正常间隔、墙上时钟大跳变、单调时钟大跳变三种情况；恢复后网卡 DNS 被改回自动获取时，重新计算状态立即变为 `leak_protected=false`、`protection_status=failed` 并告警。
11. **异常退出恢复**：看门狗决策区分正常退出（不动）、原生 DoH 崩溃（不回退明文）、本地转发崩溃（恢复快照）；用临时目录与假后端验证恢复快照调用、SMHNR 写回、状态清理、`crash_recovery.json` 提示读取后删除，全程不触碰真实系统 DNS。
12. **IPv4 UDP 53**：临时端口启动真实 IPv4 UDP 监听，经配置的本地代理发出查询；代理立即断开时返回 RCODE=2，确认实际尝试过代理连接且未直连成功。
13. **IPv4 TCP 53**：同上，通过真实 IPv4 TCP 长度前缀 DNS 报文验证。
14. **IPv6 UDP 53**：同上，通过真实 `[::1]` UDP 监听验证。
15. **IPv6 TCP 53**：同上，通过真实 `[::1]` TCP 监听验证。

## 本轮测试发现并修复的问题

本地转发模式下 `compute_runtime` 计算 `leak_protected` 时原先只检查加密、SMHNR 防漏和 IPv6 同步，没有检查受管网卡 IPv4 DNS 是否仍指向 `127.0.0.1`。当休眠恢复或新增网卡把 DNS 改回自动获取/外部 DNS 时，界面仍可能显示"已保护"。

已修复：增加 `v4_synced` 条件，受管网卡只要有一张 IPv4 DNS 未指向 `127.0.0.1`，`leak_protected` 即为 `false`、`protection_status` 变为 `failed`，并在告警中说明具体网卡和当前 DNS。

## 最终 Fail-Safe（网络通畅第一优先级）

- **一键最高优先级恢复**：`reset_auto()` 不再尝试排队获取 `op_lock`，而是递增紧急恢复 epoch、拒绝新普通操作、立刻发送本地 DNS 停止信号，并在独立系统写锁保护下第一时间调用自动获取脚本。旧操作持有旧 epoch，之后不能再写系统 DNS 或提交状态。
- **不等待卡住的查询**：本地 DNS 的 UDP 监听线程同步退出（约 120ms 内释放端口），工作线程只持弱引用套接字；停止时只发信号并分离工作线程，不再被排队/卡住的 DoH 请求拖住界面与恢复操作。
- **阿里 DoH 应急兜底**：本地转发模式原上游明确失败后，自动尝试一次加密直连的阿里 DoH（`alidns`），仍失败才返回 SERVFAIL；绝不回退明文 DNS。界面通过 `emergency_upstream_active` / `last_route` / 告警明确提示正在使用应急上游，不静默切换。
- **自动化测试覆盖**：
  - `localdns::tests::emergency_fallback_only_on_primary_failure_and_never_plaintext`
  - `localdns::tests::stop_signals_listeners_and_returns_without_waiting_for_workers`
  - `core::network_monitor_tests::emergency_reset_preempts_op_lock_and_cancels_old_operation`

> 注：第 4 项及第 12–15 项自动化测试使用测试入口 `LocalDnsService::start_for_test`（显式关闭阿里应急兜底），用于隔离验证“严格原上游失败必须阻断”；生产启动入口默认开启阿里 DoH 加密应急兜底。