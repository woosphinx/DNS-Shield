//! 内嵌 Windows PowerShell 脚本模板（快照 / 应用 / 本地 DNS 模式 / 恢复 / 重置为 DHCP）。
//! 通过 `__PAYLOAD__` 占位符注入 JSON 参数；脚本输出单行压缩 JSON。

/// 按网卡类型与用途分类，只有物理 Wi-Fi / 以太网允许自动修改 DNS；
/// Clash / Mihomo / WireGuard / OpenVPN / Tailscale / Hyper-V / WSL / VMware / 蓝牙等默认不改。
pub const ADAPTER_HELPERS: &str = r##"
function Get-DnsShieldAdapterClass {
  param($a)
  $name = [string]$a.Name
  $desc = [string]$a.InterfaceDescription
  $text = ($name + ' ' + $desc).ToLowerInvariant()
  $media = [string]$a.MediaType
  $phys = [string]$a.PhysicalMediaType
  $kind = 'virtual'; $role = 'unknown'; $manageable = $false
  if ($text -match 'loopback|teredo|isatap|ip-https|pseudo|wan miniport') {
    $kind = 'system'; $role = 'pseudo'
  } elseif ($text -match 'clash|mihomo|sing-box|singbox|wintun|wireguard|meta tunnel|utun|openvpn|ovpn|tap-windows|tap adapter|tailscale|zerotier|anyconnect|globalprotect|fortinet|fortissl|sangfor|easyconnect|pulse secure|softether|neorouter|radmin|\bvpn\b') {
    $kind = 'vpn'
    if ($text -match 'clash|mihomo|sing-box|singbox|wintun|meta tunnel|utun') { $role = 'tun' } else { $role = 'vpn' }
  } elseif ($text -match 'bluetooth' -or $phys -match 'bluetooth') {
    $kind = 'virtual'; $role = 'bluetooth'
  } elseif ($text -match 'hyper-v|vethernet|wsl|docker|vmware|vmnet|virtualbox|vbox|qemu|virbr') {
    if ($text -match 'wsl') { $role = 'wsl' } elseif ($text -match 'hyper-v|vethernet') { $role = 'hyperv' } else { $role = 'vm' }
    $kind = 'virtual'
  } elseif ([bool]$a.Virtual) {
    $kind = 'virtual'; $role = 'virtual'
  } elseif ($media -match '802\.11|wireless' -or $phys -match '802\.11|wireless' -or [int]$a.NdisPhysicalMedium -eq 9) {
    $kind = 'physical'; $role = 'wifi'; $manageable = $true
  } elseif ($media -match '802\.3|ethernet' -or $phys -match '802\.3|ethernet' -or [int]$a.NdisPhysicalMedium -eq 14) {
    $kind = 'physical'; $role = 'ethernet'; $manageable = $true
  }
  [pscustomobject]@{ Kind = $kind; Role = $role; Manageable = [bool]$manageable }
}
"##;

pub const SNAPSHOT_SCRIPT: &str = r##"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
__ADAPTER_HELPERS__
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Teredo|IP-HTTPS|Pseudo|WAN Miniport' } | ForEach-Object {
  $a = $_
  $cls = Get-DnsShieldAdapterClass $a
  $v4 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses })
  $v6 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 | ForEach-Object { $_.ServerAddresses })
  $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -ne '::1' } | ForEach-Object { $_.IPAddress })
  $gw = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' | ForEach-Object { $_.NextHop }) | Select-Object -First 1
  $routes6 = @(Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
  $gw6 = @($routes6 | ForEach-Object { $_.NextHop }) | Select-Object -First 1
  $hasV6Route = @($routes6).Count -gt 0
  $guid = [string]$a.InterfaceGuid
  $ns4 = ''; $dh4 = ''; $ns6 = ''; $dh6 = ''
  if ($guid) {
    $p4 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
    $ns4 = [string]((Get-ItemProperty -Path $p4 -Name NameServer -ErrorAction SilentlyContinue).NameServer)
    $dh4 = [string]((Get-ItemProperty -Path $p4 -Name DhcpNameServer -ErrorAction SilentlyContinue).DhcpNameServer)
    $p6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid"
    $ns6 = [string]((Get-ItemProperty -Path $p6 -Name NameServer -ErrorAction SilentlyContinue).NameServer)
    $dh6 = [string]((Get-ItemProperty -Path $p6 -Name DhcpNameServer -ErrorAction SilentlyContinue).DhcpNameServer)
  }
  $src4 = if ($ns4.Trim()) { 'static' } else { 'dhcp' }
  $src6 = if ($ns6.Trim()) { 'static' } else { 'dhcp' }
  $dhcp4 = @($dh4 -split '[,\s]+' | Where-Object { $_ })
  $dhcp6 = @($dh6 -split '[,\s]+' | Where-Object { $_ })
  [pscustomobject]@{ Index = [int]$a.ifIndex; Name = [string]$a.Name; Description = [string]$a.InterfaceDescription; Media = [string]$a.MediaType; Kind = [string]$cls.Kind; Role = [string]$cls.Role; Manageable = [bool]$cls.Manageable; Virtual = [bool]($cls.Kind -ne 'physical'); IPv4 = @($v4); IPv6 = @($v6); IPs = @($ips); Gateway = [string]$gw; GatewayV6 = [string]$gw6; HasV6Route = [bool]$hasV6Route; SourceV4 = $src4; SourceV6 = $src6; DhcpV4 = @($dhcp4); DhcpV6 = @($dhcp6) }
})
$doh = @(Get-DnsClientDohServerAddress | ForEach-Object { [pscustomobject]@{ ServerAddress = [string]$_.ServerAddress; DohTemplate = [string]$_.DohTemplate; AllowFallbackToUdp = [bool]$_.AllowFallbackToUdp; AutoUpgrade = [bool]$_.AutoUpgrade } })
$result = [pscustomobject]@{ Adapters = @($adapters); DohEntries = @($doh) }
[Console]::Out.Write((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
"##;

pub const APPLY_TEMPLATE: &str = r##"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
__ADAPTER_HELPERS__
$payload = ConvertFrom-Json @'
__PAYLOAD__
'@
$result = [ordered]@{ ok = $false; error = $null; adapters = @(); warnings = @(); doh_registered = @(); global_mode = $null }
$changed = New-Object System.Collections.ArrayList

function Restore-Family {
  param([int]$Index, [int]$Family, $Old, [bool]$Reset)
  $inst = Get-DnsClientServerAddress -InterfaceIndex $Index -AddressFamily $Family -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $inst) { return }
  if ((-not $Reset) -and @($Old).Count -gt 0) {
    Set-DnsClientServerAddress -InputObject $inst -ServerAddresses @($Old) -ErrorAction Stop | Out-Null
  } else {
    Set-DnsClientServerAddress -InputObject $inst -ResetServerAddresses -ErrorAction Stop | Out-Null
  }
}

function Undo-Changes {
  foreach ($c in $changed) {
    try { if ($c.HasV4) { Restore-Family -Index $c.Index -Family 2 -Old $c.OldV4 -Reset ($c.SourceV4 -ne 'static') } } catch { }
    try { if ($c.HasV6) { Restore-Family -Index $c.Index -Family 23 -Old $c.OldV6 -Reset ($c.SourceV6 -ne 'static') } } catch { }
  }
  try { & netsh dns set global doh=yes | Out-Null } catch { }
}

try {
  $allTargets = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Teredo|IP-HTTPS|Pseudo|WAN Miniport' })
  $targets = @()
  foreach ($a in $allTargets) {
    $cls = Get-DnsShieldAdapterClass $a
    if ([bool]$cls.Manageable) { $targets += $a }
  }
  $plan = @()
  foreach ($a in $targets) {
    $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -ne '::1' } | ForEach-Object { [string]$_.IPAddress })
    $hasV4 = @($ips | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^169\.254\.' }).Count -gt 0
    $hasV6 = @($ips | Where-Object { $_ -match ':' -and $_ -notmatch '^fe80:' }).Count -gt 0
    if ($hasV4 -or $hasV6) {
      $old4 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
      $old6 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
      $guid = [string]$a.InterfaceGuid
      $src4 = 'dhcp'; $src6 = 'dhcp'
      if ($guid) {
        $ns4 = [string]((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer)
        $ns6 = [string]((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer)
        if ($ns4.Trim()) { $src4 = 'static' }
        if ($ns6.Trim()) { $src6 = 'static' }
      }
      $plan += [pscustomobject]@{ Index = [int]$a.ifIndex; Name = [string]$a.Name; HasV4 = [bool]$hasV4; HasV6 = [bool]$hasV6; OldV4 = @($old4); OldV6 = @($old6); SourceV4 = $src4; SourceV6 = $src6 }
    }
  }
  if ($plan.Count -eq 0) { throw 'NO_MANAGEABLE_ADAPTER' }

  $allowFallback = -not [bool]$payload.strict
  foreach ($e in @($payload.doh)) {
    $addr = [string]$e.addr
    $tpl = [string]$e.template
    $existing = @(Get-DnsClientDohServerAddress -ServerAddress $addr -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
      Set-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate $tpl -AllowFallbackToUdp $allowFallback -AutoUpgrade $true -ErrorAction Stop | Out-Null
    } else {
      Add-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate $tpl -AllowFallbackToUdp $allowFallback -AutoUpgrade $true -ErrorAction Stop | Out-Null
    }
    $result.doh_registered += $addr
  }

  if ([bool]$payload.strict) {
    & netsh dns set global doh=auto | Out-Null
    if ($LASTEXITCODE -ne 0) {
      & netsh dns set global doh=yes | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'GLOBAL_DOH_FAILED' }
      $result.warnings += 'STRICT_MODE_UNSUPPORTED'
      $result.global_mode = 'enabled'
    } else {
      $result.global_mode = 'auto'
    }
  } else {
    & netsh dns set global doh=yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'GLOBAL_DOH_FAILED' }
    $result.global_mode = 'enabled'
  }

  $fatal = @()
  foreach ($t in $plan) {
    $entry = @{ index = $t.Index; name = $t.Name; v4 = $false; v6 = $false; error = $null }
    [void]$changed.Add($t)
    try {
      if ($t.HasV4) {
        $inst4 = Get-DnsClientServerAddress -InterfaceIndex $t.Index -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
        Set-DnsClientServerAddress -InputObject $inst4 -ServerAddresses @($payload.servers_v4) -ErrorAction Stop | Out-Null
        $entry.v4 = $true
      }
      if ($t.HasV6 -and @($payload.servers_v6).Count -gt 0) {
        $inst6 = Get-DnsClientServerAddress -InterfaceIndex $t.Index -AddressFamily IPv6 -ErrorAction Stop | Select-Object -First 1
        Set-DnsClientServerAddress -InputObject $inst6 -ServerAddresses @($payload.servers_v6) -ErrorAction Stop | Out-Null
        $entry.v6 = $true
      }
    } catch {
      $entry.error = [string]$_.Exception.Message
    }
    if ($t.HasV4 -and -not $entry.v4) { $fatal += ("{0}: {1}" -f $t.Name, $entry.error) }
    elseif (-not $t.HasV4 -and $t.HasV6 -and -not $entry.v6) { $fatal += ("{0}: {1}" -f $t.Name, $entry.error) }
    elseif ($t.HasV6 -and -not $entry.v6) { $result.warnings += ("{0} (IPv6): {1}" -f $t.Name, $entry.error) }
    $result.adapters += [pscustomobject]$entry
  }
  if ($fatal.Count -gt 0) { throw ('SET_DNS_FAILED: ' + ($fatal -join '; ')) }
  try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch { }
  $result.ok = $true
} catch {
  $result.error = [string]$_.Exception.Message
  Undo-Changes
  try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch { }
}
[Console]::Out.Write((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
"##;

pub const APPLY_LOCAL_TEMPLATE: &str = r##"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
__ADAPTER_HELPERS__
$payload = ConvertFrom-Json @'
__PAYLOAD__
'@
$result = [ordered]@{ ok = $false; error = $null; adapters = @(); warnings = @(); doh_registered = @(); global_mode = $null }
$changed = New-Object System.Collections.ArrayList

function Restore-Family {
  param([int]$Index, [int]$Family, $Old, [bool]$Reset)
  $inst = Get-DnsClientServerAddress -InterfaceIndex $Index -AddressFamily $Family -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $inst) { return }
  if ((-not $Reset) -and @($Old).Count -gt 0) {
    Set-DnsClientServerAddress -InputObject $inst -ServerAddresses @($Old) -ErrorAction Stop | Out-Null
  } else {
    Set-DnsClientServerAddress -InputObject $inst -ResetServerAddresses -ErrorAction Stop | Out-Null
  }
}

function Undo-Changes {
  foreach ($c in $changed) {
    try { if ($c.HasV4) { Restore-Family -Index $c.Index -Family 2 -Old $c.OldV4 -Reset ($c.SourceV4 -ne 'static') } } catch { }
    try { if ($c.HasV6) { Restore-Family -Index $c.Index -Family 23 -Old $c.OldV6 -Reset ($c.SourceV6 -ne 'static') } } catch { }
  }
}

try {
  $allTargets = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Teredo|IP-HTTPS|Pseudo|WAN Miniport' })
  $targets = @()
  foreach ($a in $allTargets) {
    $cls = Get-DnsShieldAdapterClass $a
    if ([bool]$cls.Manageable) { $targets += $a }
  }
  $plan = @()
  foreach ($a in $targets) {
    $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -ne '::1' } | ForEach-Object { [string]$_.IPAddress })
    $hasV4 = @($ips | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^169\.254\.' }).Count -gt 0
    $hasV6 = @($ips | Where-Object { $_ -match ':' -and $_ -notmatch '^fe80:' }).Count -gt 0
    if ($hasV4 -or $hasV6) {
      $old4 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
      $old6 = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
      $guid = [string]$a.InterfaceGuid
      $src4 = 'dhcp'; $src6 = 'dhcp'
      if ($guid) {
        $ns4 = [string]((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer)
        $ns6 = [string]((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer)
        if ($ns4.Trim()) { $src4 = 'static' }
        if ($ns6.Trim()) { $src6 = 'static' }
      }
      $plan += [pscustomobject]@{ Index = [int]$a.ifIndex; Name = [string]$a.Name; HasV4 = [bool]$hasV4; HasV6 = [bool]$hasV6; OldV4 = @($old4); OldV6 = @($old6); SourceV4 = $src4; SourceV6 = $src6 }
    }
  }
  if ($plan.Count -eq 0) { throw 'NO_MANAGEABLE_ADAPTER' }
  $wantV6 = @($payload.servers_v6).Count -gt 0
  $hasV6Targets = @($plan | Where-Object { $_.HasV6 }).Count -gt 0
  if ($hasV6Targets -and -not $wantV6) {
    $result.warnings += 'IPV6_LOCAL_DNS_NOT_CONFIGURED'
  }

  $fatal = @()
  foreach ($t in $plan) {
    $entry = @{ index = $t.Index; name = $t.Name; v4 = $false; v6 = $false; error = $null }
    [void]$changed.Add($t)
    try {
      if ($t.HasV4) {
        $inst4 = Get-DnsClientServerAddress -InterfaceIndex $t.Index -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
        Set-DnsClientServerAddress -InputObject $inst4 -ServerAddresses @($payload.servers_v4) -ErrorAction Stop | Out-Null
        $entry.v4 = $true
      }
      $setV6 = $t.HasV6 -and $wantV6
      if ($t.HasV6 -and -not $wantV6) {
        $inst6 = Get-DnsClientServerAddress -InterfaceIndex $t.Index -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object -First 1
        $cur6 = @()
        if ($inst6) { $cur6 = @($inst6.ServerAddresses) }
        if ($cur6 -contains '::1') {
          try {
            Set-DnsClientServerAddress -InputObject $inst6 -ResetServerAddresses -ErrorAction Stop | Out-Null
            $result.warnings += ("{0} (IPv6): IPv6 本地监听未就绪，已清除失效的 ::1 并恢复自动 DNS" -f $t.Name)
          } catch {
            $result.warnings += ("{0} (IPv6): IPv6 本地监听未就绪，且无法清除失效的 ::1: {1}" -f $t.Name, $_.Exception.Message)
          }
        }
      }
      if ($setV6) {
        $inst6 = Get-DnsClientServerAddress -InterfaceIndex $t.Index -AddressFamily IPv6 -ErrorAction Stop | Select-Object -First 1
        Set-DnsClientServerAddress -InputObject $inst6 -ServerAddresses @($payload.servers_v6) -ErrorAction Stop | Out-Null
        $entry.v6 = $true
      }
    } catch {
      $entry.error = [string]$_.Exception.Message
    }
    if ($t.HasV4 -and -not $entry.v4) { $fatal += ("{0}: {1}" -f $t.Name, $entry.error) }
    elseif (-not $t.HasV4 -and $t.HasV6 -and $wantV6 -and -not $entry.v6) { $fatal += ("{0}: {1}" -f $t.Name, $entry.error) }
    elseif ($t.HasV6 -and $wantV6 -and -not $entry.v6) { $result.warnings += ("{0} (IPv6): {1}" -f $t.Name, $entry.error) }
    $result.adapters += [pscustomobject]$entry
  }
  if ($fatal.Count -gt 0) { throw ('SET_DNS_FAILED: ' + ($fatal -join '; ')) }
  try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch { }
  # 异常退出、看门狗还原或升级重启后，旧进程可能已按快照删掉多网卡防漏策略；
  # 每次套用本地 DNS（包括启动后的自动恢复）都要重新写入 SMHNR，不能只依赖上一次“开启”时的结果。
  try {
    $smhnrKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    if (-not (Test-Path -Path $smhnrKey)) { New-Item -Path $smhnrKey -Force | Out-Null }
    New-ItemProperty -Path $smhnrKey -Name 'DisableSmartNameResolution' -Value 1 -PropertyType DWord -Force | Out-Null
  } catch {
    $result.warnings += ("多网卡防漏设置没写进去：{0}" -f $_.Exception.Message)
  }
  $result.ok = $true
} catch {
  $result.error = [string]$_.Exception.Message
  Undo-Changes
  try { Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null } catch { }
}
[Console]::Out.Write((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
"##;

const DOH_RESTORE_BLOCK: &str = r##"
  if ([bool]$payload.doh_snapshot_available) {
    $origDoh = @{}
    foreach ($o in @($payload.doh_entries)) {
      if ($null -eq $o) { continue }
      $srv = [string]$o.server
      if ($srv) { $origDoh[$srv] = $o }
    }
    $touched = @($payload.doh_touched | ForEach-Object { [string]$_ })
    $curDoh = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)
    $curMap = @{}
    foreach ($c in $curDoh) {
      $addr = [string]$c.ServerAddress
      if (-not $addr) { continue }
      $curMap[$addr] = $true
      if ($origDoh.ContainsKey($addr)) {
        $o = $origDoh[$addr]
        $tpl = [string]$o.template
        $fallback = [bool]$o.allow_fallback
        $auto = [bool]$o.auto_upgrade
        if (([string]$c.DohTemplate -ne $tpl) -or ([bool]$c.AllowFallbackToUdp -ne $fallback) -or ([bool]$c.AutoUpgrade -ne $auto)) {
          try {
            Set-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate $tpl -AllowFallbackToUdp $fallback -AutoUpgrade $auto -ErrorAction Stop | Out-Null
            $result.doh_restored += $addr
          } catch {
            $result.warnings += ("DoH 模板还原失败 {0}: {1}" -f $addr, $_.Exception.Message)
          }
        }
      } elseif ($touched -contains $addr) {
        try {
          Remove-DnsClientDohServerAddress -ServerAddress $addr -ErrorAction Stop | Out-Null
          $result.doh_removed += $addr
        } catch {
          $result.warnings += ("DoH 模板移除失败 {0}: {1}" -f $addr, $_.Exception.Message)
        }
      }
    }
    foreach ($srv in @($origDoh.Keys)) {
      if ($curMap.ContainsKey($srv)) { continue }
      $o = $origDoh[$srv]
      try {
        Add-DnsClientDohServerAddress -ServerAddress $srv -DohTemplate ([string]$o.template) -AllowFallbackToUdp ([bool]$o.allow_fallback) -AutoUpgrade ([bool]$o.auto_upgrade) -ErrorAction Stop | Out-Null
        $result.doh_restored += $srv
      } catch {
        $result.warnings += ("DoH 模板还原失败 {0}: {1}" -f $srv, $_.Exception.Message)
      }
    }
  }
"##;

pub fn restore_template() -> String {
    format!(
        r##"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
{helper}
$payload = ConvertFrom-Json @'
__PAYLOAD__
'@
$result = [ordered]@{{ ok = $false; error = $null; adapters = @(); warnings = @(); doh_restored = @(); doh_removed = @() }}

function Get-LegacyReset {{
  param([int]$Index, [int]$Family, $Old)
  # 旧快照未记录来源：旧地址与 DHCP 下发地址一致按自动获取还原，否则按静态写回
  $adapter = Get-NetAdapter -InterfaceIndex $Index -ErrorAction SilentlyContinue
  if ($null -eq $adapter) {{ return $false }}
  $guid = [string]$adapter.InterfaceGuid
  if (-not $guid) {{ return (@($Old).Count -eq 0) }}
  $path = if ($Family -eq 23) {{ "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" }} else {{ "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" }}
  $dh = [string]((Get-ItemProperty -Path $path -Name DhcpNameServer -ErrorAction SilentlyContinue).DhcpNameServer)
  $dhcpList = @($dh -split '[,\s]+' | Where-Object {{ $_ }})
  $oldList = @($Old | ForEach-Object {{ [string]$_ }} | Where-Object {{ $_ }})
  if ($oldList.Count -eq 0) {{ return $true }}
  if ($dhcpList.Count -eq 0) {{ return $false }}
  $a = @($oldList | Sort-Object) -join ','
  $b = @($dhcpList | Sort-Object) -join ','
  return ($a -eq $b)
}}

function Set-FamilyTo {{
  param([int]$Index, [int]$Family, $Old, [string]$Source)
  $inst = Get-DnsClientServerAddress -InterfaceIndex $Index -AddressFamily $Family -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $inst) {{ return }}
  $reset = $false
  if ($Source -eq 'static') {{ $reset = $false }}
  elseif ($Source -eq 'dhcp') {{ $reset = $true }}
  else {{ $reset = Get-LegacyReset -Index $Index -Family $Family -Old $Old }}
  if ((-not $reset) -and @($Old).Count -gt 0) {{
    Set-DnsClientServerAddress -InputObject $inst -ServerAddresses @($Old) -ErrorAction Stop | Out-Null
  }} else {{
    Set-DnsClientServerAddress -InputObject $inst -ResetServerAddresses -ErrorAction Stop | Out-Null
  }}
}}

try {{
  $snapMap = @{{}}
  foreach ($s in @($payload.snapshot_adapters)) {{ $snapMap[[int]$s.index] = $s }}
  $managed = @($payload.managed_servers)
  $snapErrors = 0
  foreach ($s in @($payload.snapshot_adapters)) {{
    $idx = [int]$s.index
    $adapter = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue
    if ($null -eq $adapter) {{ $result.warnings += ("adapter {{0}} no longer exists" -f $idx); continue }}
    $cls = Get-DnsShieldAdapterClass $adapter
    if (-not [bool]$cls.Manageable) {{
      $result.warnings += ("已跳过未受管理网卡 {{0}}（{{1}}）：不会修改它的 DNS" -f $adapter.Name, $cls.Role)
      continue
    }}
    $entry = @{{ index = $idx; name = [string]$adapter.Name; action = 'restored'; error = $null }}
    try {{
      Set-FamilyTo -Index $idx -Family 2 -Old $s.old_v4 -Source ([string]$s.source_v4)
      Set-FamilyTo -Index $idx -Family 23 -Old $s.old_v6 -Source ([string]$s.source_v6)
    }} catch {{
      $entry.error = [string]$_.Exception.Message
      $entry.action = 'failed'
      $result.warnings += ("{{0}}: {{1}}" -f $adapter.Name, $entry.error)
      if ($adapter.Status -eq 'Up') {{ $snapErrors++ }}
    }}
    $result.adapters += [pscustomobject]$entry
  }}
  $targets = @(Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Teredo|IP-HTTPS|Pseudo|WAN Miniport' }})
  foreach ($a in $targets) {{
    $idx = [int]$a.ifIndex
    if ($snapMap.ContainsKey($idx)) {{ continue }}
    $cls = Get-DnsShieldAdapterClass $a
    if (-not [bool]$cls.Manageable) {{ continue }}
    $v4 = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ServerAddresses }})
    $v6 = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ServerAddresses }})
    $touched = (@($v4 | Where-Object {{ $managed -contains $_ }}).Count -gt 0) -or (@($v6 | Where-Object {{ $managed -contains $_ }}).Count -gt 0)
    if (-not $touched) {{ continue }}
    $entry = @{{ index = $idx; name = [string]$a.Name; action = 'reset'; error = $null }}
    try {{
      Set-FamilyTo -Index $idx -Family 2 -Old @() -Source 'dhcp'
      Set-FamilyTo -Index $idx -Family 23 -Old @() -Source 'dhcp'
    }} catch {{
      $entry.error = [string]$_.Exception.Message
      $entry.action = 'failed'
      $result.warnings += ("{{0}}: {{1}}" -f $a.Name, $entry.error)
    }}
    $result.adapters += [pscustomobject]$entry
  }}
  if ($snapErrors -gt 0) {{ throw 'RESTORE_FAILED' }}
{doh_block}
  $mode = [string]$payload.global_mode
  if ($mode -eq 'auto') {{ & netsh dns set global doh=auto | Out-Null }}
  elseif ($mode -eq 'disabled') {{ & netsh dns set global doh=no | Out-Null }}
  else {{ & netsh dns set global doh=yes | Out-Null }}
  if ($LASTEXITCODE -ne 0) {{ throw 'GLOBAL_DOH_RESTORE_FAILED' }}
  try {{ Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null }} catch {{ }}
  $result.ok = $true
}} catch {{
  $result.error = [string]$_.Exception.Message
}}
[Console]::Out.Write((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
"##,
        helper = ADAPTER_HELPERS,
        doh_block = DOH_RESTORE_BLOCK
    )
}

pub fn reset_template() -> String {
    format!(
        r##"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
{helper}
$payload = ConvertFrom-Json @'
__PAYLOAD__
'@
$result = [ordered]@{{ ok = $false; error = $null; adapters = @(); warnings = @(); doh_restored = @(); doh_removed = @(); global_mode = $null }}
try {{
  $targets = @(Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Teredo|IP-HTTPS|Pseudo|WAN Miniport' }})
  $fatal = @()
  foreach ($a in $targets) {{
    $idx = [int]$a.ifIndex
    $cls = Get-DnsShieldAdapterClass $a
    if (-not [bool]$cls.Manageable) {{
      $result.warnings += ("已跳过未受管理的虚拟/VPN 网卡 {{0}}（{{1}}），未修改它的 DNS" -f $a.Name, $cls.Role)
      continue
    }}
    $entry = @{{ index = $idx; name = [string]$a.Name; action = 'reset'; error = $null }}
    try {{
      foreach ($fam in @(2, 23)) {{
        $inst = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily $fam -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $inst) {{ Set-DnsClientServerAddress -InputObject $inst -ResetServerAddresses -ErrorAction Stop | Out-Null }}
      }}
    }} catch {{
      $entry.error = [string]$_.Exception.Message
      $entry.action = 'failed'
      $result.warnings += ("{{0}}: {{1}}" -f $a.Name, $entry.error)
      $fatal += $a.Name
    }}
    $result.adapters += [pscustomobject]$entry
  }}
  if ([bool]$payload.doh_snapshot_available) {{
    $origDoh = @{{}}
    foreach ($o in @($payload.doh_entries)) {{
      if ($null -eq $o) {{ continue }}
      $srv = [string]$o.server
      if ($srv) {{ $origDoh[$srv] = $o }}
    }}
    $touched = @($payload.doh_touched | ForEach-Object {{ [string]$_ }})
    $curDoh = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)
    $curMap = @{{}}
    foreach ($c in $curDoh) {{
      $addr = [string]$c.ServerAddress
      if (-not $addr) {{ continue }}
      $curMap[$addr] = $true
      if ($origDoh.ContainsKey($addr)) {{
        $o = $origDoh[$addr]
        $tpl = [string]$o.template
        $fallback = [bool]$o.allow_fallback
        $auto = [bool]$o.auto_upgrade
        if (([string]$c.DohTemplate -ne $tpl) -or ([bool]$c.AllowFallbackToUdp -ne $fallback) -or ([bool]$c.AutoUpgrade -ne $auto)) {{
          try {{
            Set-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate $tpl -AllowFallbackToUdp $fallback -AutoUpgrade $auto -ErrorAction Stop | Out-Null
            $result.doh_restored += $addr
          }} catch {{
            $result.warnings += ("DoH 模板还原失败 {{0}}: {{1}}" -f $addr, $_.Exception.Message)
          }}
        }}
      }} elseif ($touched -contains $addr) {{
        try {{
          Remove-DnsClientDohServerAddress -ServerAddress $addr -ErrorAction Stop | Out-Null
          $result.doh_removed += $addr
        }} catch {{
          $result.warnings += ("DoH 模板移除失败 {{0}}: {{1}}" -f $addr, $_.Exception.Message)
        }}
      }}
    }}
    foreach ($srv in @($origDoh.Keys)) {{
      if ($curMap.ContainsKey($srv)) {{ continue }}
      $o = $origDoh[$srv]
      try {{
        Add-DnsClientDohServerAddress -ServerAddress $srv -DohTemplate ([string]$o.template) -AllowFallbackToUdp ([bool]$o.allow_fallback) -AutoUpgrade ([bool]$o.auto_upgrade) -ErrorAction Stop | Out-Null
        $result.doh_restored += $srv
      }} catch {{
        $result.warnings += ("DoH 模板还原失败 {{0}}: {{1}}" -f $srv, $_.Exception.Message)
      }}
    }}
  }} else {{
    $sig = @{{}}
    foreach ($s in @($payload.signature)) {{
      if ($null -ne $s) {{ $sig[[string]$s.addr] = $s }}
    }}
    $curDoh = @(Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)
    foreach ($c in $curDoh) {{
      $addr = [string]$c.ServerAddress
      if (-not $addr) {{ continue }}
      if (-not $sig.ContainsKey($addr)) {{ continue }}
      $s = $sig[$addr]
      if ([bool]$s.builtin) {{
        try {{
          Set-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate ([string]$s.template) -AllowFallbackToUdp $false -AutoUpgrade $false -ErrorAction Stop | Out-Null
          $result.doh_restored += $addr
        }} catch {{
          $result.warnings += ("DoH 模板还原失败 {{0}}: {{1}}" -f $addr, $_.Exception.Message)
        }}
      }} else {{
        try {{
          Remove-DnsClientDohServerAddress -ServerAddress $addr -ErrorAction Stop | Out-Null
          $result.doh_removed += $addr
        }} catch {{
          $result.warnings += ("DoH 模板移除失败 {{0}}: {{1}}" -f $addr, $_.Exception.Message)
        }}
      }}
    }}
  }}
  & netsh dns delete global doh | Out-Null
  $result.global_mode = 'default'
  try {{ Clear-DnsClientCache -ErrorAction SilentlyContinue | Out-Null }} catch {{ }}
  if ($fatal.Count -gt 0) {{ throw ('RESET_DNS_FAILED: ' + ($fatal -join '; ')) }}
  $result.ok = $true
}} catch {{
  $result.error = [string]$_.Exception.Message
}}
[Console]::Out.Write((ConvertTo-Json -InputObject $result -Depth 6 -Compress))
"##,
        helper = ADAPTER_HELPERS
    )
}
