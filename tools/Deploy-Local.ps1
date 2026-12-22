# Run from a verified Windows source tree, after closing the installed copy normally.
[CmdletBinding()]
param([string]$InstallDir = 'C:\Personal\DNS Shield')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dest = (Resolve-Path -LiteralPath $InstallDir).Path
$target = Join-Path $dest 'DNSShield.exe'
if (!(Test-Path -LiteralPath $target -PathType Leaf)) {throw 'Expected an existing installation.'}
$manifest = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw -Encoding UTF8
$version = [regex]::Match($manifest, '(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"').Groups[1].Value
if (!$version) {throw 'Missing release version.'}
$stage = Join-Path $root 'target'
function Assert-ShieldStopped {
    if (Get-Process -Name DNSShield -ErrorAction SilentlyContinue) {throw 'Exit DNS Shield normally from the tray, then retry.'}
    $servers = @(Get-DnsClientServerAddress -ErrorAction Stop)
    if (!$servers.Count) {throw 'DNS settings unavailable.'}
    foreach ($adapter in $servers) {
        if ($adapter.ServerAddresses -contains '127.0.0.1' -or $adapter.ServerAddresses -contains '::1') {
            throw "Loopback DNS remains on $($adapter.InterfaceAlias). Check before deployment."
        }
    }
}
Push-Location $root
try {
    & cargo test --locked --target-dir $stage
    if ($LASTEXITCODE -ne 0) {throw 'Tests failed.'}
    & cargo build --release --locked --target-dir $stage
    if ($LASTEXITCODE -ne 0) {throw 'Build failed.'}
} finally {Pop-Location}
$source = Join-Path $stage 'release'
$names = @('DNSShield.exe','WebView2Loader.dll')
foreach ($name in $names) {
    foreach ($dir in @($source,$dest)) {
        if ((Get-Item -LiteralPath (Join-Path $dir $name)).Length -le 0) {throw "Missing or empty $name"}
    }
}
Assert-ShieldStopped
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
$shell = New-Object -ComObject WScript.Shell
$links = @(Get-ChildItem -LiteralPath $desktop -Filter '*.lnk' -File | Where-Object {
    $shell.CreateShortcut($_.FullName).TargetPath -eq $target
})
if ($links.Count -gt 1) {throw 'Multiple launchers detected. Check their arguments before proceeding.'}
if ($links.Count -and $shell.CreateShortcut($links[0].FullName).Arguments -match '--data-dir') {throw 'Check custom configuration path before deployment.'}
$new = Join-Path $desktop "DNS Shield v$version.lnk"
if ((Test-Path -LiteralPath $new) -and (!$links.Count -or $links[0].FullName -ne $new)) {throw 'Shortcut name in use.'}
$backup = Join-Path $dest ('Backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $backup | Out-Null
foreach ($name in $names) {
    $original = Join-Path $dest $name
    Copy-Item -LiteralPath $original -Destination $backup
    if ((Get-FileHash -LiteralPath $original).Hash -ne (Get-FileHash -LiteralPath (Join-Path $backup $name)).Hash) {throw 'Backup verification failed.'}
}
if ($links.Count) {Copy-Item -LiteralPath $links[0].FullName -Destination $backup}
$data = if ($env:DNSSHIELD_DATA_DIR) {$env:DNSSHIELD_DATA_DIR} else {Join-Path $env:APPDATA 'DnsShield'}
if (Test-Path -LiteralPath $data -PathType Container) {
    $config = Join-Path $backup 'config'
    New-Item -ItemType Directory -Path $config | Out-Null
    Get-ChildItem -LiteralPath $data -File -Filter '*.json' | Where-Object Name -ne 'runtime.json' | Copy-Item -Destination $config
}
$created = $false
Assert-ShieldStopped
try {
    foreach ($name in $names) {
        $from = Join-Path $source $name
        $to = Join-Path $dest $name
        Copy-Item -LiteralPath $from -Destination $to -Force
        if ((Get-FileHash -LiteralPath $from).Hash -ne (Get-FileHash -LiteralPath $to).Hash) {throw "Verification failed for $name"}
    }
    if ($links.Count) {
        if ($links[0].FullName -ne $new) {
            Copy-Item -LiteralPath $links[0].FullName -Destination $new
            $created = $true
        }
    } else {
        $shortcut = $shell.CreateShortcut($new)
        $shortcut.TargetPath = $target
        $shortcut.WorkingDirectory = $dest
        $shortcut.IconLocation = "$target,0"
        $shortcut.Save()
        $created = $true
    }
    if ($shell.CreateShortcut($new).TargetPath -ne $target) {throw 'Shortcut verification failed.'}
    if ($links.Count -and $created) {Remove-Item -LiteralPath $links[0].FullName}
} catch {
    foreach ($name in $names) {Copy-Item -LiteralPath (Join-Path $backup $name) -Destination $dest -Force}
    if ($created) {Remove-Item -LiteralPath $new -ErrorAction SilentlyContinue}
    throw
}
Write-Output "Installed $target ($version). Shortcut $new. Backup $backup."
