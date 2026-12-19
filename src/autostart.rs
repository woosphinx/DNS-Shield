//! 开机启动：通过 Windows 任务计划程序创建一个“登录时运行、最高权限”的任务。
//!
//! 为什么不用注册表 Run 键：DNS Shield 需要管理员权限才能改系统 DNS，而 Run 键启动的
//! 是普通权限进程，每次开机都会弹一次 UAC 确认。计划任务用最高权限运行，登录后直接
//! 在托盘里静默启动，不会弹窗。Windows 10 和所有版本的 Windows 11 都支持这种方式。

use crate::system_backend::run_powershell_with_env;
use serde_json::{json, Value};

pub const TASK_NAME: &str = "DNSShield";

const STATUS_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$name = $env:DNSHIELD_TASK_NAME
$task = $false
$taskExe = ''
$taskArgs = ''
$taskState = ''
$t = Get-ScheduledTask -TaskName $name | Select-Object -First 1
if ($t) {
  $task = $true
  $taskState = [string]$t.State
  $a = $t.Actions | Select-Object -First 1
  if ($a) {
    $taskExe = [string]$a.Execute
    $taskArgs = [string]$a.Arguments
  }
}
$run = $false
$runValue = ''
$rp = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $name -ErrorAction SilentlyContinue
if ($rp -and $rp.$name) {
  $run = $true
  $runValue = [string]$rp.$name
}
[pscustomobject]@{
  task = $task
  task_exe = $taskExe
  task_args = $taskArgs
  task_state = $taskState
  run = $run
  run_value = $runValue
} | ConvertTo-Json -Compress
"#;

const ENABLE_SCRIPT: &str = r#"
$name = $env:DNSHIELD_TASK_NAME
$exe = $env:DNSHIELD_AUTOSTART_EXE
try {
  $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $action = New-ScheduledTaskAction -Execute $exe -Argument '--autostart'
  $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
  $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
  Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
  Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $name -ErrorAction SilentlyContinue
  [pscustomobject]@{ ok = $true; error = '' } | ConvertTo-Json -Compress
} catch {
  $m = [string]$_.Exception.Message
  $m = $m.Replace('"', "'").Replace("`r", ' ').Replace("`n", ' ')
  [pscustomobject]@{ ok = $false; error = $m } | ConvertTo-Json -Compress
}
"#;

const DISABLE_SCRIPT: &str = r#"
$name = $env:DNSHIELD_TASK_NAME
try {
  $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
  if ($t) { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop | Out-Null }
  Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $name -ErrorAction SilentlyContinue
  [pscustomobject]@{ ok = $true; error = '' } | ConvertTo-Json -Compress
} catch {
  $m = [string]$_.Exception.Message
  $m = $m.Replace('"', "'").Replace("`r", ' ').Replace("`n", ' ')
  [pscustomobject]@{ ok = $false; error = $m } | ConvertTo-Json -Compress
}
"#;

fn normalize_path(s: &str) -> String {
    s.trim().trim_matches('"').replace('/', "\\").to_lowercase()
}

fn current_exe_string() -> String {
    let exe = std::env::current_exe().unwrap_or_default();
    let exe = exe.canonicalize().unwrap_or(exe);
    exe.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string()
}

fn friendly_error(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("access is denied") || raw.contains("拒绝访问") {
        "没有权限设置开机启动，请用管理员身份运行 DNS Shield 再试".to_string()
    } else if lower.contains("cannot find the file") || lower.contains("找不到") {
        "系统里找不到任务计划程序（schtasks / ScheduledTasks），这个 Windows 可能被精简过"
            .to_string()
    } else if raw.trim().is_empty() {
        "Windows 没有说明原因".to_string()
    } else {
        raw.trim().to_string()
    }
}

fn parse_result(out: &str) -> Result<Value, String> {
    let line = out
        .lines()
        .rev()
        .map(|l| l.trim())
        .find(|l| l.starts_with('{'))
        .unwrap_or("");
    serde_json::from_str::<Value>(line).map_err(|e| format!("系统返回的内容看不懂：{}", e))
}

fn run_script(script: &str, extra_envs: &[(&str, String)]) -> Result<String, String> {
    let mut envs: Vec<(&str, String)> = vec![("DNSHIELD_TASK_NAME", TASK_NAME.to_string())];
    envs.extend(extra_envs.iter().cloned());
    run_powershell_with_env(script, &envs, 15.0)
}

/// 后台查询还没回来时给前端的占位状态，避免读取主状态时被 PowerShell 探测卡住。
pub fn loading_state() -> Value {
    json!({
        "supported": cfg!(windows),
        "enabled": false,
        "provider": Value::Null,
        "task_name": TASK_NAME,
        "task_args": "",
        "exe": current_exe_string(),
        "exe_matches": true,
        "detail": "正在检查开机启动状态…",
        "error": Value::Null,
    })
}

/// 读取当前的开机启动状态。非 Windows 或探测失败时返回 supported=false / enabled=false，
/// 不会让调用方出错。
pub fn status() -> Value {
    let exe = current_exe_string();
    if !cfg!(windows) {
        return json!({
            "supported": false,
            "enabled": false,
            "provider": Value::Null,
            "task_name": TASK_NAME,
            "exe": exe,
            "exe_matches": false,
            "detail": "开机启动只支持 Windows",
            "error": Value::Null,
        });
    }
    match run_script(STATUS_SCRIPT, &[]).and_then(|out| parse_result(&out)) {
        Ok(v) => {
            let has_task = v.get("task").and_then(|x| x.as_bool()).unwrap_or(false);
            let run_key = v.get("run").and_then(|x| x.as_bool()).unwrap_or(false);
            let task_exe = v.get("task_exe").and_then(|x| x.as_str()).unwrap_or("");
            let task_args = v.get("task_args").and_then(|x| x.as_str()).unwrap_or("");
            let run_value = v.get("run_value").and_then(|x| x.as_str()).unwrap_or("");
            let task_state = v.get("task_state").and_then(|x| x.as_str()).unwrap_or("");
            let task_ok = has_task && normalize_path(task_exe) == normalize_path(&exe);
            let run_ok = run_key && normalize_path(run_value).contains(&normalize_path(&exe));
            let provider = if has_task {
                "task"
            } else if run_key {
                "run"
            } else {
                ""
            };
            let enabled = has_task || run_key;
            let exe_matches = if has_task {
                task_ok
            } else if run_key {
                run_ok
            } else {
                true
            };
            let detail = if !enabled {
                "关闭。打开后，每次登录 Windows 会在托盘自动启动 DNS Shield，不弹窗。"
            } else if !exe_matches {
                "已经设置过开机启动，但登记的程序路径和现在运行的不一样（可能挪过位置）。关掉再打开一次就能更新。"
            } else if task_state.eq_ignore_ascii_case("Disabled") {
                "开机启动任务被停用了，可以在 Windows 的任务计划程序里重新启用，或者关掉再打开一次。"
            } else {
                "已开启。登录 Windows 后自动在托盘启动，不弹窗；正在用本地 DNS 转发的话也会自己恢复。"
            };
            json!({
                "supported": true,
                "enabled": enabled,
                "provider": if provider.is_empty() { Value::Null } else { Value::String(provider.to_string()) },
                "task_name": TASK_NAME,
                "task_args": task_args,
                "exe": exe,
                "exe_matches": exe_matches,
                "detail": detail,
                "error": Value::Null,
            })
        }
        Err(e) => json!({
            "supported": false,
            "enabled": false,
            "provider": Value::Null,
            "task_name": TASK_NAME,
            "exe": exe,
            "exe_matches": false,
            "detail": "读不到开机启动状态",
            "error": friendly_error(&e),
        }),
    }
}

pub fn enable() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("开机启动只支持 Windows".into());
    }
    let exe = current_exe_string();
    if exe.is_empty() {
        return Err("读不到当前程序的位置，没法设置开机启动".into());
    }
    let out = run_script(ENABLE_SCRIPT, &[("DNSHIELD_AUTOSTART_EXE", exe)])?;
    let v = parse_result(&out)?;
    if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
        Ok(())
    } else {
        Err(friendly_error(
            v.get("error").and_then(|x| x.as_str()).unwrap_or(""),
        ))
    }
}

/// 开机启动任务如果还指向旧目录里的 DNSShield.exe（例如用户后来把程序挪到新目录），
/// 在管理员进程启动时自动把任务改指向当前程序，避免重启后拉起旧版本且单实例互斥导致新版本打不开窗口。
/// 返回 Ok(true) 表示已修复；任务不存在、已停用或路径一致时返回 Ok(false)。
pub fn repair_stale_task() -> Result<bool, String> {
    if !cfg!(windows) || !crate::system_backend::is_admin() {
        return Ok(false);
    }
    let exe = current_exe_string();
    if exe.is_empty() {
        return Ok(false);
    }
    let out = run_script(STATUS_SCRIPT, &[])?;
    let v = parse_result(&out)?;
    let has_task = v.get("task").and_then(|x| x.as_bool()).unwrap_or(false);
    let task_state = v.get("task_state").and_then(|x| x.as_str()).unwrap_or("");
    let task_exe = v.get("task_exe").and_then(|x| x.as_str()).unwrap_or("");
    let run_key = v.get("run").and_then(|x| x.as_bool()).unwrap_or(false);
    let run_value = v.get("run_value").and_then(|x| x.as_str()).unwrap_or("");
    if has_task {
        if task_state.eq_ignore_ascii_case("Disabled") {
            return Ok(false);
        }
        if normalize_path(task_exe) == normalize_path(&exe) {
            return Ok(false);
        }
        enable()?;
        return Ok(true);
    }
    if run_key && !normalize_path(run_value).contains(&normalize_path(&exe)) {
        enable()?;
        return Ok(true);
    }
    Ok(false)
}

pub fn disable() -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }
    let out = run_script(DISABLE_SCRIPT, &[])?;
    let v = parse_result(&out)?;
    if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) {
        Ok(())
    } else {
        Err(friendly_error(
            v.get("error").and_then(|x| x.as_str()).unwrap_or(""),
        ))
    }
}

/// 演示模式用的假状态：只记在内存里，不碰真实的计划任务。
pub fn simulated(enabled: bool) -> Value {
    json!({
        "supported": true,
        "enabled": enabled,
        "provider": if enabled { Value::String("simulated".to_string()) } else { Value::Null },
        "task_name": TASK_NAME,
        "exe": current_exe_string(),
        "exe_matches": true,
        "detail": if enabled {
            "演示模式：假装已经打开了开机启动，不会真的改系统"
        } else {
            "演示模式：假装还没打开开机启动，不会真的改系统"
        },
        "error": Value::Null,
    })
}
