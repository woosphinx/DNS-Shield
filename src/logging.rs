//! 极简文件日志：写入 `%LOCALAPPDATA%\DNSShield\logs\dnsshield.log`，超过 512KB 自动轮转（保留 2 个备份）。
#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use time::OffsetDateTime;

struct LoggerState {
    path: PathBuf,
    file: Option<File>,
}

static LOGGER: OnceLock<parking_lot::Mutex<LoggerState>> = OnceLock::new();
static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 同时把日志输出到标准错误（等价于命令行 --verbose）。
pub fn set_verbose(v: bool) {
    VERBOSE.store(v, std::sync::atomic::Ordering::Relaxed);
}

const MAX_BYTES: u64 = 512 * 1024;
const BACKUPS: usize = 2;

pub fn init(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = OpenOptions::new().create(true).append(true).open(path).ok();
    let _ = LOGGER.set(parking_lot::Mutex::new(LoggerState {
        path: path.to_path_buf(),
        file,
    }));
}

fn rotate_if_needed(state: &mut LoggerState) {
    let size = std::fs::metadata(&state.path).map(|m| m.len()).unwrap_or(0);
    if size < MAX_BYTES {
        return;
    }
    state.file = None;
    let path = state.path.clone();
    // dnsshield.log.2 删除，.1 -> .2，当前 -> .1
    let backup = |n: usize| -> PathBuf {
        let mut p = path.clone().into_os_string();
        p.push(format!(".{}", n));
        PathBuf::from(p)
    };
    let _ = std::fs::remove_file(backup(BACKUPS));
    for n in (1..BACKUPS).rev() {
        let _ = std::fs::rename(backup(n), backup(n + 1));
    }
    let _ = std::fs::rename(&path, backup(1));
    state.file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok();
}

pub fn log_line(path: &str, level: &str, target: &str, msg: &str) {
    if LOGGER.get().is_none() {
        init(Path::new(path));
    }
    let Some(lock) = LOGGER.get() else { return };
    let mut state = lock.lock();
    rotate_if_needed(&mut state);
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    let line = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} [{}] {}: {}\n",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond(),
        level,
        target,
        msg
    );
    if let Some(f) = state.file.as_mut() {
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
    if VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var("DNSSHIELD_LOG_STDERR")
            .map(|v| v == "1")
            .unwrap_or(false)
    {
        eprint!("{}", line);
    }
}
