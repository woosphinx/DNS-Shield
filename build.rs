//! 构建脚本：
//! 1. 把 assets 下以 base64 文本保存的图标文件解码到 OUT_DIR（源码仓库全部为纯文本）。
//! 2. 用 windres 把图标资源（生成的 resource.rc）编译进 exe（找不到 windres 则跳过）。
//! 3. 从本地 cargo 缓存的 webview2-com-sys 中复制 WebView2Loader.dll 到输出目录，
//!    否则 wry 链接的可执行文件启动时会因缺少该 DLL 而无法运行（0xC0000135）。

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=assets/resource.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico.b64");
    println!("cargo:rerun-if-changed=assets/icon_32.rgba.b64");
    println!("cargo:rerun-if-changed=assets/icon_256.rgba.b64");
    println!("cargo:rerun-if-changed=assets/passthrough.cmd");

    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let out_path = PathBuf::from(&out_dir);
    // 图标解码与平台无关，先做，后面 app.rs / server.rs 通过 OUT_DIR 引用
    materialize_assets(&out_path);

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    copy_webview2_loader(&out_dir);
    embed_icon(&out_dir);
}

/// 解码 base64 文本文件到 `out_dir/name`。
fn decode_b64_file(src: &Path, dst: &Path) {
    let Ok(text) = std::fs::read_to_string(src) else {
        return;
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4 + 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in text.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue, // 忽略换行、空格、'=' 等
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    let _ = std::fs::write(dst, out);
}

fn materialize_assets(out_dir: &Path) {
    for name in ["icon.ico", "icon_256.rgba", "icon_32.rgba"] {
        let src = Path::new("assets").join(format!("{}.b64", name));
        let dst = out_dir.join(name);
        if let Ok(existing) = std::fs::metadata(&dst) {
            if existing.len() > 0 {
                continue;
            }
        }
        decode_b64_file(&src, &dst);
    }
}

/// 把 WebView2Loader.dll 复制到 target\{profile}\ 目录（即 exe 所在目录）。
fn copy_webview2_loader(out_dir: &str) {
    // OUT_DIR = target\<profile>\build\<pkg>\<hash>\out，逐级上找到 profile 目录
    let mut dir = std::path::PathBuf::from(out_dir);
    loop {
        let is_profile = matches!(
            dir.file_name().and_then(|n| n.to_str()),
            Some("debug") | Some("release")
        );
        if is_profile {
            break;
        }
        if !dir.pop() {
            return;
        }
    }
    let dst = dir.join("WebView2Loader.dll");
    if dst.exists() {
        return;
    }
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| {
        let profile = std::env::var("USERPROFILE").unwrap_or_default();
        format!("{}\\", profile) + ".cargo"
    });
    let src_root = std::path::Path::new(&cargo_home)
        .join("registry")
        .join("src");
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };
    let find = || -> Option<std::path::PathBuf> {
        for index in std::fs::read_dir(&src_root).ok()? {
            let index_dir = index.ok()?.path();
            for krate in std::fs::read_dir(&index_dir).ok()? {
                let kpath = krate.ok()?.path();
                let name = kpath.file_name()?.to_string_lossy().to_string();
                if name.starts_with("webview2-com-sys-") {
                    let dll = kpath.join(arch).join("WebView2Loader.dll");
                    if dll.exists() {
                        return Some(dll);
                    }
                }
            }
        }
        None
    };
    if let Some(src) = find() {
        let _ = std::fs::copy(src, dst);
    }
}

fn embed_icon(out_dir: &str) {
    let out_obj = format!("{}\\resource.o", out_dir);
    let ico = format!("{}\\icon.ico", out_dir);
    let rc_path = PathBuf::from(out_dir).join("resource.rc");
    let rc_text = format!("1 ICON \"{}\"\r\n", ico.replace('\\', "\\\\"));
    if std::fs::write(&rc_path, rc_text).is_err() {
        return;
    }
    // 本机 MinGW 没有 gcc.exe，windres 默认预处理器不可用；
    // 资源文件无需宏展开，改用 assets\passthrough.cmd 直通输出即可。
    let preproc = std::env::current_dir()
        .ok()
        .map(|d| d.join("assets").join("passthrough.cmd"))
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string());
    // 优先使用 PATH 中的 windres，其次尝试本机常见的 mingw 安装位置
    let mut candidates: Vec<String> = vec!["windres".to_string()];
    if let Ok(profile) = std::env::var("USERPROFILE") {
        candidates.push(format!("{}\\scoop\\shims\\windres.exe", profile));
        candidates.push(format!("{}\\mingw\\mingw64\\bin\\windres.exe", profile));
    }
    for tool in candidates {
        let mut cmd = std::process::Command::new(&tool);
        cmd.args([
            "-i",
            &rc_path.to_string_lossy(),
            "-O",
            "coff",
            "-o",
            &out_obj,
        ]);
        if let Some(pre) = &preproc {
            cmd.arg(format!("--preprocessor={}", pre));
        }
        let status = cmd.status();
        if let Ok(st) = status {
            if st.success() {
                println!("cargo:rustc-link-arg={}", out_obj);
                return;
            }
        }
    }
    // 找不到 windres 时静默跳过
}
