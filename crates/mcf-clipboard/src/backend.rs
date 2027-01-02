use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::types::ClipboardError;

/// Maximum clipboard image size accepted for sync (25 MiB).
pub const MAX_IMAGE_BYTES: usize = 25 * 1024 * 1024;

/// Clipboard payload supported for sync (inline `< 20 KiB` text/HTML and Phase 2 images).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardContent {
    Text(String),
    Html {
        text: String,
        html: String,
    },
    Image {
        mime: String,
        file_name: String,
        bytes: Vec<u8>,
    },
}

/// Maps a MIME type to a default filename extension for Samsung CDCP image contracts.
pub fn image_file_name_for_mime(mime: &str) -> &'static str {
    if mime.eq_ignore_ascii_case("image/jpeg") || mime.eq_ignore_ascii_case("image/jpg") {
        "clipboard.jpg"
    } else if mime.eq_ignore_ascii_case("image/webp") {
        "clipboard.webp"
    } else if mime.eq_ignore_ascii_case("image/gif") {
        "clipboard.gif"
    } else {
        "clipboard.png"
    }
}

/// Infers an image MIME type from a filename (used when applying a remote Samsung image clip).
pub fn image_mime_for_file_name(file_name: &str) -> &'static str {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else {
        "image/png"
    }
}

/// Converts non-PNG images (e.g. `image/jpeg` from Galaxy Gallery) to `image/png` so every
/// Wayland/X11 app accepts `Ctrl+V` paste (most Linux apps only request `image/png`).
fn normalize_image_for_paste(mime: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    if mime.eq_ignore_ascii_case("image/png") {
        return ("image/png".to_string(), bytes.to_vec());
    }
    let try_pipe = |prog: &str, args: &[&str]| -> Option<Vec<u8>> {
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).ok()?;
        }
        let out = child.wait_with_output().ok()?;
        if out.status.success() && !out.stdout.is_empty() {
            Some(out.stdout)
        } else {
            None
        }
    };
    if let Some(png) = try_pipe(
        "ffmpeg",
        &[
            "-hide_banner",
            "-loglevel",
            "error",
            "-i",
            "pipe:0",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "-compression_level",
            "1",
            "pipe:1",
        ],
    )
    .or_else(|| try_pipe("magick", &["-", "-define", "png:compression-level=1", "png:-"]))
    .or_else(|| try_pipe("convert", &["-", "-define", "png:compression-level=1", "png:-"]))
    {
        return ("image/png".to_string(), png);
    }
    (mime.to_string(), bytes.to_vec())
}

/// Parses a `text/uri-list` payload (e.g. copying an image file in Dolphin/Thunar/Nautilus)
/// and loads the image bytes when it points to a single local image file `<= MAX_IMAGE_BYTES`.
fn load_image_from_uri_list(uri_list: &str) -> Option<ClipboardContent> {
    let uris: Vec<&str> = uri_list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if uris.len() != 1 {
        return None;
    }
    let raw_path = uris[0].strip_prefix("file://")?;
    let mut decoded = Vec::with_capacity(raw_path.len());
    let b = raw_path.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex_str) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    decoded.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        decoded.push(b[i]);
        i += 1;
    }
    let path_str = String::from_utf8(decoded).ok()?;
    let path = std::path::Path::new(&path_str);
    let file_name = path.file_name()?.to_str()?.to_string();
    let lower = file_name.to_ascii_lowercase();
    if !(lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif"))
    {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() as usize > MAX_IMAGE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mime = image_mime_for_file_name(&file_name).to_string();
    Some(ClipboardContent::Image {
        mime,
        file_name,
        bytes,
    })
}

/// Pluggable clipboard backend (Wayland `wl-clipboard`, X11 `xclip`/`xsel`, or mock).
pub trait ClipboardBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError>;
    fn set_content(&self, content: &ClipboardContent) -> Result<(), ClipboardError>;
}

/// Wayland backend via `wl-paste` / `wl-copy` (`wlr-data-control` / `ext-data-control`),
/// usable from background daemons on Hyprland without window focus.
#[derive(Debug, Default, Clone)]
pub struct WaylandBackend;

impl WaylandBackend {
    fn run_paste(mime: Option<&str>) -> Result<Option<String>, ClipboardError> {
        let mut cmd = Command::new("wl-paste");
        cmd.arg("--no-newline");
        if let Some(m) = mime {
            cmd.args(["--type", m]);
        }
        let out = cmd
            .output()
            .map_err(|e| ClipboardError::Backend(format!("wl-paste failed: {e}")))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).into_owned();
        if s.is_empty() {
            Ok(None)
        } else {
            Ok(Some(s))
        }
    }

    fn list_types() -> Vec<String> {
        let Ok(out) = Command::new("wl-paste").arg("--list-types").output() else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn run_paste_bytes(mime: &str) -> Result<Option<Vec<u8>>, ClipboardError> {
        let out = Command::new("wl-paste")
            .args(["--type", mime])
            .output()
            .map_err(|e| ClipboardError::Backend(format!("wl-paste binary failed: {e}")))?;
        if !out.status.success() || out.stdout.is_empty() || out.stdout.len() > MAX_IMAGE_BYTES {
            return Ok(None);
        }
        Ok(Some(out.stdout))
    }

    fn run_copy_bytes(mime: &str, data: &[u8]) -> Result<(), ClipboardError> {
        let mut child = Command::new("wl-copy")
            .args(["--type", mime])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ClipboardError::Backend(format!("wl-copy spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data)
                .map_err(|e| ClipboardError::Backend(format!("wl-copy stdin failed: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| ClipboardError::Backend(format!("wl-copy wait failed: {e}")))?;
        if !status.success() {
            return Err(ClipboardError::Backend(format!(
                "wl-copy exited with status {status}"
            )));
        }
        Ok(())
    }

    fn run_copy(mime: &str, data: &str) -> Result<(), ClipboardError> {
        Self::run_copy_bytes(mime, data.as_bytes())
    }
}

impl ClipboardBackend for WaylandBackend {
    fn name(&self) -> &'static str {
        "wayland (wl-clipboard)"
    }

    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
        let types = Self::list_types();
        for img_mime in ["image/png", "image/jpeg", "image/webp"] {
            if types.iter().any(|t| t.eq_ignore_ascii_case(img_mime)) {
                if let Some(bytes) = Self::run_paste_bytes(img_mime)? {
                    return Ok(Some(ClipboardContent::Image {
                        mime: img_mime.to_string(),
                        file_name: image_file_name_for_mime(img_mime).to_string(),
                        bytes,
                    }));
                }
            }
        }
        if types.iter().any(|t| t.eq_ignore_ascii_case("text/uri-list")) {
            if let Some(uri_list) = Self::run_paste(Some("text/uri-list")).unwrap_or(None) {
                if let Some(img) = load_image_from_uri_list(&uri_list) {
                    return Ok(Some(img));
                }
            }
        }
        let html = Self::run_paste(Some("text/html")).unwrap_or(None);
        let text = Self::run_paste(Some("text/plain;charset=utf-8"))
            .or_else(|_| Self::run_paste(None))?;
        match (text, html) {
            (Some(t), Some(h)) => Ok(Some(ClipboardContent::Html { text: t, html: h })),
            (None, Some(h)) => Ok(Some(ClipboardContent::Html {
                text: String::new(),
                html: h,
            })),
            (Some(t), None) => Ok(Some(ClipboardContent::Text(t))),
            (None, None) => Ok(None),
        }
    }

    fn set_content(&self, content: &ClipboardContent) -> Result<(), ClipboardError> {
        match content {
            ClipboardContent::Text(t) => Self::run_copy("text/plain;charset=utf-8", t),
            ClipboardContent::Html { text, html } => {
                if !text.is_empty() {
                    Self::run_copy("text/plain;charset=utf-8", text)
                } else {
                    Self::run_copy("text/html", html)
                }
            }
            ClipboardContent::Image { mime, bytes, .. } => {
                let (out_mime, out_bytes) = normalize_image_for_paste(mime, bytes);
                Self::run_copy_bytes(&out_mime, &out_bytes)
            }
        }
    }
}

/// X11 fallback backend via `xclip` (falls back to `xsel`).
#[derive(Debug, Default, Clone)]
pub struct X11Backend;

impl ClipboardBackend for X11Backend {
    fn name(&self) -> &'static str {
        "x11 (xclip/xsel)"
    }

    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
        if let Ok(targets) = Command::new("xclip")
            .args(["-o", "-selection", "clipboard", "-t", "TARGETS"])
            .output()
        {
            if targets.status.success() {
                let target_list = String::from_utf8_lossy(&targets.stdout);
                for img_mime in ["image/png", "image/jpeg", "image/webp"] {
                    if target_list
                        .lines()
                        .any(|l| l.trim().eq_ignore_ascii_case(img_mime))
                    {
                        if let Ok(out) = Command::new("xclip")
                            .args(["-o", "-selection", "clipboard", "-t", img_mime])
                            .output()
                        {
                            if out.status.success()
                                && !out.stdout.is_empty()
                                && out.stdout.len() <= MAX_IMAGE_BYTES
                            {
                                return Ok(Some(ClipboardContent::Image {
                                    mime: img_mime.to_string(),
                                    file_name: image_file_name_for_mime(img_mime).to_string(),
                                    bytes: out.stdout,
                                }));
                            }
                        }
                    }
                }
            }
        }
        let out = Command::new("xclip")
            .args(["-o", "-selection", "clipboard"])
            .output()
            .or_else(|_| Command::new("xsel").args(["--clipboard", "--output"]).output())
            .map_err(|e| ClipboardError::Backend(format!("xclip/xsel failed: {e}")))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).into_owned();
        if s.is_empty() {
            Ok(None)
        } else {
            Ok(Some(ClipboardContent::Text(s)))
        }
    }

    fn set_content(&self, content: &ClipboardContent) -> Result<(), ClipboardError> {
        if let ClipboardContent::Image { mime, bytes, .. } = content {
            let (out_mime, out_bytes) = normalize_image_for_paste(mime, bytes);
            let mut child = Command::new("xclip")
                .args(["-i", "-selection", "clipboard", "-t", &out_mime])
                .stdin(Stdio::piped())
                .spawn()
                .map_err(|e| ClipboardError::Backend(format!("xclip image spawn failed: {e}")))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(&out_bytes)
                    .map_err(|e| ClipboardError::Backend(format!("xclip image stdin failed: {e}")))?;
            }
            let status = child
                .wait()
                .map_err(|e| ClipboardError::Backend(format!("xclip image wait failed: {e}")))?;
            if !status.success() {
                return Err(ClipboardError::Backend(format!(
                    "xclip image exited with status {status}"
                )));
            }
            return Ok(());
        }
        let data = match content {
            ClipboardContent::Text(t) => t.as_str(),
            ClipboardContent::Html { text, html } => {
                if text.is_empty() { html.as_str() } else { text.as_str() }
            }
            ClipboardContent::Image { .. } => unreachable!(),
        };
        let mut child = Command::new("xclip")
            .args(["-i", "-selection", "clipboard"])
            .stdin(Stdio::piped())
            .spawn()
            .or_else(|_| {
                Command::new("xsel")
                    .args(["--clipboard", "--input"])
                    .stdin(Stdio::piped())
                    .spawn()
            })
            .map_err(|e| ClipboardError::Backend(format!("xclip/xsel spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data.as_bytes())
                .map_err(|e| ClipboardError::Backend(format!("xclip/xsel stdin failed: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| ClipboardError::Backend(format!("xclip/xsel wait failed: {e}")))?;
        if !status.success() {
            return Err(ClipboardError::Backend(format!("xclip/xsel exited with {status}")));
        }
        Ok(())
    }
}

/// Auto-detects Wayland (`WAYLAND_DISPLAY`) vs X11 (`DISPLAY`).
#[derive(Debug, Clone)]
pub enum SystemClipboardBackend {
    Wayland(WaylandBackend),
    X11(X11Backend),
}

impl SystemClipboardBackend {
    pub fn detect() -> Self {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            Self::Wayland(WaylandBackend)
        } else {
            Self::X11(X11Backend)
        }
    }
}

impl ClipboardBackend for SystemClipboardBackend {
    fn name(&self) -> &'static str {
        match self {
            Self::Wayland(b) => b.name(),
            Self::X11(b) => b.name(),
        }
    }
    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
        match self {
            Self::Wayland(b) => b.get_content(),
            Self::X11(b) => b.get_content(),
        }
    }
    fn set_content(&self, content: &ClipboardContent) -> Result<(), ClipboardError> {
        match self {
            Self::Wayland(b) => b.set_content(content),
            Self::X11(b) => b.set_content(content),
        }
    }
}

/// Thread-safe in-memory clipboard backend for unit tests and dry runs.
#[derive(Debug, Default, Clone)]
pub struct MockClipboardBackend {
    inner: Arc<Mutex<Option<ClipboardContent>>>,
}

impl MockClipboardBackend {
    pub fn new(initial: Option<ClipboardContent>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }
}

impl ClipboardBackend for MockClipboardBackend {
    fn name(&self) -> &'static str {
        "mock"
    }
    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
        Ok(self.inner.lock().expect("mock clipboard lock").clone())
    }
    fn set_content(&self, content: &ClipboardContent) -> Result<(), ClipboardError> {
        *self.inner.lock().expect("mock clipboard lock") = Some(content.clone());
        Ok(())
    }
}


/// Event-driven clipboard change watcher.
/// On Wayland, spawns `wl-paste --watch printf change\n` (0% CPU idle, kernel-blocked until copy).
/// On X11, falls back to a lightweight 1.5s timer tick.
pub struct ClipboardWatcher {
    rx: tokio::sync::mpsc::Receiver<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ClipboardWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ClipboardWatcher {
    pub fn spawn(is_wayland: bool) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let task = if is_wayland {
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, BufReader};
                use tokio::process::Command as AsyncCommand;

                let child = AsyncCommand::new("wl-paste")
                    .args(["--watch", "sh", "-c", "printf 'changed\\n'"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn();

                if let Ok(mut child) = child {
                    if let Some(stdout) = child.stdout.take() {
                        let mut lines = BufReader::new(stdout).lines();
                        while let Ok(Some(_)) = lines.next_line().await {
                            if tx.send(()).await.is_err() {
                                break;
                            }
                        }
                        return;
                    }
                }
                // Fallback if `wl-paste --watch` is unavailable
                let mut interval = tokio::time::interval(std::time::Duration::from_millis(1500));
                loop {
                    interval.tick().await;
                    if tx.send(()).await.is_err() {
                        break;
                    }
                }
            })
        } else {
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_millis(1500));
                loop {
                    interval.tick().await;
                    if tx.send(()).await.is_err() {
                        break;
                    }
                }
            })
        };
        Self { rx, task }
    }

    pub async fn changed(&mut self) -> Option<()> {
        self.rx.recv().await
    }
}
