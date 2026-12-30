use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::types::ClipboardError;

/// Clipboard payload supported in Phase 1 (inline `< 20 KiB` text and HTML).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardContent {
    Text(String),
    Html { text: String, html: String },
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

    fn run_copy(mime: &str, data: &str) -> Result<(), ClipboardError> {
        let mut child = Command::new("wl-copy")
            .args(["--type", mime])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ClipboardError::Backend(format!("wl-copy spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data.as_bytes())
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
}

impl ClipboardBackend for WaylandBackend {
    fn name(&self) -> &'static str {
        "wayland (wl-clipboard)"
    }

    fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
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
        let data = match content {
            ClipboardContent::Text(t) => t.as_str(),
            ClipboardContent::Html { text, html } => {
                if text.is_empty() { html.as_str() } else { text.as_str() }
            }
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
                    .args(["--type", "text", "--watch", "sh", "-c", "printf 'changed\\n'"])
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
