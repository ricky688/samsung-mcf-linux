use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tracing::info;

use crate::protocol::SmbCredentials;
use crate::session::StorageShareError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    Gio,
    Cifs,
}

#[derive(Debug, Clone)]
pub struct MountHandle {
    pub mode: MountMode,
    pub target: String,
    pub creds_file: Option<PathBuf>,
}

pub trait MountDriver: Send + Sync {
    fn mount(
        &self,
        creds: &SmbCredentials,
        mount_point: Option<&Path>,
    ) -> Result<MountHandle, StorageShareError>;
    fn unmount(&self, handle: &MountHandle) -> Result<(), StorageShareError>;
}

/// Rootless GVFS SMB3 mount driver (`gio mount smb://<ip>/<resource>`).
/// Integrates natively with Dolphin, Thunar, Nautilus, and `/run/user/$UID/gvfs/`.
#[derive(Debug, Default, Clone)]
pub struct GioMountDriver;

impl MountDriver for GioMountDriver {
    fn mount(
        &self,
        creds: &SmbCredentials,
        _mount_point: Option<&Path>,
    ) -> Result<MountHandle, StorageShareError> {
        let uri = creds.smb_uri();
        info!(uri = %uri, user = %creds.user, "Mounting Galaxy Storage Share via gio mount");

        let mut child = Command::new("gio")
            .args(["mount", &uri])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| StorageShareError::Mount(format!("failed to spawn gio: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            // `gio mount` prompts: User [default]: / Domain [WORKGROUP]: / Password:
            let input = format!("{}\nWORKGROUP\n{}\n", creds.user, creds.password);
            stdin
                .write_all(input.as_bytes())
                .map_err(|e| StorageShareError::Mount(format!("gio stdin write failed: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| StorageShareError::Mount(format!("gio wait failed: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.contains("Already mounted") {
                return Err(StorageShareError::Mount(format!(
                    "gio mount failed ({}): {}",
                    out.status,
                    err.trim()
                )));
            }
        }
        Ok(MountHandle {
            mode: MountMode::Gio,
            target: uri,
            creds_file: None,
        })
    }

    fn unmount(&self, handle: &MountHandle) -> Result<(), StorageShareError> {
        let status = Command::new("gio")
            .args(["mount", "-u", &handle.target])
            .status()
            .map_err(|e| StorageShareError::Mount(format!("gio unmount failed: {e}")))?;
        if !status.success() {
            return Err(StorageShareError::Mount(format!(
                "gio mount -u exited with {status}"
            )));
        }
        Ok(())
    }
}

/// Kernel SMB3 mount driver (`mount -t cifs`) using a `0600` temporary credentials file.
/// Requires privileges (e.g., `sudo` or a configured `/etc/fstab` / polkit rule).
#[derive(Debug, Default, Clone)]
pub struct CifsMountDriver;

impl MountDriver for CifsMountDriver {
    fn mount(
        &self,
        creds: &SmbCredentials,
        mount_point: Option<&Path>,
    ) -> Result<MountHandle, StorageShareError> {
        let target = mount_point
            .ok_or_else(|| StorageShareError::Mount("--mount-point is required for cifs mode".into()))?;
        std::fs::create_dir_all(target).map_err(|e| {
            StorageShareError::Mount(format!("failed to create mount point {}: {e}", target.display()))
        })?;

        let creds_path = std::env::temp_dir().join(format!(
            "samsung-mcf-smb-{}.creds",
            std::process::id()
        ));
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&creds_path)
                .map_err(|e| StorageShareError::Mount(format!("failed to write creds file: {e}")))?;
            writeln!(file, "username={}", creds.user)?;
            writeln!(file, "password={}", creds.password)?;
        }

        let unc = creds.unc_path();
        let uid = std::env::var("UID").unwrap_or_else(|_| "1000".into());
        let opts = format!(
            "credentials={},vers=3.0,port={},uid={},gid={},iocharset=utf8",
            creds_path.display(),
            creds.port,
            uid,
            uid
        );
        let status = Command::new("sudo")
            .args([
                "mount",
                "-t",
                "cifs",
                &unc,
                &target.to_string_lossy(),
                "-o",
                &opts,
            ])
            .status()
            .map_err(|e| StorageShareError::Mount(format!("failed to invoke mount.cifs: {e}")))?;
        if !status.success() {
            let _ = std::fs::remove_file(&creds_path);
            return Err(StorageShareError::Mount(format!(
                "mount.cifs exited with {status}"
            )));
        }

        Ok(MountHandle {
            mode: MountMode::Cifs,
            target: target.to_string_lossy().into_owned(),
            creds_file: Some(creds_path),
        })
    }

    fn unmount(&self, handle: &MountHandle) -> Result<(), StorageShareError> {
        let status = Command::new("sudo")
            .args(["umount", &handle.target])
            .status()
            .map_err(|e| StorageShareError::Mount(format!("umount failed: {e}")))?;
        if let Some(ref creds) = handle.creds_file {
            let _ = std::fs::remove_file(creds);
        }
        if !status.success() {
            return Err(StorageShareError::Mount(format!(
                "umount exited with {status}"
            )));
        }
        Ok(())
    }
}
