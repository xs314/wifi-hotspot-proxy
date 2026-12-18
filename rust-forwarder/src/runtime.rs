//! Desktop worker lifetime and atomic, recoverable status snapshots.
use anyhow::{Context, Result};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(windows)]
pub struct Owner(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl Owner {
    pub fn open(pid: u32) -> Result<Self> {
        use std::os::windows::io::FromRawHandle;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        }
        // Only SYNCHRONIZE. Holding the handle also prevents PID reuse from
        // accidentally attaching the worker to an unrelated future process.
        let handle = unsafe { OpenProcess(0x0010_0000, 0, pid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error()).context("open worker owner");
        }
        Ok(Self(unsafe {
            std::os::windows::io::OwnedHandle::from_raw_handle(handle)
        }))
    }

    pub fn exited(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(handle: *mut std::ffi::c_void, timeout: u32) -> u32;
        }
        // Only WAIT_TIMEOUT means the original owner is still running.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) != 258 }
    }
}

#[cfg(not(windows))]
pub struct Owner;
#[cfg(not(windows))]
impl Owner {
    pub fn open(_: u32) -> Result<Self> {
        anyhow::bail!("--owner-pid requires Windows")
    }
    pub fn exited(&self) -> bool {
        true
    }
}

pub struct StatusFile {
    path: PathBuf,
    failures: u8,
}
impl StatusFile {
    pub fn new(path: PathBuf) -> Self {
        Self { path, failures: 0 }
    }

    pub fn publish(&mut self, snapshot: &serde_json::Value) -> Result<()> {
        let bytes = serde_json::to_vec(snapshot)?;
        match write_snapshot(&self.path, &bytes) {
            Ok(()) => self.failures = 0,
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                // Readers or antivirus can briefly lock a file. A missing first
                // report or persistent failure must not leave invisible capture.
                if self.failures >= 8 || !self.path.is_file() {
                    return Err(error).context("unable to publish worker status");
                }
                if self.failures == 1 {
                    eprintln!("worker status update delayed: {error}");
                }
            }
        }
        Ok(())
    }
    pub fn finish(&self, snapshot: &serde_json::Value) -> Result<()> {
        write_snapshot(&self.path, &serde_json::to_vec(snapshot)?)?;
        Ok(())
    }
}

fn write_snapshot(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let temp = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    let result = file.write_all(bytes);
    drop(file);
    // The snapshot is disposable. Avoid forcing a disk flush on every heartbeat.
    let result = result.and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(all(windows, test))]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    #[test]
    fn locked_snapshot_preserves_previous_json_and_recovers_or_fails_closed() {
        let path = std::env::temp_dir().join(format!("status-test-{}.json", std::process::id()));
        let mut status = StatusFile::new(path.clone());
        let first = serde_json::json!({"n":1});
        let second = serde_json::json!({"n":2});
        status.publish(&first).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        for _ in 0..7 {
            status.publish(&second).unwrap();
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), first.to_string());
        drop(lock);
        status.publish(&second).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), second.to_string());
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        for _ in 0..7 {
            status.publish(&first).unwrap();
        }
        assert!(status.publish(&first).is_err());
        drop(lock);
        fs::remove_file(path).unwrap();
    }
}
