//! Lifetime-bound WinDivert DLL API. `check` is read-only; explicit bench opens handles.
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Resolve distributed files at runtime without embedding a developer's workspace path.
pub fn default_dll() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(directory) = exe.parent()
    {
        let adjacent = directory.join("WinDivert.dll");
        if adjacent.is_file() {
            return adjacent;
        }
        for parent in directory.ancestors() {
            let candidate = parent.join("vendor/WinDivert-2.2.2-A/x64/WinDivert.dll");
            if candidate.is_file() {
                return candidate;
            }
        }
        return adjacent;
    }
    PathBuf::from("WinDivert.dll")
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    pub bits: u32,
    pub reserved: u32,
    pub data: [u8; 64],
}
impl Default for Address {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bits: 0,
            reserved: 0,
            data: [0; 64],
        }
    }
}
impl Address {
    pub fn udp_injection(if_index: u32) -> Self {
        let mut address = Self::injection(if_index, true);
        address.bits &= !(1 << 22);
        address.bits |= 1 << 23;
        address
    }
    pub fn injection(if_index: u32, outbound: bool) -> Self {
        let mut address = Self {
            bits: (u32::from(outbound) << 17) | (1 << 21) | (1 << 22),
            ..Default::default()
        };
        address.data[..4].copy_from_slice(&if_index.to_ne_bytes());
        address
    }
}
const _: () = assert!(std::mem::size_of::<Address>() == 80);
const _: () = assert!(std::mem::offset_of!(Address, data) == 16);

#[cfg(windows)]
pub fn check(path: &Path) -> Result<()> {
    use anyhow::{Context, ensure};
    use std::{
        ffi::{CStr, CString, c_char, c_void},
        ptr,
    };
    type Compile = unsafe extern "system" fn(
        *const c_char,
        i32,
        *mut c_void,
        u32,
        *mut *const c_char,
        *mut u32,
    ) -> i32;
    ensure!(
        path.is_file() && path.with_file_name("WinDivert64.sys").is_file(),
        "DLL/driver files missing"
    );
    // The library stays alive for every symbol call. The helper only compiles text.
    unsafe {
        let library = libloading::Library::new(path).context("load WinDivert DLL")?;
        let compile: libloading::Symbol<Compile> =
            library.get(b"WinDivertHelperCompileFilter\0")?;
        for (filter, layer) in [
            ("ip and tcp and ip.SrcAddr == 192.168.137.47", 1),
            ("ip and udp and ip.SrcAddr == 192.168.137.47", 1),
            ("false", 0),
        ] {
            let text = CString::new(filter)?;
            let (mut error, mut position) = (ptr::null(), 0);
            let result = compile(
                text.as_ptr(),
                layer,
                ptr::null_mut(),
                0,
                &mut error,
                &mut position,
            );
            let message = if error.is_null() {
                String::new()
            } else {
                CStr::from_ptr(error).to_string_lossy().into_owned()
            };
            ensure!(result != 0, "filter failed at {position}: {message}");
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn check(_path: &Path) -> Result<()> {
    anyhow::bail!("WinDivert DLL validation requires Windows")
}

#[cfg(windows)]
mod native {
    use super::*;
    use anyhow::{Context, ensure};
    use std::{
        ffi::{CStr, CString, c_char, c_void},
        io, ptr,
        sync::Arc,
    };
    type Compile = unsafe extern "system" fn(
        *const c_char,
        i32,
        *mut c_void,
        u32,
        *mut *const c_char,
        *mut u32,
    ) -> i32;
    type Open = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> isize;
    type Recv = unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut Address) -> i32;
    type Send = unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *const Address) -> i32;
    type Shutdown = unsafe extern "system" fn(isize, i32) -> i32;
    type Close = unsafe extern "system" fn(isize) -> i32;
    type Eval = unsafe extern "system" fn(*const c_char, *const u8, u32, *const Address) -> i32;

    pub struct Api {
        _library: libloading::Library,
        compile: Compile,
        open: Open,
        recv: Recv,
        send: Send,
        shutdown: Shutdown,
        close: Close,
        eval: Eval,
    }
    impl Api {
        pub fn load(path: &Path) -> Result<Arc<Self>> {
            ensure!(
                cfg!(target_arch = "x86_64"),
                "this build requires x86_64 Windows"
            );
            let path = path.canonicalize().context("resolve WinDivert DLL")?;
            ensure!(
                path.with_file_name("WinDivert64.sys").is_file(),
                "matching driver file missing"
            );
            // Every copied function pointer is retained with its owning Library.
            unsafe {
                let library = libloading::Library::new(path)?;
                let value = Self {
                    compile: *library.get(b"WinDivertHelperCompileFilter\0")?,
                    open: *library.get(b"WinDivertOpen\0")?,
                    recv: *library.get(b"WinDivertRecv\0")?,
                    send: *library.get(b"WinDivertSend\0")?,
                    shutdown: *library.get(b"WinDivertShutdown\0")?,
                    close: *library.get(b"WinDivertClose\0")?,
                    eval: *library.get(b"WinDivertHelperEvalFilter\0")?,
                    _library: library,
                };
                Ok(Arc::new(value))
            }
        }
        pub fn validate(&self, filter: &str, layer: i32) -> Result<()> {
            let text = CString::new(filter)?;
            let (mut error, mut position) = (ptr::null(), 0);
            // CString and output slots remain valid throughout the synchronous call.
            let result = unsafe {
                (self.compile)(
                    text.as_ptr(),
                    layer,
                    ptr::null_mut(),
                    0,
                    &mut error,
                    &mut position,
                )
            };
            if result == 0 {
                let message = if error.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(error) }
                        .to_string_lossy()
                        .into_owned()
                };
                anyhow::bail!("filter failed at {position}: {message}");
            }
            Ok(())
        }
        pub fn evaluates(&self, filter: &str, packet: &[u8], address: &Address) -> Result<bool> {
            let filter = CString::new(filter)?;
            ensure!(packet.len() <= 65535, "packet too large");
            Ok(unsafe {
                (self.eval)(
                    filter.as_ptr(),
                    packet.as_ptr(),
                    packet.len() as u32,
                    address,
                )
            } != 0)
        }
        pub(super) fn open_context(error: &io::Error) -> &'static str {
            match error.raw_os_error() {
                Some(5 | 577 | 1275) => {
                    "WinDivertOpen failed (driver blocked or administrator required; if blocked by security software such as Huorong Vulnerable Driver Blocking, allow WinDivert64.sys SHA1 4C9B9C74529399ABACC2284DE1DEAD5F2332EE9B)"
                }
                Some(2 | 3) => "WinDivertOpen failed (WinDivert64.sys missing or quarantined)",
                _ => "WinDivertOpen (administrator required)",
            }
        }
        pub fn open(
            self: &Arc<Self>,
            filter: &str,
            layer: i32,
            priority: i16,
            flags: u64,
        ) -> Result<Arc<Handle>> {
            self.validate(filter, layer)?;
            let text = CString::new(filter)?;
            let handle = unsafe { (self.open)(text.as_ptr(), layer, priority, flags) };
            if handle == -1 || handle == 0 {
                let error = io::Error::last_os_error();
                let context = Self::open_context(&error);
                return Err(error).context(context);
            }
            Ok(Arc::new(Handle {
                api: self.clone(),
                value: handle,
            }))
        }
    }
    pub struct Handle {
        api: Arc<Api>,
        value: isize,
    }
    impl Handle {
        pub fn recv(&self, buffer: &mut [u8], address: &mut Address) -> io::Result<usize> {
            let mut size = 0;
            let okay = unsafe {
                (self.api.recv)(
                    self.value,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    &mut size,
                    address,
                )
            };
            if okay == 0 {
                return Err(io::Error::last_os_error());
            }
            if size as usize > buffer.len() {
                return Err(io::Error::other("driver reported invalid receive size"));
            }
            Ok(size as usize)
        }
        pub fn send(&self, buffer: &[u8], address: &Address) -> io::Result<()> {
            let mut size = 0;
            let okay = unsafe {
                (self.api.send)(
                    self.value,
                    buffer.as_ptr(),
                    buffer.len() as u32,
                    &mut size,
                    address,
                )
            };
            if okay == 0 {
                return Err(io::Error::last_os_error());
            }
            if size as usize != buffer.len() {
                return Err(io::Error::other("incomplete packet injection"));
            }
            Ok(())
        }
        pub fn shutdown_recv(&self) {
            unsafe {
                (self.api.shutdown)(self.value, 1);
            }
        }
    }
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                (self.api.close)(self.value);
            }
        }
    }
}
#[cfg(windows)]
pub use native::{Api, Handle};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_abi_layout() {
        assert_eq!(std::mem::size_of::<Address>(), 80);
        assert_eq!(std::mem::align_of::<Address>(), 8);
    }
    #[cfg(windows)]
    #[test]
    fn open_context_identifies_blocked_and_missing_driver_errors() {
        assert!(
            Api::open_context(&std::io::Error::from_raw_os_error(1275))
                .contains("4C9B9C74529399ABACC2284DE1DEAD5F2332EE9B")
        );
        assert!(
            Api::open_context(&std::io::Error::from_raw_os_error(577))
                .contains("driver blocked")
        );
        assert!(
            Api::open_context(&std::io::Error::from_raw_os_error(2))
                .contains("missing or quarantined")
        );
        assert_eq!(
            Api::open_context(&std::io::Error::from_raw_os_error(87)),
            "WinDivertOpen (administrator required)"
        );
    }
}
