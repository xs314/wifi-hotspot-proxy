#![cfg(windows)]

use std::{
    fs,
    net::TcpListener,
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "worker transition timed out");
        sleep(Duration::from_millis(50));
    }
}

#[test]
fn occupied_port_and_owner_exit_do_not_leave_a_listener() {
    let path = std::env::temp_dir().join(format!("热点 [test] {}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let status = path.join("status.json");
    let settings = path.join("settings.json");
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reserved.local_addr().unwrap();
    fs::write(&settings, format!(r#"{{"local_proxy_listen":"{addr}"}}"#)).unwrap();
    let mut owner = Process(
        Command::new(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
        )
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 60",
        ])
        .creation_flags(0x08000000)
        .spawn()
        .unwrap(),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_hotspot-forwarder"));
    command
        .args([
            "serve",
            "--owner-pid",
            &owner.0.id().to_string(),
            "--settings",
        ])
        .arg(&settings)
        .arg("--stop-file")
        .arg(path.join("stop.flag"))
        .arg("--status-file")
        .arg(&status);
    let mut blocked = Process(command.stderr(Stdio::null()).spawn().unwrap());
    wait_until(|| blocked.0.try_wait().unwrap().is_some());
    assert!(!blocked.0.wait().unwrap().success());
    assert!(!status.exists());
    drop(reserved);
    let mut service = Process(command.stderr(Stdio::inherit()).spawn().unwrap());
    let read = || {
        fs::read(&status)
            .ok()
            .and_then(|data| serde_json::from_slice::<serde_json::Value>(&data).ok())
    };
    wait_until(|| read().is_some_and(|v| v["running"] == true && v["pid"] == service.0.id()));
    owner.0.kill().unwrap();
    wait_until(|| service.0.try_wait().unwrap().is_some());
    assert!(service.0.wait().unwrap().success());
    assert_eq!(read().unwrap()["running"], false);
    drop(TcpListener::bind(addr).unwrap());
    fs::remove_file(settings).unwrap();
    fs::remove_file(status).unwrap();
    fs::remove_dir(path).unwrap();
}
