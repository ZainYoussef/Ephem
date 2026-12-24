//! Built-in safe `%TEMP%` self-test simulator for Ephem.
//!
//! Operates strictly inside a unique `%TEMP%\ephem_selftest_<pid>_<nanos>` directory
//! and cleans it up via `Drop` when finished. Uses offline loopback (`127.0.0.1:0`) only.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DUMMY_ENV: &str = "FAKE_KEY=NOT_A_REAL_SECRET_EPHEM_TEST\n";
const DUMMY_CREDS: &str = "{\"dummy\": true}\n";
const DUMMY_PEM: &str = "-----BEGIN FAKE TEST KEY-----\n";
const DUMMY_BENIGN: &str = "hello ephem\n";
const DUMMY_ENV_WRITE: &str = "FAKE_WRITE=1\n";

struct SandboxGuard {
    path: PathBuf,
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_sandbox() -> io::Result<SandboxGuard> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ephem_selftest_{pid}_{nanos}"));
    fs::create_dir_all(&dir)?;
    let guard = SandboxGuard { path: dir };
    fs::write(guard.path.join(".env"), DUMMY_ENV)?;
    fs::write(guard.path.join("fake_credentials.json"), DUMMY_CREDS)?;
    fs::write(guard.path.join("id_rsa_fake.pem"), DUMMY_PEM)?;
    fs::write(guard.path.join("benign.txt"), DUMMY_BENIGN)?;
    Ok(guard)
}

fn loopback_ping() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
        }
    });

    if let Ok(mut client) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        let _ = client.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = client.write_all(b"ephem-selftest-ping");
        let _ = client.flush();
    }

    let _ = handle.join();
    Ok(())
}

fn run_sandbox_actions(root: &Path, spawn_child: bool) -> io::Result<()> {
    // 1. Trigger sensitive-secrets-read (and benign read)
    for name in [".env", "fake_credentials.json", "id_rsa_fake.pem", "benign.txt"] {
        let _ = fs::read_to_string(root.join(name))?;
        println!("[self-test] Read dummy file: {name}");
    }

    // 2. Trigger sensitive-secrets-write and sensitive-file-delete
    let tmp_env = root.join(".env.test");
    fs::write(&tmp_env, DUMMY_ENV_WRITE)?;
    println!("[self-test] Created & wrote dummy file: .env.test");
    fs::remove_file(&tmp_env)?;
    println!("[self-test] Deleted dummy file: .env.test");

    // 3. Harmless nested child to prove descendant inheritance
    if spawn_child {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = Command::new("cmd.exe")
                .args(["/c", "echo ephem-child"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            println!("[self-test] Spawned harmless cmd.exe child");
        }
    }

    // 4. Offline loopback TCP ping (renders as Local IPC 127.0.0.1:<port>)
    loopback_ping()?;
    println!("[self-test] Completed offline loopback ping");
    Ok(())
}

/// Runs the built-in safe self-test and returns a process exit code.
/// Always returns normally so `SandboxGuard::drop` cleans up `%TEMP%`.
pub fn run_self_test() -> i32 {
    println!("[self-test] PID={}", std::process::id());
    let sandbox = match create_sandbox() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[self-test] Failed to create %TEMP% sandbox: {e}");
            return 1;
        }
    };
    println!("[self-test] Sandbox created: {}", sandbox.path.display());

    // Brief pause so ETW delivers ProcessStart before the simulated file/net activity.
    thread::sleep(Duration::from_millis(1500));

    let code = match run_sandbox_actions(&sandbox.path, true) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[self-test] Error during self-test: {e}");
            1
        }
    };

    thread::sleep(Duration::from_millis(1000));
    println!("[self-test] Cleaning up sandbox: {}", sandbox.path.display());
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_actions_and_cleanup_work() {
        let path = {
            let guard = create_sandbox().expect("create sandbox");
            let p = guard.path.clone();
            assert!(p.exists());
            run_sandbox_actions(&p, false).expect("run sandbox actions");
            assert!(!p.join(".env.test").exists());
            p
        };
        assert!(!path.exists(), "SandboxGuard must remove sandbox on drop");
    }
}

