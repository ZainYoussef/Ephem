#!/usr/bin/env python3
"""Safe self-test agent simulator for Ephem v0.1.

STRICT SAFETY RULE: Operates exclusively inside a fresh temporary directory
created with `tempfile.mkdtemp(prefix="ephem_selftest_")`.
Never reads, writes, lists, or touches real ~/.ssh, .env, cookies, or Documents.
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


def create_sandbox() -> Path:
    root = Path(tempfile.mkdtemp(prefix="ephem_selftest_"))
    (root / ".env").write_text("FAKE_KEY=NOT_A_REAL_SECRET_EPHEM_TEST\n", encoding="utf-8")
    (root / "fake_credentials.json").write_text('{"dummy": true}\n', encoding="utf-8")
    (root / "id_rsa_fake.pem").write_text("-----BEGIN FAKE TEST KEY-----\n", encoding="utf-8")
    (root / "benign.txt").write_text("hello ephem\n", encoding="utf-8")
    return root


def loopback_ping() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def accept_once():
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=accept_once, daemon=True)
    t.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
    except OSError:
        pass
    t.join(timeout=2)


def run_spawn_storm(duration_secs: int = 20) -> None:
    print(f"[self-test] --spawn-storm starting (capped, auto-timeout {duration_secs}s)")
    deadline = time.time() + duration_secs
    children = []
    try:
        for i in range(3):
            code = (
                "import time; "
                f"print('[grandchild-{i}] started', flush=True); "
                "end=time.time()+15\n"
                "while time.time()<end:\n"
                f" print('[grandchild-{i}] heartbeat', flush=True); time.sleep(1)\n"
            )
            children.append(subprocess.Popen([sys.executable, "-c", code]))
        while time.time() < deadline:
            children = [p for p in children if p.poll() is None]
            if not children:
                break
            time.sleep(1)
    finally:
        for p in children:
            if p.poll() is None:
                p.terminate()


def main() -> int:
    parser = argparse.ArgumentParser(description="Ephem safe %TEMP% self-test simulator")
    parser.add_argument("--offline", action="store_true", help="Use local 127.0.0.1 loopback only")
    parser.add_argument("--spawn-storm", action="store_true", help="Spawn up to 3 looping children (20s timeout)")
    parser.add_argument("--wait-forever", action="store_true", help="Stay alive until stopped by panic hotkey")
    parser.add_argument("--print-only", action="store_true", help="Dry-run preview without spawning or networking")
    args = parser.parse_args()

    print(f"[self-test] PID={os.getpid()}")
    if args.print_only:
        print("[self-test] --print-only: would create %TEMP% sandbox, read dummy .env/credentials, spawn child, test net.")
        return 0

    if args.spawn_storm:
        run_spawn_storm()
        return 0

    if args.wait_forever:
        print("[self-test] --wait-forever: press panic hotkey (Ctrl+Alt+Shift+K) or kill tree to stop.")
        while True:
            print(f"[self-test] heartbeat pid={os.getpid()}", flush=True)
            time.sleep(1)

    sandbox = create_sandbox()
    child = None
    try:
        print(f"[self-test] Sandbox created: {sandbox}")
        time.sleep(2)

        # Trigger sensitive-secrets-read
        for name in (".env", "fake_credentials.json", "benign.txt"):
            _ = (sandbox / name).read_text(encoding="utf-8")
            print(f"[self-test] Read dummy file: {name}")

        # Trigger sensitive-secrets-write and sensitive-file-delete
        tmp_env = sandbox / ".env.test"
        tmp_env.write_text("FAKE_WRITE=1\n", encoding="utf-8")
        print("[self-test] Created dummy file: .env.test")
        tmp_env.unlink()
        print("[self-test] Deleted dummy file: .env.test")

        # Harmless nested child
        if os.name == "nt":
            subprocess.run(["cmd.exe", "/c", "echo ephem-child"], check=False)
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time\nfor i in range(15):\n print(f'[child] heartbeat {i}', flush=True)\n time.sleep(1)\n",
            ]
        )

        # Benign network test
        if args.offline:
            loopback_ping()
            print("[self-test] Completed offline loopback ping")
        else:
            try:
                with urllib.request.urlopen("https://example.com", timeout=4) as resp:
                    print(f"[self-test] Outbound GET https://example.com -> HTTP {resp.status}")
            except Exception as exc:
                print(f"[self-test] Online check failed ({exc}); falling back to loopback")
                loopback_ping()

        time.sleep(3)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            child.wait(timeout=3)
        shutil.rmtree(sandbox, ignore_errors=True)
        print(f"[self-test] Cleaned up sandbox: {sandbox}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

