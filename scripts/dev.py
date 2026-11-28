"""Start the local Console API and UI as one supervised development process."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-only", action="store_true", help="Do not start Vite")
    args = parser.parse_args()
    uv = shutil.which("uv")
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    if not uv or (not args.api_only and not npm):
        parser.error(
            "Install uv and Node.js/npm before starting the development environment"
        )
    if not (ROOT / "services/control-plane/pyproject.toml").is_file():
        parser.error("The control-plane package is missing")
    if not args.api_only and not (ROOT / "node_modules").is_dir():
        parser.error("Run npm ci at the repository root first")

    state = ROOT / ".linklet" / "console"
    state.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("LINKLET_BOOTSTRAP_PASSWORD", None)
    env["NODE_TLS_REJECT_UNAUTHORIZED"] = "1"
    env.setdefault("LINKLET_ENV", "development")
    if env["LINKLET_ENV"] != "development":
        parser.error(
            "This runner is development-only; use the production deployment instructions"
        )
    env.setdefault("LINKLET_STATE_DIR", str(state))
    env.setdefault(
        "LINKLET_DATABASE_URL", f"sqlite:///{(state / 'console.db').as_posix()}"
    )
    env.setdefault("LINKLET_HOST", "127.0.0.1")
    env.setdefault("LINKLET_PORT", "8080")
    env.setdefault("LINKLET_WORKER_HOST", "127.0.0.1")
    env.setdefault("LINKLET_WORKER_PORT", "8443")
    env.setdefault("LINKLET_WORKER_URL", "https://localhost:8443")
    env.setdefault(
        "LINKLET_CORS_ORIGINS", '["http://127.0.0.1:5173","http://localhost:5173"]'
    )
    env.setdefault("VITE_CONTROL_PLANE_URL", "http://127.0.0.1:8080")

    commands = [
        [uv, "run", "--project", "services/control-plane", "linklet-console", "serve"],
    ]
    if not args.api_only:
        commands.append(
            [
                npm,
                "run",
                "dev",
                "--workspace",
                "@linklet/console",
                "--",
                "--host",
                "127.0.0.1",
            ]
        )

    processes: list[subprocess.Popen[bytes]] = []
    stopping = False

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        for command in commands:
            processes.append(
                subprocess.Popen(
                    command,
                    cwd=ROOT,
                    env=env,
                    start_new_session=os.name != "nt",
                    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
                    if os.name == "nt"
                    else 0,
                )
            )
        print(
            "Linklet development services running; Ctrl+C stops the supervised process tree.",
            flush=True,
        )
        while not stopping:
            for process in processes:
                code = process.poll()
                if code is not None:
                    print(
                        f"A development service exited with status {code}; stopping the others.",
                        flush=True,
                    )
                    return code or 1
            time.sleep(0.25)
        return 0
    finally:
        for process in reversed(processes):
            if process.poll() is not None:
                continue
            if os.name == "nt":
                # Windows terminate() does not include uv/npm child processes.
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()


if __name__ == "__main__":
    sys.exit(main())
