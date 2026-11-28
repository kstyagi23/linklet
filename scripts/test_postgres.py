"""Run isolated real-PostgreSQL acceptance without installing an OS service.

Supply trusted, checksum-verified vendor binaries. The temporary cluster binds
only IPv4 loopback, uses a random SCRAM password, and is stopped after tests.
"""

from __future__ import annotations

import argparse
import csv
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

import psycopg

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument(
        "--keep", action="store_true", help="Retain the stopped, isolated test cluster"
    )
    parser.add_argument(
        "--paths", nargs="+", default=["services/control-plane/tests", "tests/postgres"]
    )
    args = parser.parse_args()
    suffix = ".exe" if os.name == "nt" else ""
    binaries = {
        name: args.bin_dir.resolve() / (name + suffix)
        for name in ("postgres", "initdb", "pg_ctl")
    }
    if not all(path.is_file() for path in binaries.values()):
        parser.error("The complete trusted PostgreSQL binary directory is required")
    if os.name != "nt" and os.geteuid() == 0:
        parser.error("PostgreSQL test clusters must run as a non-root user")

    approved = Path(tempfile.gettempdir()) / "kilo"
    temp = Path(
        tempfile.mkdtemp(
            prefix="linklet-pg-test-", dir=approved if approved.is_dir() else None
        )
    )
    os.chmod(temp, 0o700)
    if os.name == "nt":
        account = subprocess.check_output(
            ["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True
        )
        sid = next(csv.reader(account.splitlines()))[1]
        result = subprocess.run(
            [
                "icacls.exe",
                str(temp),
                "/inheritance:r",
                "/grant:r",
                f"*{sid}:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                "Cannot protect the temporary PostgreSQL credential directory"
            )
    password = secrets.token_urlsafe(32)
    password_file = temp / "bootstrap-password"
    password_file.write_text(password + "\n", encoding="ascii")
    os.chmod(password_file, 0o600)
    data = temp / "data"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    process = None
    log = (temp / "postgres.log").open("wb")
    try:
        version = subprocess.check_output(
            [str(binaries["postgres"]), "--version"], text=True
        ).strip()
        print(f"Testing against {version}; isolated IPv4 loopback cluster.", flush=True)
        initialized = subprocess.run(
            [
                str(binaries["initdb"]),
                "-D",
                str(data),
                "-U",
                "linklet_test",
                "--encoding=UTF8",
                "--locale-provider=libc",
                "--locale=C",
                "--auth-host=scram-sha-256",
                "--auth-local=scram-sha-256",
                "--pwfile",
                str(password_file),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=90,
        )
        password_file.unlink()
        if initialized.returncode:
            raise RuntimeError("Isolated PostgreSQL initialization failed")
        process = subprocess.Popen(
            [
                str(binaries["postgres"]),
                "-D",
                str(data),
                "-h",
                "127.0.0.1",
                "-p",
                str(port),
                "-c",
                "unix_socket_directories=",
                "-c",
                "logging_collector=off",
                "-c",
                "log_destination=stderr",
                "-c",
                "timezone=UTC",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=ROOT,
        )
        deadline = time.monotonic() + 40
        while True:
            if process.poll() is not None:
                raise RuntimeError("Isolated PostgreSQL exited during startup")
            try:
                with psycopg.connect(
                    host="127.0.0.1",
                    port=port,
                    user="linklet_test",
                    password=password,
                    dbname="postgres",
                    connect_timeout=2,
                    autocommit=True,
                ) as connection:
                    connection.execute("CREATE DATABASE linklet_test")
                break
            except psycopg.OperationalError:
                if time.monotonic() > deadline:
                    raise RuntimeError(
                        "PostgreSQL did not accept authenticated connections"
                    ) from None
                time.sleep(0.2)
        url = f"postgresql+psycopg://linklet_test:{quote(password, safe='')}@127.0.0.1:{port}/linklet_test"
        env = os.environ.copy()
        env["LINKLET_ENV"] = "development"
        env["LINKLET_DATABASE_URL"] = url
        env["LINKLET_TEST_DATABASE_URL"] = url
        env["NODE_TLS_REJECT_UNAUTHORIZED"] = "1"
        print(
            "Authenticated SCRAM connection passed; running migration and authorization acceptance.",
            flush=True,
        )
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-c",
                "services/control-plane/pyproject.toml",
                *args.paths,
                "-q",
                "--tb=short",
            ],
            cwd=ROOT,
            env=env,
            check=False,
        )
        if result.returncode:
            args.keep = True
        return result.returncode
    except (OSError, RuntimeError, psycopg.Error, subprocess.SubprocessError) as error:
        args.keep = True
        print(
            f"PostgreSQL verification failed: {type(error).__name__}; inspect isolated diagnostics at {temp}",
            file=sys.stderr,
        )
        return 1
    finally:
        if process is not None and process.poll() is None:
            stopped = subprocess.run(
                [
                    str(binaries["pg_ctl"]),
                    "stop",
                    "-D",
                    str(data),
                    "-m",
                    "fast",
                    "-w",
                    "-t",
                    "30",
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=35,
            )
            if stopped.returncode:
                process.terminate()
            process.wait(timeout=15)
        log.close()
        if args.keep:
            print(
                f"Stopped isolated test cluster retained at {temp}; no production database was used."
            )
        else:
            shutil.rmtree(temp)


if __name__ == "__main__":
    raise SystemExit(main())
