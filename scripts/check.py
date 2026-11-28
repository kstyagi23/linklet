"""Run the portable Linklet validation suite without activating any VPN."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--desktop-shell",
        action="store_true",
        help="Also check Tauri (native GUI SDKs required)",
    )
    args = parser.parse_args()
    env = os.environ.copy()
    env["NODE_TLS_REJECT_UNAUTHORIZED"] = "1"
    commands = [
        [
            "uv",
            "run",
            "--project",
            "services/control-plane",
            "ruff",
            "check",
            "services/control-plane",
        ],
        [
            "uv",
            "run",
            "--project",
            "services/control-plane",
            "ruff",
            "format",
            "--check",
            "services/control-plane",
        ],
        [
            "uv",
            "run",
            "--project",
            "services/control-plane",
            "pytest",
            "services/control-plane/tests",
        ],
        [
            "uv",
            "run",
            "--project",
            "services/control-plane",
            "pytest",
            "tests/interop",
            "tests/tooling",
        ],
        [
            "uv",
            "run",
            "--project",
            "services/control-plane",
            "python",
            "scripts/generate_contract_fixtures.py",
            "--check",
        ],
        ["cargo", "fmt", "--all", "--check"],
        [
            "cargo",
            "clippy",
            "-p",
            "linklet-core",
            "-p",
            "linklet-node",
            "-p",
            "linklet-connect",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        [
            "cargo",
            "test",
            "-p",
            "linklet-core",
            "-p",
            "linklet-node",
            "-p",
            "linklet-connect",
            "--locked",
        ],
        ["npm", "run", "build"],
        ["npm", "run", "test"],
    ]
    if args.desktop_shell:
        commands.append(
            [
                "cargo",
                "check",
                "--manifest-path",
                "apps/connect/src-tauri/Cargo.toml",
                "--locked",
            ]
        )
    for command in commands:
        name = command[0] + (".cmd" if os.name == "nt" and command[0] == "npm" else "")
        executable = shutil.which(name)
        if not executable:
            print(f"Required tool not found: {name}", file=sys.stderr)
            return 2
        print("Running " + " ".join(command), flush=True)
        result = subprocess.run(
            [executable, *command[1:]], cwd=ROOT, env=env, check=False
        )
        if result.returncode:
            return result.returncode
    print("Portable validation passed. No native tunnel was installed or activated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
