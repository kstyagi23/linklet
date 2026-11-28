"""Conda-aware, bounded dependency preparation for the foreground launcher.

This module deliberately uses only the standard library. Commands never receive
launcher credentials, and failed commands never contribute output to an error.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import platform
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MIN_PYTHON = (3, 11)
MIN_NODE = "22.12.0"
MIN_NPM = "9.0.0"
MIN_UV = "0.8.0"
Runner = Callable[..., subprocess.CompletedProcess]


class DependencyError(RuntimeError):
    """An actionable dependency failure, without subprocess output or secrets."""

    def __init__(self, message: str, code: str = "dependency_missing"):
        super().__init__(message)
        self.code = code
        self.message = message


_PYTHON_PROBE = """
import json, platform, sys
print(json.dumps({
    'version': list(sys.version_info[:3]), 'prefix': sys.prefix,
    'executable': sys.executable,
    'markers': {
        'implementation_name': sys.implementation.name,
        'implementation_version': platform.python_version(), 'os_name': __import__('os').name,
        'platform_machine': platform.machine(), 'platform_release': platform.release(),
        'platform_system': platform.system(), 'platform_version': platform.version(),
        'python_full_version': platform.python_version(),
        'python_version': '.'.join(map(str, sys.version_info[:2])),
        'sys_platform': sys.platform, 'extra': ''
    }
}))
"""

_PACKAGE_PROBE = """
import importlib, importlib.metadata as metadata, json, sys
names = json.loads(sys.stdin.read())
versions = {}
for name in names:
    try:
        versions[name] = metadata.version(name)
    except metadata.PackageNotFoundError:
        versions[name] = None
project = {}
origin = None
try:
    distribution = metadata.distribution('linklet-control-plane')
    project = json.loads(distribution.read_text('direct_url.json') or '{}')
    origin = importlib.import_module('linklet_control').__file__
except Exception:
    pass
print(json.dumps({'versions': versions, 'project': project, 'import_path': origin}))
"""

_ESBUILD_PROBE = (
    "const e = require('esbuild'); "
    "const r = e.transformSync('let value: number = 1', {loader: 'ts'}); "
    "if (!r.code.includes('value = 1')) process.exit(1);"
)


def _read_only(options: dict) -> bool:
    return bool(
        options.get("no_install") or options.get("check_only") or options.get("help")
    )


def _child_env(options: dict | None = None) -> dict[str, str]:
    secret_names = {
        name.upper() for name in (options or {}).get("secret_env_names", [])
    }
    secret_names.add("INSECURE_PASS")
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in secret_names
        and not re.search(
            r"PASSWORD|TOKEN|SECRET|CREDENTIAL|(?:^|_)KEY(?:$|_)", key, re.IGNORECASE
        )
    }
    for key, value in list(env.items()):
        try:
            parsed = urllib.parse.urlsplit(value)
            if parsed.scheme and (
                parsed.username is not None or parsed.password is not None
            ):
                env.pop(key)
        except ValueError:
            pass
    for key in list(env):
        if key.upper().startswith(("PIP_", "UV_", "NPM_CONFIG_")):
            env.pop(key)
    for key in ("PYTHONHOME", "PYTHONPATH", "NODE_OPTIONS", "ESBUILD_BINARY_PATH"):
        env.pop(key, None)
    config_root = Path((options or {}).get("root_dir") or ROOT).resolve()
    global_npm_config = config_root / ".linklet/tools/isolated-global.npmrc"
    env.update(
        NODE_TLS_REJECT_UNAUTHORIZED="1",
        NPM_CONFIG_STRICT_SSL="true",
        NPM_CONFIG_IGNORE_SCRIPTS="true",
        NPM_CONFIG_USERCONFIG=os.devnull,
        NPM_CONFIG_GLOBALCONFIG=str(global_npm_config),
        UV_PYTHON_DOWNLOADS="never",
        UV_NO_PROGRESS="1",
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIP_CONFIG_FILE=os.devnull,
        RUSTUP_AUTO_INSTALL="0",
        PYTHON_MANAGER_AUTOMATIC_INSTALL="false",
    )
    return env


def _run(
    runner: Runner,
    argv: list[str],
    root: Path,
    env: dict[str, str],
    stage: str,
    *,
    input: str | None = None,
    timeout: int = 120,
    optional: bool = False,
) -> subprocess.CompletedProcess | None:
    try:
        result = runner(
            argv,
            cwd=str(root),
            env={
                key: value
                for key, value in env.items()
                if not key.upper().startswith("LINKLET_")
                and key.upper() != "INSECURE_PASS"
            },
            input=input,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if result.returncode == 0:
            return result
    except Exception:  # noqa: BLE001 - custom runners may embed credentials in arbitrary errors
        result = None
    if optional:
        return None
    code = (
        "installer_failed"
        if any(word in stage.lower() for word in ("install", "creation", "upgrade"))
        else "dependency_check_failed"
    )
    raise DependencyError(
        f"{stage} failed. Check tool availability and permissions, then retry.", code
    )


def _which(name: str, env: dict[str, str]) -> str | None:
    found = shutil.which(name, path=env.get("PATH", ""))
    return os.path.abspath(found) if found else None


def _same_path(left: str | Path, right: str | Path) -> bool:
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(
        os.path.realpath(right)
    )


def _python_at(prefix: Path) -> Path | None:
    for relative in ("python.exe", "bin/python", "Scripts/python.exe"):
        candidate = prefix / relative
        if candidate.is_file():
            return candidate
    return None


def _probe_python(
    command: list[str], runner: Runner, root: Path, env: dict
) -> dict | None:
    result = _run(
        runner,
        [*command, "-I", "-B", "-c", _PYTHON_PROBE],
        root,
        env,
        "Python inspection",
        optional=True,
    )
    try:
        report = json.loads(result.stdout) if result else {}
        version = report["version"]
        if not isinstance(version, list) or len(version) != 3:
            return None
        if not all(isinstance(part, int) and part >= 0 for part in version):
            return None
        if not isinstance(report.get("prefix"), str) or not isinstance(
            report.get("executable"), str
        ):
            return None
        return report
    except (ValueError, KeyError, TypeError):
        return None


def _select_python(
    options: dict, runner: Runner, root: Path, env: dict
) -> tuple[dict, bool]:
    override = options.get("python")
    if override is not None:
        override = os.path.expanduser(str(override))
        if "/" in override or "\\" in override:
            override = os.path.abspath(override)
    conda = os.environ.get("CONDA_PREFIX")
    active = bool(conda and not options.get("ignore_conda"))
    if active:
        prefix = Path(conda).expanduser()
        executable = _python_at(prefix)
        if (
            not prefix.is_dir()
            or not (prefix / "conda-meta").is_dir()
            or not executable
        ):
            raise DependencyError(
                "CONDA_PREFIX is not a valid Conda environment with Python. Activate the intended "
                "environment, or explicitly use --ignore-conda; it will not be silently ignored."
            )
        command = [str(executable if override is None else override)]
        report = _probe_python(command, runner, root, env)
        if not report or not _same_path(report["prefix"], prefix):
            raise DependencyError(
                "Selected Python does not belong to CONDA_PREFIX. Activate that environment or "
                "use --ignore-conda with an explicit Python selection."
            )
        if tuple(report["version"][:2]) < MIN_PYTHON:
            if _read_only(options) or not (
                options.get("upgrade_conda") and options.get("yes")
            ):
                raise DependencyError(
                    "Active Conda Python is older than 3.11. It is in use and will not be upgraded "
                    "without explicit --upgrade-conda --yes consent. Alternatively activate a "
                    "Python >=3.11 environment or use --ignore-conda."
                )
            conda_exe = os.environ.get("CONDA_EXE") or _which("conda", env)
            if not conda_exe:
                raise DependencyError(
                    "Conda is unavailable; upgrade this environment explicitly."
                )
            _run(
                runner,
                [conda_exe, "install", "--prefix", str(prefix), "python=3.11", "--yes"],
                root,
                env,
                "Explicit Conda Python upgrade",
                timeout=900,
            )
            report = _probe_python([str(executable)], runner, root, env)
            if (
                not report
                or tuple(report["version"][:2]) < MIN_PYTHON
                or not _same_path(report["prefix"], prefix)
            ):
                raise DependencyError(
                    "Conda Python upgrade did not provide Python >=3.11 in the selected environment."
                )
        display = "".join(
            character for character in str(prefix) if character.isprintable()
        )
        print(
            f"Using active Conda environment: {display} (additive dependency installs only)."
        )
        return report, True

    if options.get("ignore_conda"):
        for key in list(env):
            if key.startswith("CONDA_") or key == "_CE_CONDA" or key == "_CE_M":
                env.pop(key)
    commands = [[str(override)]] if override is not None else [[sys.executable]]
    if override is None:
        commands.extend(
            [
                [path]
                for name in ("python3", "python", "python3.11", "python3.12")
                if (path := _which(name, env))
            ]
        )
        if launcher := _which("py", env):
            commands.append([launcher, "-3"])
    for command in commands:
        report = _probe_python(command, runner, root, env)
        if report and tuple(report["version"][:2]) >= MIN_PYTHON:
            return report, False
    if override is not None:
        raise DependencyError(
            "Explicit --python must identify a working Python >=3.11 interpreter."
        )
    if _read_only(options):
        raise DependencyError(
            "Python >=3.11 is missing; read-only mode cannot install it."
        )
    ensure_system_packages(["python"], options, runner)
    for name in ("python3", "python", "python3.11", "python3.12"):
        if executable := _which(name, env):
            report = _probe_python([executable], runner, root, env)
            if report and tuple(report["version"][:2]) >= MIN_PYTHON:
                return report, False
    if launcher := _which("py", env):
        report = _probe_python([launcher, "-3.11"], runner, root, env)
        if report and tuple(report["version"][:2]) >= MIN_PYTHON:
            return report, False
    raise DependencyError(
        "The OS Python installation did not expose Python >=3.11. Reopen the shell after installation "
        "or select its interpreter with --python; no repeated installation will be attempted."
    )


def _version_key(value: str) -> tuple | None:
    match = re.fullmatch(
        r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?"
        r"(?:\.post(\d+))?(?:\.dev(\d+))?(?:\+[a-zA-Z0-9.-]+)?",
        value,
    )
    if not match:
        return None
    epoch, release, pre, pre_number, post, dev = match.groups()
    parts = tuple(map(int, release.split(".")))
    parts += (0,) * max(0, 8 - len(parts))
    phase = {"a": -3, "b": -2, "rc": -1}.get(pre, 0)
    if dev is not None and not pre and post is None:
        phase = -4
    return (
        int(epoch or 0),
        *parts,
        phase,
        int(pre_number or 0),
        int(post or 0),
        -1 if dev is not None else 0,
        int(dev or 0),
    )


def _satisfies(version: str, constraints: str) -> bool:
    value = _version_key(version)
    if value is None:
        return False
    for constraint in constraints.strip("() ").split(","):
        match = re.fullmatch(r"\s*(===|==|!=|~=|>=|<=|>|<)\s*([^\s]+)\s*", constraint)
        if not match:
            return False
        operator, required = match.groups()
        if operator == "===":
            okay = version == required
        elif required.endswith(".*") and operator in ("==", "!="):
            okay = version == required[:-2] or version.startswith(required[:-1])
            if operator == "!=":
                okay = not okay
        else:
            bound = _version_key(required)
            if bound is None:
                return False
            okay = {
                "==": value == bound,
                "!=": value != bound,
                ">=": value >= bound,
                "<=": value <= bound,
                ">": value > bound,
                "<": value < bound,
            }.get(operator)
            if operator == "~=":
                release = list(map(int, required.split(".")))
                if len(release) < 2:
                    return False
                upper = release[:-1]
                upper[-1] += 1
                okay = value >= bound and value < _version_key(
                    ".".join(map(str, upper))
                )
        if not okay:
            return False
    return True


def _marker_matches(marker: str, environment: dict) -> bool:
    if not marker:
        return True
    version_names = {"python_version", "python_full_version", "implementation_version"}

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Name) and node.id in environment:
            return environment[node.id]
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BoolOp):
            values = [evaluate(value) for value in node.values]
            if isinstance(node.op, ast.And):
                return all(values)
            if isinstance(node.op, ast.Or):
                return any(values)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = evaluate(node.left), evaluate(node.comparators[0])
            operator = node.ops[0]
            if isinstance(operator, (ast.In, ast.NotIn)):
                return (
                    (left in right)
                    if isinstance(operator, ast.In)
                    else (left not in right)
                )
            symbol = {
                ast.Eq: "==",
                ast.NotEq: "!=",
                ast.Lt: "<",
                ast.LtE: "<=",
                ast.Gt: ">",
                ast.GtE: ">=",
            }.get(type(operator))
            if symbol:
                operands = (node.left, node.comparators[0])
                if any(
                    isinstance(value, ast.Name) and value.id in version_names
                    for value in operands
                ):
                    return _satisfies(left, symbol + right)
                return {
                    "==": left == right,
                    "!=": left != right,
                    "<": left < right,
                    "<=": left <= right,
                    ">": left > right,
                    ">=": left >= right,
                }[symbol]
        raise ValueError("Unsupported requirement marker")

    try:
        return bool(evaluate(ast.parse(marker, mode="eval")))
    except (SyntaxError, ValueError, TypeError, KeyError):
        raise DependencyError(
            "The frozen dependency export contains an unsupported environment marker."
        ) from None


def _tool_version(
    command: list[str], minimum: str, runner: Runner, root: Path, env: dict
) -> bool:
    result = _run(
        runner,
        [*command, "--version"],
        root,
        env,
        "Tool version inspection",
        optional=True,
    )
    match = (
        re.search(r"\b(?:v)?(\d+\.\d+(?:\.\d+)?)(?![\d.])", result.stdout or "")
        if result
        else None
    )
    if not match or (
        match.end() < len(result.stdout) and result.stdout[match.end()] == "-"
    ):
        return False
    return _satisfies(match.group(1), ">=" + minimum)


def _private_dir(path: Path, root: Path) -> None:
    base = root / ".linklet" / "tools"
    try:
        path.relative_to(base)
    except ValueError:
        raise DependencyError(
            "Tool installations must stay inside the project's .linklet/tools directory."
        ) from None
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        if current.is_symlink() or current.resolve() != current:
            raise DependencyError(
                "Project tool directories must not be symlinks or junctions."
            )
        current.mkdir(mode=0o700, exist_ok=True)


def _write_cache(path: Path, content: str, root: Path) -> None:
    _private_dir(path.parent, root)
    if (
        path.is_symlink()
        or path.resolve() != path
        or (path.exists() and path.stat().st_nlink != 1)
    ):
        raise DependencyError(
            "Private dependency caches must not redirect writes or share external file links.",
            "unsafe_dependency_path",
        )
    descriptor, temporary = tempfile.mkstemp(prefix="cache-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            output.write(content)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _uv(
    python: str, tool_dir: Path, options: dict, runner: Runner, root: Path, env: dict
) -> list[str]:
    if (current := _which("uv", env)) and _tool_version(
        [current], MIN_UV, runner, root, env
    ):
        return [current, "--no-config"]
    prefix = tool_dir / "uv-venv"
    if prefix.is_symlink() or prefix.resolve() != prefix:
        raise DependencyError(
            "The private uv environment must not redirect installation into another environment."
        )
    tool_python = _python_at(prefix)
    report = None
    if tool_python:
        report = _probe_python([str(tool_python)], runner, root, env)
        if not report or not _same_path(report["prefix"], prefix):
            raise DependencyError(
                "The cached uv interpreter is not an isolated project tool environment; global pip will not be used."
            )
        command = [str(tool_python), "-I", "-B", "-m", "uv"]
        if _tool_version(command, MIN_UV, runner, root, env):
            return [*command, "--no-config"]
    if _read_only(options):
        raise DependencyError(
            "uv >=0.8 is missing; read-only mode cannot bootstrap it."
        )
    _private_dir(tool_dir, root)
    if not tool_python:
        if prefix.exists():
            raise DependencyError(
                "The private uv tool environment is incomplete; repair .linklet/tools/uv-venv."
            )
        _run(
            runner,
            [python, "-I", "-m", "venv", str(prefix)],
            root,
            env,
            "Private uv tool environment creation",
        )
        tool_python = _python_at(prefix)
        report = (
            _probe_python([str(tool_python)], runner, root, env)
            if tool_python
            else None
        )
    if not tool_python:
        raise DependencyError(
            "Python could not create the private uv environment; install its venv/ensurepip support."
        )
    if not report or not _same_path(report["prefix"], prefix):
        raise DependencyError(
            "The created uv interpreter did not select its private tool prefix; global pip will not be used."
        )
    _private_dir(tool_dir / "pip-cache", root)
    _run(
        runner,
        [
            str(tool_python),
            "-I",
            "-m",
            "pip",
            "install",
            "--isolated",
            "--no-input",
            "--index-url",
            "https://pypi.org/simple",
            "--cache-dir",
            str(tool_dir / "pip-cache"),
            "uv>=0.8,<1",
        ],
        root,
        env,
        "Private uv installation",
        timeout=600,
    )
    command = [str(tool_python), "-I", "-B", "-m", "uv"]
    if not _tool_version(command, MIN_UV, runner, root, env):
        raise DependencyError(
            "The private uv installation did not provide a supported uv version."
        )
    return [*command, "--no-config"]


def _digest(paths: list[Path]) -> str:
    digest = hashlib.sha256(b"linklet-dependencies-v1\0")
    for path in paths:
        digest.update(path.name.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _requirements(
    uv: list[str],
    project: Path,
    tool_dir: Path,
    options: dict,
    runner: Runner,
    root: Path,
    env: dict,
) -> tuple[str, Path]:
    digest = _digest([project / "pyproject.toml", project / "uv.lock"])
    destination = tool_dir / f"requirements-{digest}.txt"
    cache = tool_dir / "python-export.json"
    try:
        record = json.loads(cache.read_text(encoding="utf-8"))
        content = destination.read_text(encoding="utf-8")
        if (
            record["lock_digest"] == digest
            and record["requirements_sha256"]
            == hashlib.sha256(content.encode()).hexdigest()
        ):
            return content, destination
    except (OSError, ValueError, KeyError, TypeError):
        pass
    result = _run(
        runner,
        [
            *uv,
            "--no-cache",
            "--offline",
            "export",
            "--project",
            str(project),
            "--frozen",
            "--no-dev",
            "--no-emit-project",
            "--format",
            "requirements-txt",
        ],
        root,
        env,
        "Frozen Python dependency export",
    )
    content = result.stdout
    if not isinstance(content, str) or not content.strip():
        raise DependencyError(
            "uv did not export the committed frozen Python requirements."
        )
    if not _read_only(options):
        _private_dir(tool_dir, root)
        _write_cache(destination, content, root)
        _write_cache(
            cache,
            json.dumps(
                {
                    "lock_digest": digest,
                    "requirements_sha256": hashlib.sha256(content.encode()).hexdigest(),
                }
            ),
            root,
        )
    return content, destination


def _name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _required_versions(content: str, markers: dict) -> dict[str, str]:
    required = {}
    for line in content.replace("\\\r\n", "").replace("\\\n", "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        requirement, _, hashes = line.partition(" --hash=")
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?==([^;\s]+)\s*(?:;\s*(.+))?",
            requirement.strip(),
        )
        if not match or not re.search(r"sha256:[0-9a-fA-F]{64}(?:\s|$)", hashes):
            raise DependencyError(
                "Frozen Python requirements must be registry versions with SHA256 hashes."
            )
        name, version, marker = match.groups()
        if _marker_matches(marker or "", markers):
            name = _name(name)
            if name in required and required[name] != version:
                raise DependencyError(
                    "Frozen requirements resolve conflicting versions for this Python environment."
                )
            required[name] = version
    if not required:
        raise DependencyError(
            "The frozen Python dependency export contains no applicable dependencies."
        )
    return required


def _python_packages_valid(
    python: str,
    required: dict,
    manifest: dict,
    project: Path,
    markers: dict,
    runner: Runner,
    root: Path,
    env: dict,
) -> bool:
    names = sorted({*required, "linklet-control-plane"})
    result = _run(
        runner,
        [python, "-I", "-B", "-c", _PACKAGE_PROBE],
        root,
        env,
        "Python package inspection",
        input=json.dumps(names),
        optional=True,
    )
    try:
        report = json.loads(result.stdout) if result else {}
        versions = report["versions"]
        if any(versions.get(name) != version for name, version in required.items()):
            return False
        if versions.get("linklet-control-plane") != manifest["project"]["version"]:
            return False
        for dependency in manifest["project"]["dependencies"]:
            requirement, _, marker = dependency.partition(";")
            if not _marker_matches(marker.strip(), markers):
                continue
            match = re.fullmatch(
                r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)",
                requirement.strip(),
            )
            if not match or not _satisfies(
                versions.get(_name(match[1])) or "", match[2]
            ):
                return False
        provenance = report["project"]
        if not provenance.get("dir_info", {}).get("editable"):
            return False
        url = urllib.parse.urlsplit(provenance["url"])
        if url.scheme != "file" or url.netloc not in ("", "localhost"):
            return False
        editable = urllib.request.url2pathname(url.path)
        return _same_path(editable, project) and _same_path(
            report["import_path"], project / "src" / "linklet_control" / "__init__.py"
        )
    except (ValueError, KeyError, TypeError, OSError):
        return False


def _prepare_python(
    base: dict,
    active: bool,
    project: Path,
    uv: list[str],
    tool_dir: Path,
    options: dict,
    runner: Runner,
    root: Path,
    env: dict,
) -> tuple[str, str]:
    manifest = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    content, requirements = _requirements(
        uv, project, tool_dir, options, runner, root, env
    )
    required = _required_versions(content, base.get("markers", {}))
    prefix = Path(base["prefix"]) if active else project / ".venv"
    python = base["executable"] if active else str(_python_at(prefix) or "")
    if not active:
        if prefix.is_symlink() or prefix.resolve() != prefix:
            raise DependencyError(
                "The project .venv must not redirect installation into an unrelated environment."
            )
        env["UV_PROJECT_ENVIRONMENT"] = str(prefix)
        env.pop("VIRTUAL_ENV", None)
        if (prefix / "conda-meta").exists():
            raise DependencyError(
                "The project's .venv is a Conda environment; refusing to change its ownership/scope."
            )
        if not python:
            if _read_only(options):
                raise DependencyError(
                    "The control-plane project .venv is missing; read-only mode cannot create it."
                )
            if prefix.exists():
                raise DependencyError(
                    "The existing project .venv is incomplete; repair it explicitly before launch."
                )
            _run(
                runner,
                [*uv, "venv", "--python", base["executable"], str(prefix)],
                root,
                env,
                "Project Python environment creation",
            )
            python = str(_python_at(prefix) or "")
        report = _probe_python([python], runner, root, env) if python else None
        if (
            not report
            or tuple(report["version"][:2]) < MIN_PYTHON
            or not _same_path(report["prefix"], prefix)
        ):
            raise DependencyError(
                "The project .venv does not provide Python >=3.11 at its expected prefix."
            )
        required = _required_versions(content, report.get("markers", {}))
        markers = report.get("markers", {})
    else:
        markers = base.get("markers", {})
    for dependency in manifest["project"]["dependencies"]:
        requirement, _, marker = dependency.partition(";")
        if _marker_matches(marker.strip(), markers):
            match = re.fullmatch(
                r"([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(.*)",
                requirement.strip(),
            )
            if not match or not _satisfies(required.get(_name(match[1]), ""), match[2]):
                raise DependencyError(
                    "The project's dependencies and committed uv.lock disagree; update the lock explicitly before installing.",
                    "dependency_lock_mismatch",
                )
    if not _python_packages_valid(
        python, required, manifest, project, markers, runner, root, env
    ):
        if _read_only(options):
            raise DependencyError(
                "Required frozen Python packages or the current editable control-plane import are missing/incompatible."
            )
        _run(
            runner,
            [
                *uv,
                "pip",
                "install",
                "--python",
                python,
                "--no-deps",
                "-e",
                str(project),
                "-r",
                str(requirements),
            ],
            root,
            env,
            "Additive Python dependency installation",
            timeout=900,
        )
        if not _python_packages_valid(
            python, required, manifest, project, markers, runner, root, env
        ):
            raise DependencyError(
                "Python dependency installation did not pass version and editable-import verification."
            )
    return python, str(prefix)


class _VerifiedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        old = urllib.parse.urlsplit(request.full_url)
        new = urllib.parse.urlsplit(new_url)
        if (
            new.scheme != "https"
            or new.hostname != old.hostname
            or new.username
            or new.password
            or new.port not in (None, 443)
        ):
            raise DependencyError(
                "An official artifact download attempted an unsafe redirect."
            )
        return super().redirect_request(request, file, code, message, headers, new_url)


def _download(
    url: str, destination: Path | None = None, *, limit: int = 512_000_000
) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname
        not in {"nodejs.org", "static.rust-lang.org", "registry.npmjs.org"}
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
    ):
        raise DependencyError(
            "Dependency artifacts must come from the allowlisted official HTTPS origins."
        )
    try:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            _VerifiedRedirect(),
        )
        with opener.open(
            urllib.request.Request(url, headers={"User-Agent": "Linklet-launcher"}),
            timeout=60,
        ) as response:
            if urllib.parse.urlsplit(response.geturl()).scheme != "https":
                raise DependencyError("Dependency downloads require verified HTTPS.")
            output = destination.open("xb") if destination else io.BytesIO()
            with output:
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise DependencyError(
                            "The official dependency artifact exceeded its download size limit."
                        )
                    output.write(chunk)
                return b"" if destination else output.getvalue()
    except DependencyError:
        raise
    except Exception:  # noqa: BLE001 - never disclose network exception URLs/credentials
        raise DependencyError(
            "Official dependency download failed; check verified HTTPS connectivity.",
            "dependency_download_failed",
        ) from None


def _archive_path(name: str, destination: Path, expected_root: str) -> Path:
    parts = PurePosixPath(name).parts
    if (
        not parts
        or parts[0] != expected_root
        or name.startswith("/")
        or "\\" in name
        or any(
            part in ("..", ".") or ":" in part for part in name.rstrip("/").split("/")
        )
    ):
        raise DependencyError("The dependency archive contains an unsafe path.")
    if os.name == "nt" and any(
        part.endswith((".", " "))
        or re.fullmatch(
            r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part, re.IGNORECASE
        )
        for part in parts
    ):
        raise DependencyError(
            "The dependency archive contains an unsafe Windows device/alias path."
        )
    target = destination.joinpath(*parts)
    try:
        target.resolve().relative_to((destination / expected_root).resolve())
    except ValueError:
        raise DependencyError(
            "The dependency archive would escape its private extraction directory."
        ) from None
    return target


def _extract_archive(archive: Path, destination: Path, expected_root: str) -> Path:
    destination.mkdir(mode=0o700)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as source:
            entries = source.infolist()
            if (
                len(entries) > 100_000
                or sum(entry.file_size for entry in entries) > 2_000_000_000
            ):
                raise DependencyError(
                    "The dependency archive exceeds safe extraction limits."
                )
            names = set()
            for entry in entries:
                target = _archive_path(entry.filename, destination, expected_root)
                if (
                    target in names
                    or stat.S_ISLNK(entry.external_attr >> 16)
                    or entry.flag_bits & 1
                ):
                    raise DependencyError(
                        "The dependency ZIP contains a duplicate, symlink, or encrypted entry."
                    )
                names.add(target)
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with source.open(entry) as incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
    else:
        with tarfile.open(archive, "r:gz") as source:
            entries = source.getmembers()
            if (
                len(entries) > 100_000
                or sum(entry.size for entry in entries) > 2_000_000_000
            ):
                raise DependencyError(
                    "The dependency archive exceeds safe extraction limits."
                )
            paths = {}
            links = {}
            for entry in entries:
                target = _archive_path(entry.name, destination, expected_root)
                if target in paths or not (
                    entry.isfile() or entry.isdir() or entry.issym() or entry.islnk()
                ):
                    raise DependencyError(
                        "The dependency tar archive contains a duplicate or special entry."
                    )
                paths[target] = entry
                if entry.issym() or entry.islnk():
                    link = PurePosixPath(entry.linkname)
                    if (
                        link.is_absolute()
                        or "\\" in entry.linkname
                        or ":" in entry.linkname
                    ):
                        raise DependencyError(
                            "The dependency tar archive contains an unsafe link."
                        )
                    linked = (target.parent if entry.issym() else destination).joinpath(
                        *link.parts
                    )
                    linked = Path(os.path.abspath(linked))
                    try:
                        linked.resolve().relative_to(
                            (destination / expected_root).resolve()
                        )
                    except ValueError:
                        raise DependencyError(
                            "The dependency tar archive contains an escaping link."
                        ) from None
                    links[target] = linked
            for target, linked in links.items():
                seen = {target}
                while linked in links:
                    if linked in seen:
                        raise DependencyError(
                            "The dependency tar archive contains a symlink cycle."
                        )
                    seen.add(linked)
                    linked = links[linked]
            for target in paths:
                if any(parent in links for parent in target.parents):
                    raise DependencyError(
                        "Dependency archive entries may not be written through symlink parents."
                    )
            for target, entry in paths.items():
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    incoming = source.extractfile(entry)
                    if incoming is None:
                        raise DependencyError(
                            "The dependency tar archive has missing file contents."
                        )
                    with incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                    target.chmod(0o755 if entry.mode & 0o111 else 0o644)
            for target, linked in links.items():
                target.parent.mkdir(parents=True, exist_ok=True)
                entry = paths[target]
                if entry.islnk():
                    if not linked.is_file() or linked.is_symlink():
                        raise DependencyError(
                            "The dependency tar archive contains an invalid hardlink."
                        )
                    os.link(linked, target)
                else:
                    target.symlink_to(entry.linkname)
            for target in links:
                try:
                    resolved = target.resolve(strict=True)
                    resolved.relative_to((destination / expected_root).resolve())
                except (ValueError, OSError, RuntimeError):
                    raise DependencyError(
                        "The dependency tar archive contains an invalid or escaping symlink."
                    ) from None
    return destination / expected_root


def _node_platform() -> tuple[str, str, str]:
    system = platform.system()
    os_name = {"Windows": "win", "Darwin": "darwin", "Linux": "linux"}.get(system)
    machine = platform.machine().lower()
    arch = {
        "amd64": "x64",
        "x86_64": "x64",
        "x64": "x64",
        "arm64": "arm64",
        "aarch64": "arm64",
        "i386": "x86",
        "i686": "x86",
        "x86": "x86",
        "ppc64le": "ppc64le",
        "s390x": "s390x",
        "armv7l": "armv7l",
    }.get(machine)
    if not os_name or not arch:
        raise DependencyError(
            "No official portable Node distribution supports this OS/architecture."
        )
    tag = (
        f"win-{arch}-zip"
        if os_name == "win"
        else f"osx-{arch}-tar"
        if os_name == "darwin"
        else f"linux-{arch}"
    )
    return os_name, arch, tag


def _node_pair(directory: Path) -> tuple[Path, Path]:
    if platform.system() == "Windows":
        return directory / "node.exe", directory / "npm.cmd"
    return directory / "bin" / "node", directory / "bin" / "npm"


def npm_command(node: str, npm: str) -> list[str]:
    """Avoid Windows batch parsing while preserving the public npm path field."""
    if platform.system() == "Windows" and Path(npm).suffix.lower() in (".cmd", ".bat"):
        cli = Path(npm).parent / "node_modules/npm/bin/npm-cli.js"
        if not cli.is_file():
            raise DependencyError(
                "The npm batch shim has no corresponding npm-cli.js; select a complete Node/npm installation."
            )
        return [node, str(cli)]
    return [npm]


def _portable_node(
    tool_dir: Path, runner: Runner, root: Path, env: dict
) -> tuple[str, str]:
    os_name, arch, tag = _node_platform()
    index = json.loads(_download("https://nodejs.org/dist/index.json", limit=4_000_000))
    releases = [
        release
        for release in index
        if isinstance(release, dict)
        and re.fullmatch(r"v24\.\d+\.\d+", release.get("version", ""))
        and release.get("lts")
        and tag in release.get("files", [])
    ]
    if not releases:
        raise DependencyError(
            "The official Node index has no Node 24 LTS artifact for this OS/architecture."
        )
    release = max(releases, key=lambda item: _version_key(item["version"]))
    basename = f"node-{release['version']}-{os_name}-{arch}"
    filename = basename + (".zip" if os_name == "win" else ".tar.gz")
    base_url = f"https://nodejs.org/dist/{release['version']}/"
    manifest = _download(base_url + "SHASUMS256.txt", limit=4_000_000).decode("ascii")
    hashes = [
        line.split()[0]
        for line in manifest.splitlines()
        if len(line.split()) == 2 and line.split()[1].lstrip("*") == filename
    ]
    if len(hashes) != 1 or not re.fullmatch(r"[0-9a-fA-F]{64}", hashes[0]):
        raise DependencyError(
            "The official Node SHA256 manifest does not uniquely authenticate the selected archive."
        )
    _private_dir(tool_dir, root)
    destination = tool_dir / basename
    if destination.exists():
        raise DependencyError(
            "An incomplete private Node installation exists; repair that project tool directory explicitly."
        )
    with tempfile.TemporaryDirectory(prefix="node-", dir=tool_dir) as temporary:
        staging = Path(temporary)
        archive = staging / filename
        _download(base_url + filename, archive)
        if (
            hashlib.sha256(archive.read_bytes()).hexdigest().lower()
            != hashes[0].lower()
        ):
            raise DependencyError(
                "The downloaded Node archive failed official SHA256 verification; nothing was executed."
            )
        unpacked = _extract_archive(archive, staging / "unpacked", basename)
        node, npm = _node_pair(unpacked)
        if not node.is_file() or not npm.is_file():
            raise DependencyError(
                "The official Node archive lacks the expected Node/npm executables."
            )
        os.replace(unpacked, destination)
    node, npm = _node_pair(destination)
    env["PATH"] = str(node.parent) + os.pathsep + env.get("PATH", "")
    if not _tool_version([str(node)], MIN_NODE, runner, root, env) or not _tool_version(
        npm_command(str(node), str(npm)), MIN_NPM, runner, root, env
    ):
        raise DependencyError(
            "The verified portable Node/npm installation cannot run on this OS; check OS/libc support."
        )
    _write_cache(
        destination / ".linklet-node.json",
        json.dumps(
            {"version": release["version"], "archive_sha256": hashes[0].lower()}
        ),
        root,
    )
    return str(node), str(npm)


def _node_tools(
    tool_dir: Path, options: dict, runner: Runner, root: Path, env: dict
) -> tuple[str, str]:
    config = Path(env["NPM_CONFIG_GLOBALCONFIG"])
    if config.exists() and config.read_bytes():
        raise DependencyError(
            "The isolated npm config must be empty; no user/global npm configuration will be modified."
        )
    node = _which("node", env)
    npm = _which("npm.cmd" if platform.system() == "Windows" else "npm", env) or _which(
        "npm", env
    )
    candidates = [(node, npm)]
    if tool_dir.is_dir():
        candidates.extend(
            (str(pair[0]), str(pair[1]))
            for directory in sorted(tool_dir.glob("node-v24.*"), reverse=True)
            if (directory / ".linklet-node.json").is_file()
            for pair in [_node_pair(directory)]
        )
    for node, npm in candidates:
        if node and npm:
            candidate_env = env.copy()
            candidate_env["PATH"] = (
                str(Path(node).parent) + os.pathsep + env.get("PATH", "")
            )
            try:
                npm_argv = npm_command(node, npm)
            except DependencyError:
                continue
            if _tool_version(
                [node], MIN_NODE, runner, root, candidate_env
            ) and _tool_version(npm_argv, MIN_NPM, runner, root, candidate_env):
                env["PATH"] = candidate_env["PATH"]
                return node, npm
    if _read_only(options):
        raise DependencyError(
            "Dashboard requires working Node >=22.12 and npm >=9; read-only mode cannot install them."
        )
    return _portable_node(tool_dir, runner, root, env)


def _npm_platform_matches(record: dict) -> bool:
    os_name = {"Windows": "win32", "Darwin": "darwin", "Linux": "linux"}.get(
        platform.system()
    )
    arch = _node_platform()[1]
    arch = (
        "ia32"
        if arch == "x86"
        else "arm"
        if arch == "armv7l"
        else "ppc64"
        if arch == "ppc64le"
        else arch
    )
    libc = "musl" if platform.libc_ver()[0] == "musl" else "glibc"
    for key, current in (("os", os_name), ("cpu", arch), ("libc", libc)):
        restrictions = record.get(key, [])
        positives = [value for value in restrictions if not value.startswith("!")]
        if "!" + current in restrictions or (positives and current not in positives):
            return False
    return True


def _npm_metadata_valid(root: Path, lock: dict) -> bool:
    try:
        hidden = json.loads(
            (root / "node_modules" / ".package-lock.json").read_text(encoding="utf-8")
        )
        for key, record in lock["packages"].items():
            if not key.startswith("node_modules/") or not _npm_platform_matches(record):
                continue
            installed = json.loads(
                (root / key / "package.json").read_text(encoding="utf-8")
            )
            if record.get("link"):
                if not _same_path(root / key, root / record["resolved"]):
                    return False
                continue
            if installed.get("version") != record["version"]:
                return False
            actual = hidden["packages"][key]
            if actual.get("version") != record["version"] or actual.get(
                "integrity"
            ) != record.get("integrity"):
                return False
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _trusted_esbuild_install(lock: dict, root: Path) -> Path:
    try:
        record = lock["packages"]["node_modules/esbuild"]
        version = record["version"]
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError
        expected_url = f"https://registry.npmjs.org/esbuild/-/esbuild-{version}.tgz"
        if record["resolved"] != expected_url:
            raise ValueError
        algorithm, encoded = record["integrity"].split("-", 1)
        if algorithm not in ("sha512", "sha256"):
            raise ValueError
        expected_hash = base64.b64decode(encoded, validate=True)
        directory = root / "node_modules" / "esbuild"
        if directory.is_symlink() or directory.resolve() != directory:
            raise ValueError
        package = json.loads((directory / "package.json").read_text(encoding="utf-8"))
        if (
            package["version"] != version
            or package["scripts"]["postinstall"] != "node install.js"
        ):
            raise ValueError
        script = directory / "install.js"
        if script.is_symlink() or not _same_path(script.parent, directory):
            raise ValueError
        archive = _download(expected_url, limit=20_000_000)
        if hashlib.new(algorithm, archive).digest() != expected_hash:
            raise DependencyError(
                "The esbuild repair artifact failed the committed lock's integrity check."
            )
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for name in ("install.js", "package.json"):
                entry = tar.getmember("package/" + name)
                if not entry.isfile() or entry.size > 2_000_000:
                    raise ValueError
                trusted = tar.extractfile(entry)
                if trusted is None or trusted.read() != (directory / name).read_bytes():
                    raise ValueError
        os_name, arch, _ = _node_platform()
        os_name = "win32" if os_name == "win" else os_name
        arch = (
            "ia32"
            if arch == "x86"
            else "arm"
            if arch == "armv7l"
            else "ppc64"
            if arch == "ppc64le"
            else arch
        )
        binary_package = f"node_modules/@esbuild/{os_name}-{arch}"
        binary_record = lock["packages"][binary_package]
        binary = (
            root
            / binary_package
            / ("esbuild.exe" if os_name == "win32" else "bin/esbuild")
        )
        if (
            binary_record["version"] != version
            or not binary.is_file()
            or binary.is_symlink()
        ):
            raise DependencyError(
                "Install the locked optional esbuild platform binary before repair; fallback lifecycle downloads are forbidden."
            )
        return script
    except DependencyError:
        raise
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError):
        raise DependencyError(
            "Only the exact esbuild postinstall script authenticated by package-lock.json may run."
        ) from None


def _prepare_dashboard(
    node: str,
    npm: str,
    tool_dir: Path,
    options: dict,
    runner: Runner,
    root: Path,
    env: dict,
) -> None:
    lock_path, package_path = root / "package-lock.json", root / "package.json"
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    package = json.loads(package_path.read_text(encoding="utf-8"))
    if lock.get("lockfileVersion", 0) < 2 or not isinstance(lock.get("packages"), dict):
        raise DependencyError(
            "Dashboard installation requires a committed npm integrity lockfile."
        )
    for key in ("dependencies", "devDependencies"):
        if package.get(key, {}) != lock["packages"][""].get(key, {}):
            raise DependencyError(
                "package.json and its committed lock disagree; update the lock explicitly."
            )
    for key, record in lock["packages"].items():
        if key and not key.startswith("node_modules/"):
            workspace = json.loads(
                (root / key / "package.json").read_text(encoding="utf-8")
            )
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                if workspace.get(group, {}) != record.get(group, {}):
                    raise DependencyError(
                        "A workspace package.json and the committed npm lock disagree; update the lock explicitly."
                    )
    for key, record in lock["packages"].items():
        if key.startswith("node_modules/") and not record.get("link"):
            parsed = urllib.parse.urlsplit(record.get("resolved", ""))
            if (
                parsed.scheme != "https"
                or parsed.hostname != "registry.npmjs.org"
                or not record.get("integrity")
            ):
                raise DependencyError(
                    "The npm lock must authenticate registry packages over official HTTPS."
                )
    valid = _npm_metadata_valid(root, lock)
    if not valid:
        if _read_only(options):
            raise DependencyError(
                "Dashboard npm dependencies are missing or do not match the integrity lock."
            )
        _private_dir(tool_dir, root)
        _private_dir(tool_dir / "npm-cache", root)
        node_modules = root / "node_modules"
        if node_modules.is_symlink() or node_modules.resolve() != node_modules:
            raise DependencyError(
                "npm ci must not modify a redirected external node_modules directory."
            )
        _run(
            runner,
            [
                *npm_command(node, npm),
                "ci",
                "--ignore-scripts",
                "--include=dev",
                "--include=optional",
                "--no-audit",
                "--no-fund",
                "--strict-ssl=true",
                "--registry=https://registry.npmjs.org",
                "--cache",
                str(tool_dir / "npm-cache"),
            ],
            root,
            env,
            "Locked dashboard dependency installation",
            timeout=900,
        )
        if not _npm_metadata_valid(root, lock):
            raise DependencyError(
                "npm ci did not provide the required locked dashboard package versions."
            )
    if not _run(
        runner,
        [node, "-e", _ESBUILD_PROBE],
        root,
        env,
        "esbuild transform verification",
        optional=True,
    ):
        if _read_only(options):
            raise DependencyError(
                "Dashboard esbuild transform is unavailable; read-only mode cannot repair it."
            )
        script = _trusted_esbuild_install(lock, root)
        repair_env = env.copy()
        repair_env["NPM_CONFIG_OFFLINE"] = "true"
        _run(
            runner,
            [node, str(script)],
            root,
            repair_env,
            "Verified esbuild-only postinstall",
            timeout=120,
        )
        _run(
            runner,
            [node, "-e", _ESBUILD_PROBE],
            root,
            env,
            "Repaired esbuild transform verification",
        )
    if not _read_only(options):
        paths = [package_path, lock_path]
        paths.extend(
            root / key / "package.json"
            for key in lock["packages"]
            if key
            and not key.startswith("node_modules/")
            and (root / key / "package.json").is_file()
        )
        _private_dir(tool_dir, root)
        _write_cache(
            tool_dir / "dashboard-dependencies.json",
            json.dumps({"lock_digest": _digest(paths)}),
            root,
        )


_SYSTEM_PACKAGES = {
    "apt-get": {
        "python": ["python3", "python3-venv"],
        "compiler": ["build-essential"],
        "pkg-config": ["pkg-config"],
        "cmake": ["cmake"],
        "wireguard-tools": ["wireguard-tools"],
        "iproute2": ["iproute2"],
        "nftables": ["nftables"],
        "procps": ["procps"],
        "util-linux": ["util-linux"],
        "systemd": ["systemd"],
        "docker": ["docker.io"],
    },
    "dnf": {
        "python": ["python3"],
        "compiler": ["gcc", "gcc-c++", "make"],
        "pkg-config": ["pkgconf-pkg-config"],
        "cmake": ["cmake"],
        "wireguard-tools": ["wireguard-tools"],
        "iproute2": ["iproute"],
        "nftables": ["nftables"],
        "procps": ["procps-ng"],
        "util-linux": ["util-linux"],
        "systemd": ["systemd"],
        "docker": ["moby-engine", "docker-cli"],
    },
    "pacman": {
        "python": ["python"],
        "compiler": ["base-devel"],
        "pkg-config": ["pkgconf"],
        "cmake": ["cmake"],
        "wireguard-tools": ["wireguard-tools"],
        "iproute2": ["iproute2"],
        "nftables": ["nftables"],
        "procps": ["procps-ng"],
        "util-linux": ["util-linux"],
        "systemd": ["systemd"],
        "docker": ["docker"],
    },
    "zypper": {
        "python": ["python311", "python311-pip"],
        "compiler": ["gcc", "gcc-c++", "make"],
        "pkg-config": ["pkg-config"],
        "cmake": ["cmake"],
        "wireguard-tools": ["wireguard-tools"],
        "iproute2": ["iproute2"],
        "nftables": ["nftables"],
        "procps": ["procps"],
        "util-linux": ["util-linux"],
        "systemd": ["systemd"],
        "docker": ["docker"],
    },
    "apk": {
        "python": ["python3", "py3-pip"],
        "compiler": ["build-base"],
        "pkg-config": ["pkgconf"],
        "cmake": ["cmake"],
        "wireguard-tools": ["wireguard-tools"],
        "iproute2": ["iproute2"],
        "nftables": ["nftables"],
        "procps": ["procps"],
        "util-linux": ["util-linux"],
        "docker": ["docker"],
    },
}
_SYSTEM_PACKAGES["yum"] = _SYSTEM_PACKAGES["dnf"]


def ensure_system_packages(
    packages: list[str], options: dict, runner: Runner = subprocess.run
) -> None:
    """Install only allowlisted prerequisite families from an existing OS package manager.

    No package repository, service, daemon, global configuration, or forwarding
    setting is created here. The caller must recheck its actual prerequisites.
    """
    requested = list(dict.fromkeys(packages))
    allowed = {name for mapping in _SYSTEM_PACKAGES.values() for name in mapping}
    if any(name not in allowed for name in requested):
        raise DependencyError(
            "The requested system dependency is not an allowlisted launcher prerequisite."
        )
    if not requested:
        return
    if _read_only(options) or options.get("no_system_install"):
        raise DependencyError(
            "Missing system prerequisites: "
            + ", ".join(requested)
            + ". This mode forbids system installation."
        )
    if not options.get("yes"):
        raise DependencyError(
            "Missing system prerequisites: "
            + ", ".join(requested)
            + ". Required system prerequisites need explicit --yes consent for OS package/license/permission changes; "
            "install them manually or rerun with that consent."
        )
    root = Path(options.get("root_dir") or ROOT).resolve()
    env = _child_env(options)
    system = platform.system()
    if system == "Windows":
        winget = _which("winget", env)
        if not winget or any(name not in ("python", "docker") for name in requested):
            raise DependencyError(
                "Install the required Windows prerequisites through the official OS package manager."
            )
        for name in requested:
            package = (
                "Python.Python.3.11" if name == "python" else "Docker.DockerDesktop"
            )
            command = [
                winget,
                "install",
                "--id",
                package,
                "--exact",
                "--source",
                "winget",
                "--accept-source-agreements",
                "--accept-package-agreements",
                "--disable-interactivity",
            ]
            if name == "python":
                command.extend(["--scope", "user"])
            _run(
                runner,
                command,
                root,
                env,
                "Consented Windows prerequisite installation",
                timeout=1200,
            )
        return
    if system == "Darwin":
        brew = _which("brew", env)
        if not brew or any(name not in ("python", "docker") for name in requested):
            raise DependencyError(
                "Install the required macOS prerequisites with the official OS tooling/Homebrew."
            )
        for name in requested:
            command = (
                [brew, "install", "python@3.11"]
                if name == "python"
                else [brew, "install", "--cask", "docker"]
            )
            _run(
                runner,
                command,
                root,
                env,
                "Consented macOS prerequisite installation",
                timeout=1200,
            )
        return
    if system != "Linux":
        raise DependencyError(
            "Automatic system prerequisite installation is unsupported on this OS."
        )
    for manager, mapping in _SYSTEM_PACKAGES.items():
        executable = _which(manager, env)
        if not executable:
            continue
        if any(name not in mapping for name in requested):
            raise DependencyError(
                "The installed OS package manager does not provide this prerequisite family."
            )
        names = list(
            dict.fromkeys(package for name in requested for package in mapping[name])
        )
        prefix = []
        if getattr(os, "geteuid", lambda: 1)() != 0:
            sudo = _which("sudo", env)
            if not sudo:
                raise DependencyError(
                    "System packages require administrator permission; install them explicitly."
                )
            prefix = [sudo, "-n"]
        arguments = {
            "apt-get": ["install", "-y"],
            "dnf": ["install", "-y"],
            "yum": ["install", "-y"],
            "pacman": ["-S", "--needed", "--noconfirm"],
            "zypper": ["--non-interactive", "install"],
            "apk": ["add"],
        }[manager]
        _run(
            runner,
            [*prefix, executable, *arguments, *names],
            root,
            env,
            "Consented OS prerequisite installation (authorize sudo beforehand if needed)",
            timeout=1200,
        )
        return
    raise DependencyError(
        "No supported trusted OS package manager is available; install the prerequisites manually."
    )


def _prepare_cargo(
    tool_dir: Path, options: dict, runner: Runner, root: Path, env: dict
) -> str:
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    minimum = workspace["workspace"]["package"].get("rust-version", "1.89")
    missing = []
    for name, family in (
        ("cc", "compiler"),
        ("make", "compiler"),
        ("pkg-config", "pkg-config"),
        ("cmake", "cmake"),
    ):
        executable = _which(name, env)
        if not executable or not _run(
            runner,
            [executable, "--version"],
            root,
            env,
            "Native compiler inspection",
            optional=True,
        ):
            missing.append(family)
    if missing:
        ensure_system_packages(missing, options, runner)
        for name in ("cc", "make", "pkg-config", "cmake"):
            executable = _which(name, env)
            if not executable or not _run(
                runner,
                [executable, "--version"],
                root,
                env,
                "Installed compiler inspection",
                optional=True,
            ):
                raise DependencyError(
                    "Native Rust compiler prerequisites are still unavailable after the OS installation."
                )
    cargo, rustc = _which("cargo", env), _which("rustc", env)
    if (
        cargo
        and rustc
        and _tool_version([cargo], minimum, runner, root, env)
        and _tool_version([rustc], minimum, runner, root, env)
    ):
        return cargo
    toolchain = minimum if minimum.count(".") == 2 else minimum + ".0"
    rust_env = env.copy()
    rust_env.update(
        RUSTUP_HOME=str(tool_dir / "rustup"),
        CARGO_HOME=str(tool_dir / "cargo"),
        RUSTUP_TOOLCHAIN=toolchain,
        RUSTUP_DIST_SERVER="https://static.rust-lang.org",
        RUSTUP_UPDATE_ROOT="https://static.rust-lang.org/rustup",
    )
    if any(
        path.resolve() != path for path in (tool_dir / "cargo", tool_dir / "rustup")
    ):
        raise DependencyError(
            "Private Rust tool directories must not redirect writes into another environment."
        )
    cargo_path = tool_dir / "cargo" / "bin" / "cargo"
    rustc_path = tool_dir / "cargo" / "bin" / "rustc"
    if (
        cargo_path.is_file()
        and rustc_path.is_file()
        and _tool_version([str(cargo_path)], minimum, runner, root, rust_env)
        and _tool_version([str(rustc_path)], minimum, runner, root, rust_env)
    ):
        env.update(rust_env)
        env["PATH"] = str(cargo_path.parent) + os.pathsep + env.get("PATH", "")
        return str(cargo_path)
    if _read_only(options):
        raise DependencyError(
            f"Native worker requires Cargo/rustc >={minimum}; read-only mode cannot install a toolchain."
        )
    machine = platform.machine().lower()
    arch = {
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
    }.get(machine)
    libc = "musl" if platform.libc_ver()[0] == "musl" else "gnu"
    if not arch:
        raise DependencyError(
            "Official private rustup bootstrap is unsupported on this Linux architecture."
        )
    _private_dir(tool_dir, root)
    _private_dir(tool_dir / "cargo", root)
    _private_dir(tool_dir / "rustup", root)
    rustup = tool_dir / "cargo" / "bin" / "rustup"
    if not rustup.is_file():
        url = f"https://static.rust-lang.org/rustup/dist/{arch}-unknown-linux-{libc}/rustup-init"
        checksum = _download(url + ".sha256", limit=1024).decode("ascii").split()[0]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
            raise DependencyError("Official rustup SHA256 metadata is invalid.")
        with tempfile.TemporaryDirectory(prefix="rustup-", dir=tool_dir) as temporary:
            installer = Path(temporary) / "rustup-init"
            _download(url, installer, limit=40_000_000)
            if (
                hashlib.sha256(installer.read_bytes()).hexdigest().lower()
                != checksum.lower()
            ):
                raise DependencyError(
                    "The official rustup installer failed SHA256 verification; nothing was executed."
                )
            installer.chmod(0o700)
            _run(
                runner,
                [
                    str(installer),
                    "-y",
                    "--no-modify-path",
                    "--profile",
                    "minimal",
                    "--default-toolchain",
                    "none",
                ],
                root,
                rust_env,
                "Private rustup installation",
                timeout=900,
            )
    _run(
        runner,
        [
            str(rustup),
            "toolchain",
            "install",
            toolchain,
            "--profile",
            "minimal",
            "--no-self-update",
        ],
        root,
        rust_env,
        "Private workspace Rust toolchain installation",
        timeout=1200,
    )
    if not _tool_version(
        [str(cargo_path)], minimum, runner, root, rust_env
    ) or not _tool_version([str(rustc_path)], minimum, runner, root, rust_env):
        raise DependencyError(
            "The private Rust toolchain failed Cargo/rustc version verification."
        )
    env.update(rust_env)
    env["PATH"] = str(cargo_path.parent) + os.pathsep + env.get("PATH", "")
    return str(cargo_path)


def _prepare_docker(options: dict, runner: Runner, root: Path, env: dict) -> str:
    docker = _which("docker", env)
    if not docker:
        candidates = (
            [Path("C:/Program Files/Docker/Docker/resources/bin/docker.exe")]
            if platform.system() == "Windows"
            else [
                Path("/Applications/Docker.app/Contents/Resources/bin/docker"),
                Path("/usr/local/bin/docker"),
            ]
        )
        docker = next((str(path) for path in candidates if path.is_file()), None)
    if not docker:
        ensure_system_packages(["docker"], options, runner)
        docker = _which("docker", env)
        if not docker:
            docker = next((str(path) for path in candidates if path.is_file()), None)
    if not docker or not _run(
        runner, [docker, "--version"], root, env, "Docker CLI inspection", optional=True
    ):
        raise DependencyError(
            "Docker CLI remains unavailable. Complete installation/reboot and reopen the shell before retrying."
        )
    result = _run(
        runner,
        [docker, "info", "--format", "{{json .OSType}}"],
        root,
        env,
        "Docker Linux engine inspection",
        optional=True,
    )
    try:
        linux = bool(result and json.loads(result.stdout) == "linux")
    except (ValueError, TypeError):
        linux = False
    if not linux:
        raise DependencyError(
            "A running Docker Linux engine is required for this worker. Start Docker Desktop/its existing daemon, "
            "enable Linux containers/virtualization, and complete any required reboot before retrying. "
            "The launcher will not start a system daemon or repeatedly install/poll it."
        )
    return docker


def prepare_dependencies(options: dict, runner: Runner = subprocess.run) -> dict:
    """Verify/install the exact launcher dependencies, returning its process context.

    Active Conda is authoritative unless explicitly ignored. Python dependency
    installation is always additive and targets the chosen interpreter directly;
    neither uv sync nor pip sync is used, including for an active environment.
    """
    try:
        root = Path(options.get("root_dir") or ROOT).resolve()
        project = root / "services" / "control-plane"
        if (
            not (project / "pyproject.toml").is_file()
            or not (project / "uv.lock").is_file()
        ):
            raise DependencyError(
                "The control-plane project and committed uv.lock are required."
            )
        tool_dir = Path(options.get("tool_dir") or root / ".linklet" / "tools")
        if not tool_dir.is_absolute():
            tool_dir = root / tool_dir
        tool_dir = Path(os.path.abspath(tool_dir))
        if (
            not tool_dir.is_relative_to(root / ".linklet" / "tools")
            or tool_dir.resolve() != tool_dir
        ) or any(
            parent.is_symlink()
            for parent in (tool_dir, *tool_dir.parents)
            if parent.is_relative_to(root)
        ):
            raise DependencyError(
                "Private tool_dir must remain inside the nonsymlink project .linklet/tools directory."
            )
        environment = options.get("environment") or "development"
        if environment not in ("development", "production"):
            raise DependencyError(
                "Launcher environment must be development or production."
            )
        backend = options.get("worker_backend") or "auto"
        if backend not in ("auto", "native", "docker"):
            raise DependencyError("Worker backend must be auto, native, or docker.")
        if options.get("wg") and backend == "native" and platform.system() != "Linux":
            raise DependencyError(
                "Native WireGuard workers are Linux-only; use the Docker Linux backend on Windows/macOS."
            )
        env = _child_env(options)
        env["LINKLET_ENV"] = environment
        env["UV_CACHE_DIR"] = str(tool_dir / "uv-cache")
        if not _read_only(options):
            _private_dir(tool_dir / "uv-cache", root)
        base, active = _select_python(options, runner, root, env)
        uv = _uv(base["executable"], tool_dir, options, runner, root, env)
        python, prefix = _prepare_python(
            base, active, project, uv, tool_dir, options, runner, root, env
        )
        node = npm = cargo = docker = None
        if not options.get("api_only"):
            node, npm = _node_tools(tool_dir, options, runner, root, env)
            _prepare_dashboard(node, npm, tool_dir, options, runner, root, env)
        if options.get("wg"):
            if backend == "native" or (
                backend == "auto" and platform.system() == "Linux"
            ):
                cargo = _prepare_cargo(tool_dir, options, runner, root, env)
            else:
                docker = _prepare_docker(options, runner, root, env)
        return {
            "python": python,
            "uv_command": uv,
            "npm": npm,
            "node": node,
            "cargo_path": cargo,
            "docker_path": docker,
            "env": env,
            "conda_active": active,
            "environment_prefix": prefix,
        }
    except DependencyError:
        raise
    except Exception:  # noqa: BLE001 - sanitize filesystem/parser/custom-runner failures
        raise DependencyError(
            "Dependency preparation failed; check the committed dependency metadata and private tool paths.",
            "dependency_preparation_failed",
        ) from None
