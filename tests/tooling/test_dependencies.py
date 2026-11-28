"""Dependency/argv regressions. Every installer and network download is mocked."""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REAL_PYTHON = sys.executable
HASH = "a" * 64
SECRET = 'test-only credential "with spaces" & $not-expanded'


def load_dependencies():
    spec = importlib.util.spec_from_file_location(
        "launcher_dependencies_test", ROOT / "scripts/dependencies.py"
    )
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def tar_bytes(entries: list[tuple[str, bytes | str, str]]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as tar:
        for name, value, kind in entries:
            info = tarfile.TarInfo(name)
            info.mode = 0o755
            if kind == "file":
                assert isinstance(value, bytes)
                info.size = len(value)
                tar.addfile(info, io.BytesIO(value))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = str(value)
                tar.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = str(value)
                tar.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tar.addfile(info)
    return output.getvalue()


class FakeTools:
    def __init__(self, module, root: Path):
        self.module = module
        self.root = root
        self.project = root / "services/control-plane"
        self.prefix = root / "system-python"
        self.base_python = str(self.prefix / "python.exe")
        self.python_version = [3, 11, 9]
        self.prefix_override = None
        self.metadata_version = "1.5"
        self.editable = True
        self.import_matches = True
        self.installed_python = True
        self.uv_version = "0.12.0"
        self.node_version = "22.12.0"
        self.npm_version = "10.9.0"
        self.cargo_version = "1.89.0"
        self.rustc_version = "1.89.0"
        self.docker_os = "linux"
        self.esbuild_failures = 0
        self.calls = []
        self.paths = {
            name: str(root / "fake-bin" / name)
            for name in (
                "uv",
                "node",
                "npm",
                "npm.cmd",
                "cargo",
                "rustc",
                "cc",
                "make",
                "pkg-config",
                "cmake",
                "docker",
            )
        }
        npm_cli = root / "fake-bin/node_modules/npm/bin/npm-cli.js"
        npm_cli.parent.mkdir(parents=True)
        npm_cli.write_text("// mock npm CLI", encoding="utf-8")
        self.requirements = "demo==1.5 \\\n" + f"    --hash=sha256:{HASH}\n"
        self._write_python(self.project / ".venv")
        (root / "Cargo.toml").write_text(
            '[workspace.package]\nrust-version = "1.89"\n', encoding="utf-8"
        )
        self.package_json = {
            "name": "esbuild",
            "version": "0.28.2",
            "scripts": {"postinstall": "node install.js"},
        }
        self.script = b"// authenticated test-only esbuild installer\n"
        self.esbuild_archive = tar_bytes(
            [
                ("package/install.js", self.script, "file"),
                (
                    "package/package.json",
                    json.dumps(self.package_json).encode(),
                    "file",
                ),
            ]
        )
        integrity = (
            "sha512-"
            + base64.b64encode(hashlib.sha512(self.esbuild_archive).digest()).decode()
        )
        self.lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"devDependencies": {"esbuild": "0.28.2"}},
                "node_modules/esbuild": {
                    "version": "0.28.2",
                    "resolved": "https://registry.npmjs.org/esbuild/-/esbuild-0.28.2.tgz",
                    "integrity": integrity,
                    "hasInstallScript": True,
                },
                "node_modules/@esbuild/win32-x64": {
                    "version": "0.28.2",
                    "os": ["win32"],
                    "cpu": ["x64"],
                    "optional": True,
                    "resolved": "https://registry.npmjs.org/@esbuild/win32-x64/-/win32-x64-0.28.2.tgz",
                    "integrity": "sha512-" + "YQ==",
                },
            },
        }
        (root / "package.json").write_text(
            json.dumps({"devDependencies": {"esbuild": "0.28.2"}}), encoding="utf-8"
        )
        self.write_lock()
        self.write_node_tree()

    def _write_python(self, prefix: Path):
        prefix.mkdir(parents=True, exist_ok=True)
        (prefix / "python.exe").write_text("mock interpreter", encoding="utf-8")

    def write_lock(self):
        (self.root / "package-lock.json").write_text(
            json.dumps(self.lock), encoding="utf-8"
        )

    def write_node_tree(self):
        node_modules = self.root / "node_modules"
        node_modules.mkdir(exist_ok=True)
        (node_modules / ".package-lock.json").write_text(
            json.dumps(self.lock), encoding="utf-8"
        )
        for key, record in self.lock["packages"].items():
            if not key:
                continue
            directory = self.root / key
            directory.mkdir(parents=True, exist_ok=True)
            package = (
                self.package_json
                if key == "node_modules/esbuild"
                else {"version": record["version"]}
            )
            (directory / "package.json").write_text(
                json.dumps(package), encoding="utf-8"
            )
        (node_modules / "esbuild/install.js").write_bytes(self.script)
        (node_modules / "@esbuild/win32-x64/esbuild.exe").write_bytes(
            b"mock platform binary"
        )

    def which(self, name, path=None):
        return self.paths.get(name)

    def report(self, executable: str):
        prefix = self.prefix
        if Path(executable).is_relative_to(self.root / ".linklet/tools/uv-venv"):
            prefix = self.root / ".linklet/tools/uv-venv"
        if self.module._same_path(executable, self.project / ".venv/python.exe"):
            prefix = self.project / ".venv"
        if os.environ.get("CONDA_PREFIX") and self.module._same_path(
            executable, Path(os.environ["CONDA_PREFIX"]) / "python.exe"
        ):
            prefix = Path(os.environ["CONDA_PREFIX"])
        if self.prefix_override:
            prefix = self.prefix_override
        version = self.python_version
        return {
            "version": version,
            "prefix": str(prefix),
            "executable": executable,
            "markers": {
                "python_version": ".".join(map(str, version[:2])),
                "python_full_version": ".".join(map(str, version)),
                "implementation_version": ".".join(map(str, version)),
                "sys_platform": "win32",
                "platform_machine": "AMD64",
                "platform_system": "Windows",
                "os_name": "nt",
                "extra": "",
            },
        }

    def __call__(self, command, **kwargs):
        assert isinstance(command, list) and all(
            isinstance(argument, str) for argument in command
        )
        assert set(kwargs) == {
            "cwd",
            "env",
            "input",
            "text",
            "capture_output",
            "timeout",
            "check",
        }
        assert kwargs["cwd"] == str(self.root)
        assert kwargs["text"] and kwargs["capture_output"] and not kwargs["check"]
        assert kwargs["timeout"] > 0
        self.calls.append((command.copy(), kwargs.copy()))
        code, output = 0, ""
        if self.module._PYTHON_PROBE in command:
            output = json.dumps(self.report(command[0]))
        elif self.module._PACKAGE_PROBE in command:
            project = {
                "url": self.project.as_uri(),
                "dir_info": {"editable": self.editable},
            }
            origin = (
                self.project / "src/linklet_control/__init__.py"
                if self.import_matches
                else self.root / "unrelated/__init__.py"
            )
            output = json.dumps(
                {
                    "versions": {
                        "demo": self.metadata_version
                        if self.installed_python
                        else None,
                        "linklet-control-plane": "0.1.0"
                        if self.installed_python
                        else None,
                    },
                    "project": project,
                    "import_path": str(origin),
                }
            )
        elif "export" in command:
            output = self.requirements
        elif "venv" in command:
            self._write_python(Path(command[-1]))
        elif "pip" in command and "install" in command:
            self.installed_python = True
            self.metadata_version = "1.5"
            self.editable = self.import_matches = True
        elif "ci" in command:
            self.write_node_tree()
        elif self.module._ESBUILD_PROBE in command:
            if self.esbuild_failures:
                self.esbuild_failures -= 1
                code = 1
                output = SECRET
        elif "info" in command:
            output = json.dumps(self.docker_os)
        elif "toolchain" in command:
            self.cargo_version = self.rustc_version = "1.89.0"
        elif "install" in command and any(
            "Python.Python" in argument for argument in command
        ):
            self.python_version = [3, 11, 9]
            self.paths["python"] = self.base_python
        elif "install" in command and "python=3.11" in command:
            self.python_version = [3, 11, 9]
        elif "--version" in command:
            name = Path(command[0]).name
            if any(argument.endswith("npm-cli.js") for argument in command):
                output = self.npm_version
            elif name == "uv" or "uv" in command:
                output = "uv " + self.uv_version
            elif name in ("node", "node.exe"):
                output = "v" + self.node_version
            elif name in ("npm", "npm.cmd"):
                output = self.npm_version
            elif name == "cargo":
                output = "cargo " + self.cargo_version
            elif name == "rustc":
                output = "rustc " + self.rustc_version
            else:
                output = "tool 1.0.0"
        return subprocess.CompletedProcess(
            command, code, output, SECRET if code else ""
        )


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    dependencies = load_dependencies()
    project = tmp_path / "services/control-plane"
    (project / "src/linklet_control").mkdir(parents=True)
    (project / "src/linklet_control/__init__.py").write_text("", encoding="utf-8")
    (project / "pyproject.toml").write_text(
        '[project]\nname = "linklet-control-plane"\nversion = "0.1.0"\n'
        'requires-python = ">=3.11"\ndependencies = ["demo>=1,<2"]\n',
        encoding="utf-8",
    )
    (project / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    tools = FakeTools(dependencies, tmp_path)
    monkeypatch.setattr(dependencies.sys, "executable", tools.base_python)
    monkeypatch.setattr(dependencies.shutil, "which", tools.which)
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Windows")
    monkeypatch.setattr(dependencies.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(dependencies.platform, "libc_ver", lambda: ("glibc", "2.39"))
    for key in list(os.environ):
        if key.startswith("CONDA_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "fake-bin"))
    monkeypatch.setattr(
        dependencies, "_download", lambda *_, **__: pytest.fail("Unmocked download")
    )
    options = {
        "root_dir": tmp_path,
        "environment": "development",
        "python": None,
        "api_only": True,
        "ignore_conda": False,
        "no_install": False,
        "no_system_install": False,
        "yes": False,
        "check_only": False,
        "wg": False,
        "worker_backend": "auto",
    }
    return dependencies, tools, options


def commands(tools, token):
    return [command for command, _ in tools.calls if token in command]


def snapshot(root):
    return {
        str(path.relative_to(root)): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in root.rglob("*")
        if path.is_file()
    }


def test_standard_library_only_imports():
    tree = ast.parse((ROOT / "scripts/dependencies.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                alias.name.split(".")[0] in sys.stdlib_module_names
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            assert node.module.split(".")[0] in sys.stdlib_module_names


def test_exact_api_and_private_project_venv(sandbox):
    dependencies, tools, options = sandbox
    result = dependencies.prepare_dependencies(options, tools)
    assert set(result) == {
        "python",
        "uv_command",
        "npm",
        "node",
        "cargo_path",
        "docker_path",
        "env",
        "conda_active",
        "environment_prefix",
    }
    assert result["python"] == str(tools.project / ".venv/python.exe")
    assert result["environment_prefix"] == str(tools.project / ".venv")
    assert result["uv_command"] == [tools.paths["uv"], "--no-config"]
    assert result["env"]["UV_PROJECT_ENVIRONMENT"] == result["environment_prefix"]
    assert (
        not result["conda_active"]
        and result["node"] is None
        and result["cargo_path"] is None
    )
    assert not commands(tools, "install")


def test_conda_active_additive_and_current_editable(sandbox, monkeypatch, capsys):
    dependencies, tools, options = sandbox
    prefix = tools.root / "conda with spaces"
    tools._write_python(prefix)
    (prefix / "conda-meta").mkdir()
    monkeypatch.setenv("CONDA_PREFIX", str(prefix))
    tools.installed_python = False
    result = dependencies.prepare_dependencies(options, tools)
    assert result["conda_active"] and result["environment_prefix"] == str(prefix)
    assert result["python"] == str(prefix / "python.exe")
    install = commands(tools, "install")
    assert len(install) == 1
    assert install[0][install[0].index("--python") + 1] == result["python"]
    assert "-e" in install[0] and "-r" in install[0] and "--no-deps" in install[0]
    assert all(
        "sync" not in command
        and "--system" not in command
        and "--upgrade" not in command
        for command, _ in tools.calls
    )
    assert "UV_PROJECT_ENVIRONMENT" not in result["env"]
    assert "conda with spaces" in capsys.readouterr().out


@pytest.mark.parametrize("kind", ["invalid", "missing-python", "mismatch", "override"])
def test_conda_not_silently_ignored_or_substituted(sandbox, monkeypatch, kind):
    dependencies, tools, options = sandbox
    prefix = tools.root / "conda"
    prefix.mkdir()
    if kind != "invalid":
        (prefix / "conda-meta").mkdir()
    if kind not in ("invalid", "missing-python"):
        tools._write_python(prefix)
    if kind == "mismatch":
        tools.prefix_override = tools.prefix
    if kind == "override":
        options["python"] = tools.base_python
    monkeypatch.setenv("CONDA_PREFIX", str(prefix))
    with pytest.raises(dependencies.DependencyError, match="CONDA_PREFIX"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "install") and not commands(tools, "export")


def test_conda_ignore_is_explicit_and_project_scoped(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    monkeypatch.setenv("CONDA_PREFIX", str(tools.root / "invalid"))
    monkeypatch.setenv("CONDA_DEFAULT_ENV", "unrelated")
    options["ignore_conda"] = True
    result = dependencies.prepare_dependencies(options, tools)
    assert not result["conda_active"] and "CONDA_PREFIX" not in result["env"]
    assert result["python"] == str(tools.project / ".venv/python.exe")
    assert os.environ["CONDA_DEFAULT_ENV"] == "unrelated"


@pytest.mark.parametrize(
    "flags",
    [
        {},
        {"yes": True},
        {"upgrade_conda": True},
        {"yes": True, "upgrade_conda": True, "no_install": True},
        {"yes": True, "upgrade_conda": True, "check_only": True},
        {"yes": True, "upgrade_conda": True, "help": True},
    ],
)
def test_old_conda_requires_explicit_mutating_consent(sandbox, monkeypatch, flags):
    dependencies, tools, options = sandbox
    prefix = tools.root / "conda"
    tools._write_python(prefix)
    (prefix / "conda-meta").mkdir()
    monkeypatch.setenv("CONDA_PREFIX", str(prefix))
    tools.python_version = [3, 10, 12]
    options.update(flags)
    with pytest.raises(dependencies.DependencyError, match="upgrade-conda --yes"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "install")


def test_old_conda_explicit_upgrade_target_only(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    prefix = tools.root / "conda"
    tools._write_python(prefix)
    (prefix / "conda-meta").mkdir()
    monkeypatch.setenv("CONDA_PREFIX", str(prefix))
    monkeypatch.setenv("CONDA_EXE", str(tools.root / "conda.exe"))
    tools.python_version = [3, 10, 12]
    options.update(yes=True, upgrade_conda=True)
    result = dependencies.prepare_dependencies(options, tools)
    assert result["conda_active"]
    upgrade = commands(tools, "python=3.11")
    assert upgrade == [
        [
            str(tools.root / "conda.exe"),
            "install",
            "--prefix",
            str(prefix),
            "python=3.11",
            "--yes",
        ]
    ]


@pytest.mark.parametrize("mode", ["no_install", "check_only", "help"])
def test_read_only_verifies_without_writes(sandbox, mode):
    dependencies, tools, options = sandbox
    options[mode] = True
    options["api_only"] = False
    before = snapshot(tools.root)
    result = dependencies.prepare_dependencies(options, tools)
    assert result["node"] and result["npm"]
    assert snapshot(tools.root) == before
    assert (
        not commands(tools, "install")
        and not commands(tools, "ci")
        and not commands(tools, "venv")
    )


@pytest.mark.parametrize("mode", ["no_install", "check_only", "help"])
def test_read_only_missing_python_packages_fails(sandbox, mode):
    dependencies, tools, options = sandbox
    options[mode] = True
    tools.installed_python = False
    before = snapshot(tools.root)
    with pytest.raises(dependencies.DependencyError, match="missing/incompatible"):
        dependencies.prepare_dependencies(options, tools)
    assert snapshot(tools.root) == before and not commands(tools, "install")


def test_frozen_lock_digest_cache_still_checks_metadata(sandbox):
    dependencies, tools, options = sandbox
    dependencies.prepare_dependencies(options, tools)
    dependencies.prepare_dependencies(options, tools)
    assert len(commands(tools, "export")) == 1
    assert len(commands(tools, dependencies._PACKAGE_PROBE)) == 2
    tools.metadata_version = "1.4"
    dependencies.prepare_dependencies(options, tools)
    assert len(commands(tools, "export")) == 1 and len(commands(tools, "install")) == 1
    (tools.project / "uv.lock").write_text(
        "version = 1\nrevision = 2\n", encoding="utf-8"
    )
    dependencies.prepare_dependencies(options, tools)
    assert len(commands(tools, "export")) == 2 and len(commands(tools, "install")) == 1
    for command in commands(tools, "export"):
        assert (
            "--frozen" in command
            and "--no-emit-project" in command
            and "--offline" in command
        )


def test_tampered_export_cache_reexported(sandbox):
    dependencies, tools, options = sandbox
    dependencies.prepare_dependencies(options, tools)
    path = next((tools.root / ".linklet/tools").glob("requirements-*.txt"))
    path.write_text(f"demo==9.0 --hash=sha256:{HASH}\n", encoding="utf-8")
    dependencies.prepare_dependencies(options, tools)
    assert len(commands(tools, "export")) == 2


@pytest.mark.parametrize("kind", ["not-editable", "wrong-import", "wrong-version"])
def test_python_provenance_and_bounds_are_verified(sandbox, kind):
    dependencies, tools, options = sandbox
    options["no_install"] = True
    if kind == "not-editable":
        tools.editable = False
    elif kind == "wrong-import":
        tools.import_matches = False
    else:
        tools.metadata_version = "2.0"
    with pytest.raises(dependencies.DependencyError, match="editable"):
        dependencies.prepare_dependencies(options, tools)


@pytest.mark.parametrize(
    ("version", "bounds", "expected"),
    [
        ("47.2", ">=44,<48", True),
        ("48.0", ">=44,<48", False),
        ("2.0.36", ">=2.0.36,<3", True),
        ("2.0.35", ">=2.0.36,<3", False),
        ("3.0", ">=2.0.36,<3", False),
        ("22.12.0", ">=22.12", True),
        ("22.11.9", ">=22.12", False),
        ("1.5", "~=1.4", True),
        ("2.0", "~=1.4", False),
        ("1.4.2", "~=1.4.1", True),
        ("1.5.0", "~=1.4.1", False),
        ("1.0rc1", ">=1.0", False),
        ("1.0.post1", ">=1.0", True),
        ("3.14.5", "==3.14.*", True),
    ],
)
def test_version_bounds(version, bounds, expected):
    assert load_dependencies()._satisfies(version, bounds) is expected


def test_frozen_environment_markers_and_no_code_evaluation():
    dependencies = load_dependencies()
    markers = {"python_full_version": "3.11.9", "sys_platform": "win32"}
    content = (
        f"demo==1.5 ; python_full_version < '3.14' --hash=sha256:{HASH}\n"
        + f"demo==1.8 ; python_full_version >= '3.14' --hash=sha256:{HASH}\n"
    )
    assert dependencies._required_versions(content, markers) == {"demo": "1.5"}
    with pytest.raises(
        dependencies.DependencyError, match="unsupported environment marker"
    ):
        dependencies._marker_matches("__import__('os').system('not-executed')", markers)
    with pytest.raises(dependencies.DependencyError, match="SHA256"):
        dependencies._required_versions("demo==1.5\n", markers)


def test_uv_bootstrap_is_private_never_global_pip(sandbox):
    dependencies, tools, options = sandbox
    tools.paths.pop("uv")
    result = dependencies.prepare_dependencies(options, tools)
    installs = commands(tools, "install")
    assert len(installs) == 1 and "pip" in installs[0]
    assert Path(installs[0][0]).is_relative_to(tools.root / ".linklet/tools/uv-venv")
    assert "--isolated" in installs[0] and "https://pypi.org/simple" in installs[0]
    assert result["uv_command"][0] != tools.base_python


def test_corrupted_private_uv_python_cannot_receive_global_pip_install(sandbox):
    dependencies, tools, options = sandbox
    tools.paths.pop("uv")
    tools._write_python(tools.root / ".linklet/tools/uv-venv")
    tools.prefix_override = tools.prefix
    with pytest.raises(
        dependencies.DependencyError, match="global pip will not be used"
    ):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "pip") and not commands(tools, "install")


def test_cache_hardlink_cannot_overwrite_unrelated_file(sandbox):
    dependencies, tools, options = sandbox
    directory = tools.root / ".linklet/tools"
    directory.mkdir(parents=True)
    unrelated = tools.root / "unrelated-config.json"
    unrelated.write_text('{"keep":"unchanged"}', encoding="utf-8")
    os.link(unrelated, directory / "python-export.json")
    with pytest.raises(dependencies.DependencyError, match="external file links"):
        dependencies.prepare_dependencies(options, tools)
    assert unrelated.read_text(encoding="utf-8") == '{"keep":"unchanged"}'
    assert not commands(tools, "pip")


def test_private_tool_junction_redirect_is_rejected(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    tool_dir = tools.root / ".linklet/tools"
    original = type(tool_dir).resolve

    def resolve(path, *args, **kwargs):
        if path == tool_dir:
            return tools.root / "unrelated-environment"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(type(tool_dir), "resolve", resolve)
    with pytest.raises(dependencies.DependencyError, match="tool_dir"):
        dependencies.prepare_dependencies(options, tools)
    assert tools.calls == []


def test_relative_python_override_is_resolved_from_caller(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    caller = tools.root / "caller with spaces"
    caller.mkdir()
    executable = caller / "python.exe"
    executable.write_text("mock", encoding="utf-8")
    monkeypatch.chdir(caller)
    options["python"] = "./python.exe"
    dependencies.prepare_dependencies(options, tools)
    assert commands(tools, dependencies._PYTHON_PROBE)[0][0] == str(executable)


def test_missing_uv_read_only_does_not_bootstrap(sandbox):
    dependencies, tools, options = sandbox
    tools.paths.pop("uv")
    options["no_install"] = True
    with pytest.raises(dependencies.DependencyError, match="uv >=0.8"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "venv") and not commands(tools, "install")


def test_missing_project_venv_created_without_touching_conda(sandbox):
    dependencies, tools, options = sandbox
    shutil.rmtree(tools.project / ".venv")
    tools.installed_python = False
    result = dependencies.prepare_dependencies(options, tools)
    assert result["python"] == str(tools.project / ".venv/python.exe")
    assert len(commands(tools, "venv")) == 1 and len(commands(tools, "pip")) == 1


@pytest.mark.parametrize("override", ["", "old-python"])
def test_explicit_bad_python_is_not_substituted(sandbox, override):
    dependencies, tools, options = sandbox
    options["python"] = override
    tools.python_version = [3, 10, 8]
    with pytest.raises(dependencies.DependencyError, match="Explicit --python"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "install")


def test_python_bootstrap_official_manager_once(sandbox):
    dependencies, tools, options = sandbox
    tools.python_version = [3, 10, 8]
    tools.paths["winget"] = str(tools.root / "fake-winget")
    options["yes"] = True
    result = dependencies.prepare_dependencies(options, tools)
    assert result["python"]
    installers = [
        command for command, _ in tools.calls if "Python.Python.3.11" in command
    ]
    assert len(installers) == 1
    assert installers[0][installers[0].index("--source") + 1] == "winget"
    assert "--scope" in installers[0] and "--accept-package-agreements" in installers[0]


@pytest.mark.parametrize(
    "mode", ["no_install", "check_only", "no_system_install", "help"]
)
def test_missing_python_modes_never_install(sandbox, mode):
    dependencies, tools, options = sandbox
    tools.python_version = [3, 10, 8]
    tools.paths["winget"] = str(tools.root / "fake-winget")
    options.update({mode: True, "yes": True})
    with pytest.raises(dependencies.DependencyError):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "install")


def test_current_dashboard_skips_install_and_verifies_esbuild(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    monkeypatch.setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
    result = dependencies.prepare_dependencies(options, tools)
    assert (
        result["node"] == tools.paths["node"]
        and result["npm"] == tools.paths["npm.cmd"]
    )
    assert not commands(tools, "ci")
    assert len(commands(tools, dependencies._ESBUILD_PROBE)) == 1
    assert os.environ["NODE_TLS_REJECT_UNAUTHORIZED"] == "0"
    assert all(
        kwargs["env"]["NODE_TLS_REJECT_UNAUTHORIZED"] == "1"
        for _, kwargs in tools.calls
    )


def test_npm_command_avoids_windows_batch_shell_and_duplicate_configs(sandbox):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    dependencies.prepare_dependencies(options, tools)
    npm = dependencies.npm_command(tools.paths["node"], tools.paths["npm.cmd"])
    assert npm == [
        tools.paths["node"],
        str(tools.root / "fake-bin/node_modules/npm/bin/npm-cli.js"),
    ]
    for command, kwargs in tools.calls:
        assert (
            kwargs["env"]["NPM_CONFIG_USERCONFIG"]
            != kwargs["env"]["NPM_CONFIG_GLOBALCONFIG"]
        )
        assert command[0] != tools.paths["npm.cmd"]


def test_real_installed_node_npm_read_only_probe(tmp_path):
    dependencies = load_dependencies()
    env = dependencies._child_env({"root_dir": tmp_path})
    node = dependencies._which("node", env)
    npm = dependencies._which("npm.cmd" if os.name == "nt" else "npm", env)
    if (
        not node
        or not npm
        or not dependencies._tool_version(
            [node], dependencies.MIN_NODE, subprocess.run, tmp_path, env
        )
    ):
        pytest.skip(
            "Compatible installed Node/npm unavailable; installers remain mocked"
        )
    before = snapshot(tmp_path)
    assert dependencies._tool_version(
        dependencies.npm_command(node, npm),
        dependencies.MIN_NPM,
        subprocess.run,
        tmp_path,
        env,
    )
    assert snapshot(tmp_path) == before


def test_api_only_needs_no_node_npm(sandbox):
    dependencies, tools, options = sandbox
    for name in ("node", "npm", "npm.cmd"):
        tools.paths.pop(name)
    result = dependencies.prepare_dependencies(options, tools)
    assert result["node"] is None and result["npm"] is None


def test_npm_ci_only_when_missing_and_never_blanket_lifecycles(sandbox):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    (tools.root / "node_modules/esbuild/package.json").unlink()
    dependencies.prepare_dependencies(options, tools)
    dependencies.prepare_dependencies(options, tools)
    installs = commands(tools, "ci")
    assert len(installs) == 1
    assert "--ignore-scripts" in installs[0] and "--include=optional" in installs[0]
    assert not commands(tools, "rebuild") and not commands(tools, "config")
    assert len(commands(tools, dependencies._ESBUILD_PROBE)) == 2


def test_npm_cached_metadata_never_hides_corruption(sandbox):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    dependencies.prepare_dependencies(options, tools)
    (tools.root / "node_modules/esbuild/package.json").write_text(
        '{"version":"0.0.1"}', encoding="utf-8"
    )
    options["no_install"] = True
    with pytest.raises(dependencies.DependencyError, match="integrity lock"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "ci")


def test_esbuild_repair_only_authenticated_install_script(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    tools.esbuild_failures = 1
    monkeypatch.setattr(
        dependencies, "_download", lambda *_args, **_kwargs: tools.esbuild_archive
    )
    dependencies.prepare_dependencies(options, tools)
    repair = commands(tools, str(tools.root / "node_modules/esbuild/install.js"))
    assert repair == [
        [tools.paths["node"], str(tools.root / "node_modules/esbuild/install.js")]
    ]
    assert len(commands(tools, dependencies._ESBUILD_PROBE)) == 2
    assert not commands(tools, "ci") and not commands(tools, "rebuild")


@pytest.mark.parametrize(
    "kind", ["bad-integrity", "changed-script", "changed-package", "foreign-url"]
)
def test_esbuild_untrusted_repair_rejected(sandbox, monkeypatch, kind):
    dependencies, tools, options = sandbox
    options["api_only"] = False
    tools.esbuild_failures = 1
    monkeypatch.setattr(
        dependencies, "_download", lambda *_args, **_kwargs: tools.esbuild_archive
    )
    if kind == "bad-integrity":
        tools.lock["packages"]["node_modules/esbuild"]["integrity"] = "sha512-YQ=="
        tools.write_lock()
        tools.write_node_tree()
    elif kind == "changed-script":
        (tools.root / "node_modules/esbuild/install.js").write_text(
            "arbitrary lifecycle", encoding="utf-8"
        )
    elif kind == "changed-package":
        tools.package_json["unexpected"] = "mutated metadata"
        (tools.root / "node_modules/esbuild/package.json").write_text(
            json.dumps(tools.package_json), encoding="utf-8"
        )
    else:
        tools.lock["packages"]["node_modules/esbuild"]["resolved"] = (
            "https://untrusted.invalid/esbuild.tgz"
        )
        tools.write_lock()
    with pytest.raises(dependencies.DependencyError):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, str(tools.root / "node_modules/esbuild/install.js"))


def test_read_only_does_not_run_esbuild_postinstall(sandbox):
    dependencies, tools, options = sandbox
    tools.esbuild_failures = 1
    options.update(api_only=False, no_install=True)
    with pytest.raises(dependencies.DependencyError, match="cannot repair"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, str(tools.root / "node_modules/esbuild/install.js"))


@pytest.mark.parametrize("system", ["Windows", "Darwin", "Linux"])
def test_node_official_lts_selection_sha_and_private_extraction(
    sandbox, monkeypatch, system
):
    dependencies, tools, _options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: system)
    os_name = {"Windows": "win", "Darwin": "darwin", "Linux": "linux"}[system]
    tag = {"Windows": "win-x64-zip", "Darwin": "osx-x64-tar", "Linux": "linux-x64"}[
        system
    ]
    basename = f"node-v24.9.1-{os_name}-x64"
    filename = basename + (".zip" if system == "Windows" else ".tar.gz")
    if system == "Windows":
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr(basename + "/node.exe", b"mock node")
            archive.writestr(basename + "/npm.cmd", b"mock npm")
            archive.writestr(
                basename + "/node_modules/npm/bin/npm-cli.js", b"mock npm CLI"
            )
        archive_bytes = output.getvalue()
    else:
        archive_bytes = tar_bytes(
            [
                (basename + "/bin/node", b"mock node", "file"),
                (basename + "/bin/npm", b"mock npm", "file"),
            ]
        )
    index = [
        {"version": "v24.9.1", "lts": "Krypton", "files": [tag]},
        {"version": "v25.0.0", "lts": False, "files": [tag]},
        {"version": "v24.99.0", "lts": "Krypton", "files": ["other-os"]},
    ]
    downloads = []

    def download(url, destination=None, **kwargs):
        downloads.append(url)
        if url.endswith("index.json"):
            value = json.dumps(index).encode()
        elif url.endswith("SHASUMS256.txt"):
            value = (
                f"{hashlib.sha256(archive_bytes).hexdigest()}  {filename}\n".encode()
            )
        else:
            assert url.endswith(filename)
            value = archive_bytes
        if destination:
            destination.write_bytes(value)
            return b""
        return value

    monkeypatch.setattr(dependencies, "_download", download)
    tools.node_version = "24.9.1"
    node, npm = dependencies._portable_node(
        tools.root / ".linklet/tools", tools, tools.root, dependencies._child_env()
    )
    assert (
        Path(node).is_relative_to(tools.root / ".linklet/tools") and Path(npm).is_file()
    )
    assert all(url.startswith("https://nodejs.org/dist/") for url in downloads)
    assert any(url.endswith("SHASUMS256.txt") for url in downloads)
    assert (tools.root / ".linklet/tools" / basename / ".linklet-node.json").is_file()


def test_node_sha_failure_never_executes_archive(sandbox, monkeypatch):
    dependencies, tools, _options = sandbox

    def download(url, destination=None, **kwargs):
        if url.endswith("index.json"):
            return b'[{"version":"v24.1.0","lts":"LTS","files":["win-x64-zip"]}]'
        if url.endswith("SHASUMS256.txt"):
            return f"{HASH}  node-v24.1.0-win-x64.zip\n".encode()
        destination.write_bytes(b"tampered archive")
        return b""

    monkeypatch.setattr(dependencies, "_download", download)
    before = len(tools.calls)
    with pytest.raises(dependencies.DependencyError, match="SHA256"):
        dependencies._portable_node(
            tools.root / ".linklet/tools", tools, tools.root, dependencies._child_env()
        )
    assert len(tools.calls) == before


@pytest.mark.parametrize(
    "name",
    ["../escape", "/absolute", "node/../../escape", "node/C:/escape", "node\\escape"],
)
def test_tar_extraction_rejects_escaping_paths(tmp_path, name):
    dependencies = load_dependencies()
    archive = tmp_path / "test.tar.gz"
    archive.write_bytes(tar_bytes([(name, b"not extracted", "file")]))
    with pytest.raises(dependencies.DependencyError):
        dependencies._extract_archive(archive, tmp_path / "output", "node")
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize(
    "entries",
    [
        [("node/bin/npm", "../../../escape", "symlink")],
        [("node/bin", "../../escape", "symlink"), ("node/bin/tool", b"no", "file")],
        [("node/file", "/etc/passwd", "hardlink")],
        [("node/fifo", b"", "fifo")],
        [("node/bin/a", "b", "symlink"), ("node/bin/b", "a", "symlink")],
    ],
)
def test_tar_symlinks_hardlinks_special_and_cycles_rejected(tmp_path, entries):
    dependencies = load_dependencies()
    archive = tmp_path / "test.tar.gz"
    archive.write_bytes(tar_bytes(entries))
    with pytest.raises(dependencies.DependencyError):
        dependencies._extract_archive(archive, tmp_path / "output", "node")


def test_tar_internal_npm_symlink_is_contained(tmp_path):
    dependencies = load_dependencies()
    archive = tmp_path / "node.tar.gz"
    archive.write_bytes(
        tar_bytes(
            [
                ("node/lib/npm.js", b"verified content", "file"),
                ("node/bin/npm", "../lib/npm.js", "symlink"),
            ]
        )
    )
    try:
        root = dependencies._extract_archive(archive, tmp_path / "output", "node")
    except OSError as error:
        if os.name == "nt" and error.winerror == 1314:
            pytest.skip("Windows token lacks symlink creation privilege")
        raise
    assert (root / "bin/npm").resolve().is_relative_to(root.resolve())
    assert (root / "bin/npm").read_bytes() == b"verified content"


def test_zip_extraction_rejects_symlink_and_traversal(tmp_path):
    dependencies = load_dependencies()
    archive = tmp_path / "node.zip"
    with zipfile.ZipFile(archive, "w") as zip_file:
        entry = zipfile.ZipInfo("node/link")
        entry.external_attr = 0o120777 << 16
        zip_file.writestr(entry, b"../../escape")
    with pytest.raises(dependencies.DependencyError, match="symlink"):
        dependencies._extract_archive(archive, tmp_path / "output", "node")


@pytest.mark.parametrize(
    "url",
    [
        "http://nodejs.org/dist/file",
        "https://evil.invalid/file",
        "https://user:password@nodejs.org/dist/file",
    ],
)
def test_unsigned_or_unverified_download_origins_rejected(url):
    dependencies = load_dependencies()
    with pytest.raises(dependencies.DependencyError):
        dependencies._download(url)


def test_redirect_cannot_downgrade_tls_or_change_origin():
    dependencies = load_dependencies()
    request = dependencies.urllib.request.Request("https://nodejs.org/dist/file")
    handler = dependencies._VerifiedRedirect()
    for url in ("http://nodejs.org/dist/file", "https://untrusted.invalid/file"):
        with pytest.raises(dependencies.DependencyError, match="unsafe redirect"):
            handler.redirect_request(request, None, 302, "", {}, url)


@pytest.mark.parametrize(
    ("manager", "expected"),
    [
        (
            "apt-get",
            [
                "wireguard-tools",
                "iproute2",
                "nftables",
                "procps",
                "util-linux",
                "systemd",
            ],
        ),
        (
            "dnf",
            [
                "wireguard-tools",
                "iproute",
                "nftables",
                "procps-ng",
                "util-linux",
                "systemd",
            ],
        ),
        (
            "pacman",
            [
                "wireguard-tools",
                "iproute2",
                "nftables",
                "procps-ng",
                "util-linux",
                "systemd",
            ],
        ),
    ],
)
def test_system_package_whitelist_distro_mapping_and_no_daemon(
    sandbox, monkeypatch, manager, expected
):
    dependencies, tools, options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dependencies.os, "geteuid", lambda: 1000, raising=False)
    tools.paths[manager] = str(tools.root / "mock-manager")
    tools.paths["sudo"] = str(tools.root / "mock-sudo")
    options["yes"] = True
    dependencies.ensure_system_packages(
        ["wireguard-tools", "iproute2", "nftables", "procps", "util-linux", "systemd"],
        options,
        tools,
    )
    assert len(tools.calls) == 1
    command = tools.calls[0][0]
    assert (
        command[:2] == [tools.paths["sudo"], "-n"]
        and command[-len(expected) :] == expected
    )
    assert (
        "start" not in command and "enable" not in command and "update" not in command
    )


@pytest.mark.parametrize(
    "mode", ["no_install", "no_system_install", "check_only", "help"]
)
def test_system_installer_modes_and_unknown_packages_never_execute(sandbox, mode):
    dependencies, tools, options = sandbox
    options.update({mode: True, "yes": True})
    with pytest.raises(dependencies.DependencyError):
        dependencies.ensure_system_packages(["docker"], options, tools)
    with pytest.raises(dependencies.DependencyError, match="allowlisted"):
        dependencies.ensure_system_packages(["arbitrary;script"], options, tools)
    assert tools.calls == []


def test_system_install_requires_explicit_yes(sandbox):
    dependencies, tools, options = sandbox
    with pytest.raises(dependencies.DependencyError, match="explicit --yes"):
        dependencies.ensure_system_packages(["docker"], options, tools)
    assert tools.calls == []


def test_native_cargo_minimum_and_compilers_not_needed_elsewhere(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Linux")
    options.update(wg=True, worker_backend="native")
    result = dependencies.prepare_dependencies(options, tools)
    assert (
        result["cargo_path"] == tools.paths["cargo"] and result["docker_path"] is None
    )
    assert not commands(tools, "install")
    assert any(command[0] == tools.paths["cc"] for command, _ in tools.calls)


def test_old_cargo_read_only_rejects_without_global_default_changes(
    sandbox, monkeypatch
):
    dependencies, tools, options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Linux")
    tools.cargo_version = tools.rustc_version = "1.88.0"
    options.update(wg=True, worker_backend="native", no_install=True)
    with pytest.raises(dependencies.DependencyError, match="Cargo/rustc"):
        dependencies.prepare_dependencies(options, tools)
    assert not commands(tools, "default") and not commands(tools, "install")


def test_rustup_sha_failure_cannot_execute_or_change_user_default(sandbox, monkeypatch):
    dependencies, tools, options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Linux")
    tools.cargo_version = tools.rustc_version = "1.88.0"

    def download(url, destination=None, **kwargs):
        if url.endswith(".sha256"):
            return HASH.encode()
        destination.write_bytes(b"tampered installer")
        return b""

    monkeypatch.setattr(dependencies, "_download", download)
    with pytest.raises(dependencies.DependencyError, match="SHA256"):
        dependencies._prepare_cargo(
            tools.root / ".linklet/tools",
            options,
            tools,
            tools.root,
            dependencies._child_env(),
        )
    assert not commands(tools, "--no-modify-path") and not commands(tools, "default")


def test_native_worker_not_faked_on_windows(sandbox):
    dependencies, tools, options = sandbox
    options.update(wg=True, worker_backend="native")
    with pytest.raises(dependencies.DependencyError, match="Linux-only"):
        dependencies.prepare_dependencies(options, tools)
    assert tools.calls == []


def test_windows_wg_checks_docker_linux_engine_not_cargo(sandbox):
    dependencies, tools, options = sandbox
    options["wg"] = True
    result = dependencies.prepare_dependencies(options, tools)
    assert (
        result["docker_path"] == tools.paths["docker"] and result["cargo_path"] is None
    )
    assert commands(tools, "info") and not any(
        command[0] == tools.paths["cargo"] for command, _ in tools.calls
    )


@pytest.mark.parametrize("engine", ["windows", None])
def test_docker_missing_or_wrong_daemon_clear_error_no_start_loop(sandbox, engine):
    dependencies, tools, options = sandbox
    options["wg"] = True
    tools.docker_os = engine
    with pytest.raises(dependencies.DependencyError, match="Docker Linux engine"):
        dependencies.prepare_dependencies(options, tools)
    assert (
        len(commands(tools, "info")) == 1
        and not commands(tools, "start")
        and not commands(tools, "install")
    )


def test_tool_subprocess_secret_redaction_and_generic_runner_failure(
    sandbox, monkeypatch, capsys
):
    dependencies, tools, options = sandbox
    monkeypatch.setenv("LINKLET_BOOTSTRAP_PASSWORD", SECRET)
    monkeypatch.setenv("OTHER_TOKEN", SECRET)
    monkeypatch.setenv("NODE_OPTIONS", "--require untrusted.js")
    dependencies.prepare_dependencies(options, tools)
    for _, kwargs in tools.calls:
        assert (
            SECRET not in kwargs["env"].values() and "NODE_OPTIONS" not in kwargs["env"]
        )

    def broken(*args, **kwargs):
        raise RuntimeError(SECRET)

    with pytest.raises(dependencies.DependencyError) as error:
        dependencies._run(broken, ["tool", SECRET], tools.root, {}, "Safe stage")
    assert SECRET not in str(error.value) and "Safe stage" in str(error.value)
    assert SECRET not in capsys.readouterr().out + capsys.readouterr().err


def test_explicit_secret_env_names_and_linklet_config_never_reach_tools(
    sandbox, monkeypatch
):
    dependencies, tools, options = sandbox
    monkeypatch.setenv("CUSTOM_SOURCE_NAME", SECRET)
    monkeypatch.setenv(
        "LINKLET_DATABASE_URL", "postgresql+psycopg://account:private-value@db/linklet"
    )
    monkeypatch.setenv("LINKLET_STATE_DIR", "must not reach installer")
    monkeypatch.setenv("INSECURE_PASS", "true")
    options["secret_env_names"] = ["CUSTOM_SOURCE_NAME"]
    result = dependencies.prepare_dependencies(options, tools)
    assert "CUSTOM_SOURCE_NAME" not in result["env"]
    assert "LINKLET_DATABASE_URL" not in result["env"]
    assert "INSECURE_PASS" not in result["env"]
    for _, kwargs in tools.calls:
        assert not any(key.startswith("LINKLET_") for key in kwargs["env"])
        assert "CUSTOM_SOURCE_NAME" not in kwargs["env"]
        assert SECRET not in kwargs["env"].values()
    assert os.environ["CUSTOM_SOURCE_NAME"] == SECRET


def test_version_probes_disable_automatic_manager_installs_and_bytecode(
    sandbox, monkeypatch
):
    dependencies, tools, options = sandbox
    monkeypatch.setenv("RUSTUP_AUTO_INSTALL", "1")
    monkeypatch.setenv("PYTHON_MANAGER_AUTOMATIC_INSTALL", "true")
    options["check_only"] = True
    result = dependencies.prepare_dependencies(options, tools)
    for command, kwargs in tools.calls:
        assert kwargs["env"]["RUSTUP_AUTO_INSTALL"] == "0"
        assert kwargs["env"]["PYTHON_MANAGER_AUTOMATIC_INSTALL"] == "false"
        if (
            dependencies._PYTHON_PROBE in command
            or dependencies._PACKAGE_PROBE in command
        ):
            assert "-B" in command
    assert result["env"]["RUSTUP_AUTO_INSTALL"] == "0"
    assert os.environ["RUSTUP_AUTO_INSTALL"] == "1"


def test_dependency_error_interface_and_stage_failure_redaction(sandbox):
    dependencies, tools, _options = sandbox

    def broken(*args, **kwargs):
        raise ValueError(SECRET)

    with pytest.raises(dependencies.DependencyError) as error:
        dependencies._run(broken, ["tool"], tools.root, {}, "Private installation")
    assert error.value.code == "installer_failed"
    assert error.value.message == str(error.value) and SECRET not in error.value.message


def test_manifest_lock_bounds_mismatch_rejected_before_install(sandbox):
    dependencies, tools, options = sandbox
    tools.requirements = f"demo==2.0 --hash=sha256:{HASH}\n"
    with pytest.raises(
        dependencies.DependencyError, match="committed uv.lock disagree"
    ) as error:
        dependencies.prepare_dependencies(options, tools)
    assert error.value.code == "dependency_lock_mismatch"
    assert not commands(tools, "install")


def test_npm_os_arch_libc_optional_filters(sandbox, monkeypatch):
    dependencies, _tools, _options = sandbox
    monkeypatch.setattr(dependencies.platform, "system", lambda: "Linux")
    monkeypatch.setattr(dependencies.platform, "machine", lambda: "x86_64")
    assert dependencies._npm_platform_matches(
        {"os": ["linux"], "cpu": ["x64"], "libc": ["glibc"]}
    )
    assert not dependencies._npm_platform_matches(
        {"os": ["linux"], "cpu": ["x64"], "libc": ["musl"]}
    )
    assert not dependencies._npm_platform_matches({"os": ["!linux"]})
    assert not dependencies._npm_platform_matches({"cpu": ["arm64"]})


def test_tool_dir_cannot_escape_project_or_install_into_unrelated_scope(sandbox):
    dependencies, tools, options = sandbox
    options["tool_dir"] = tools.root / ".linklet/tools/../../outside"
    with pytest.raises(dependencies.DependencyError, match="tool_dir"):
        dependencies.prepare_dependencies(options, tools)
    assert tools.calls == []


def wrapper_environment(tmp_path):
    env = os.environ.copy()
    for name in list(env):
        if name.startswith("CONDA_") or name in ("PYTHONHOME", "PYTHONPATH"):
            env.pop(name)
    env["LINKLET_BOOTSTRAP_PASSWORD"] = SECRET
    env["WRAPPER_RECORD"] = str(tmp_path / "argv.json")
    env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
    return env


def wrapper_fixture(tmp_path, suffix):
    root = tmp_path / "project with spaces"
    (root / "scripts").mkdir(parents=True)
    (root / f"launch.{suffix}").write_bytes((ROOT / f"launch.{suffix}").read_bytes())
    (root / "scripts/launch.py").write_text(
        "import json,os,sys\nfrom pathlib import Path\n"
        "Path(os.environ['WRAPPER_RECORD']).write_text(json.dumps({'argv':sys.argv[1:],'cwd':os.getcwd(),"
        "'tls':os.environ.get('NODE_TLS_REJECT_UNAUTHORIZED')}))\nsys.exit(23)\n",
        encoding="utf-8",
    )
    return root


def powershell_executable():
    if os.name == "nt":
        path = (
            Path(os.environ.get("SystemRoot", "C:/Windows"))
            / "System32/WindowsPowerShell/v1.0/powershell.exe"
        )
        if path.is_file():
            return str(path)
    return shutil.which("pwsh")


def shell_executable():
    if os.name == "nt":
        path = Path("C:/Program Files/Git/bin/bash.exe")
        return str(path) if path.is_file() else None
    return shutil.which("sh")


@pytest.mark.parametrize("suffix", ["ps1", "sh"])
def test_wrappers_forward_all_argv_quoting_and_foreground_exit(tmp_path, suffix):
    root = wrapper_fixture(tmp_path, suffix)
    executable = powershell_executable() if suffix == "ps1" else shell_executable()
    if not executable:
        pytest.skip(f"{suffix} interpreter unavailable")
    arguments = [
        "--python",
        REAL_PYTHON,
        "--host",
        "0.0.0.0",
        "--wg",
        "--server-port",
        "9123",
        "--dashboard-port",
        "9234",
        "--environment",
        "development",
        "--enable-mfa",
        "--default-admin-name",
        "User With Spaces",
        "--default-admin-password",
        SECRET,
        "--state-dir",
        "C:\\folder with spaces\\",
        "--unknown-future-flag=kept",
        "",
        'embedded"quote',
    ]
    prefix = (
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
        if suffix == "ps1"
        else []
    )
    command = [executable, *prefix, str(root / f"launch.{suffix}"), *arguments]
    if suffix == "sh":
        # MSYS' incoming Windows CRT argv rules differ from native Python's for
        # unquoted embedded double quotes. Create the shell argv in the shell.
        command = [
            executable,
            "-c",
            shlex.join(["sh", str(root / "launch.sh"), *arguments]),
        ]
    result = subprocess.run(
        command,
        check=False,
        cwd=tmp_path,
        env=wrapper_environment(tmp_path),
        text=True,
        capture_output=True,
        timeout=40,
    )
    assert result.returncode == 23, result.stderr
    record = json.loads((tmp_path / "argv.json").read_text(encoding="utf-8"))
    assert record["argv"] == arguments and record["tls"] == "1"
    assert Path(record["cwd"]) == tmp_path
    assert SECRET not in result.stdout + result.stderr


@pytest.mark.parametrize("suffix", ["ps1", "sh"])
def test_wrappers_invalid_conda_do_not_ignore_or_install(tmp_path, suffix):
    root = wrapper_fixture(tmp_path, suffix)
    executable = powershell_executable() if suffix == "ps1" else shell_executable()
    if not executable:
        pytest.skip(f"{suffix} interpreter unavailable")
    env = wrapper_environment(tmp_path)
    env["CONDA_PREFIX"] = str(tmp_path / "invalid conda")
    prefix = (
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
        if suffix == "ps1"
        else []
    )
    result = subprocess.run(
        [executable, *prefix, str(root / f"launch.{suffix}"), "--yes", "--check-only"],
        check=False,
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=40,
    )
    assert result.returncode == 2 and "CONDA_PREFIX" in result.stderr
    assert (
        not (tmp_path / "argv.json").exists()
        and SECRET not in result.stdout + result.stderr
    )


@pytest.mark.parametrize("suffix", ["ps1", "sh"])
def test_wrappers_help_read_only_even_with_invalid_conda(tmp_path, suffix):
    root = wrapper_fixture(tmp_path, suffix)
    executable = powershell_executable() if suffix == "ps1" else shell_executable()
    if not executable:
        pytest.skip(f"{suffix} interpreter unavailable")
    env = wrapper_environment(tmp_path)
    env["CONDA_PREFIX"] = str(tmp_path / "invalid conda")
    prefix = (
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
        if suffix == "ps1"
        else []
    )
    result = subprocess.run(
        [
            executable,
            *prefix,
            str(root / f"launch.{suffix}"),
            "--help",
            "--yes",
            "--upgrade-conda",
        ],
        check=False,
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=40,
    )
    assert result.returncode == 0 and "--host" in result.stdout
    assert (
        not (tmp_path / "argv.json").exists()
        and SECRET not in result.stdout + result.stderr
    )


def test_wrappers_are_thin_no_elevation_background_or_git_config():
    shell = (ROOT / "launch.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "launch.ps1").read_text(encoding="utf-8")
    assert '"$ROOT/scripts/launch.py" "$@"' in shell and "exec env" in shell
    assert "Start-Process" not in powershell.replace(
        "# No Start-Process", "# No detached launcher"
    )
    assert "$child.WaitForExit()" in powershell and "$forwardArguments" in powershell
    assert "param(" not in powershell.split("function", 1)[0]
    assert "--host" in powershell and "Invoke-Expression" not in powershell
    assert "git config" not in shell + powershell and "-Verb RunAs" not in powershell


@pytest.mark.parametrize("joined", [False, True])
def test_powershell_probe_never_receives_named_password_or_database_credentials(
    tmp_path, joined
):
    executable = powershell_executable()
    if not executable:
        pytest.skip("PowerShell unavailable")
    root = wrapper_fixture(tmp_path, "ps1")
    wrapper = root / "launch.ps1"
    source = wrapper.read_text(encoding="utf-8")
    code = (
        "import json,os,sys; from pathlib import Path; "
        'Path(os.environ["WRAPPER_PROBE_RECORD"]).write_text(json.dumps({'
        'key:os.environ.get(key) for key in ["CUSTOM_SOURCE_NAME","LINKLET_DATABASE_URL",'
        '"INSECURE_PASS","NODE_TLS_REJECT_UNAUTHORIZED"]})); '
        'print(json.dumps({"version":list(sys.version_info[:3]),"prefix":sys.prefix}))'
    )
    source, count = re.subn(
        r"\$probe = '[^\n]*'", lambda _: "$probe = '" + code + "'", source
    )
    assert count == 1
    wrapper.write_text(source, encoding="utf-8")
    env = wrapper_environment(tmp_path)
    env["CUSTOM_SOURCE_NAME"] = SECRET
    env["LINKLET_DATABASE_URL"] = (
        "postgresql+psycopg://account:private-value@db/linklet"
    )
    env["INSECURE_PASS"] = "true"
    env["WRAPPER_PROBE_RECORD"] = str(tmp_path / "probe.json")
    flag = (
        ["--default-admin-password-env=CUSTOM_SOURCE_NAME"]
        if joined
        else ["--default-admin-password-env", "CUSTOM_SOURCE_NAME"]
    )
    result = subprocess.run(
        [
            executable,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(wrapper),
            "--python",
            REAL_PYTHON,
            *flag,
        ],
        check=False,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert result.returncode == 23, result.stderr
    probe = json.loads((tmp_path / "probe.json").read_text(encoding="utf-8"))
    assert probe == {
        "CUSTOM_SOURCE_NAME": None,
        "LINKLET_DATABASE_URL": None,
        "INSECURE_PASS": None,
        "NODE_TLS_REJECT_UNAUTHORIZED": "1",
    }
    assert SECRET not in result.stdout + result.stderr


def bootstrap_test_wrapper(root: Path, suffix: str, env: dict):
    """Force missing Python and replace the installer, never an OS installation."""
    wrapper = root / f"launch.{suffix}"
    source = wrapper.read_text(encoding="utf-8")
    if suffix == "ps1":
        marker = "try {\n    $readOnly = $false"
        injection = """
function Find-Python { return $null }
function Find-Executable { param($Name); return 'mock-winget' }
function Invoke-ForegroundChild {
    param($Executable, $Arguments, $Capture = $true)
    [IO.File]::WriteAllText($env:WRAPPER_INSTALLER_RECORD, (ConvertTo-Json -InputObject @($Arguments) -Compress))
    return [PSCustomObject] @{ Code = 0; Output = '' }
}
"""
    else:
        marker = 'if [ -n "${CONDA_PREFIX-}" ] && [ "$IGNORE_CONDA" = 0 ]; then'
        injection = """
select_fallback() { return 1; }
clean_run() { printf '%s' 'mock installer only' >"$WRAPPER_INSTALLER_RECORD"; return 1; }
"""
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        winget = fake_bin / "winget"
        winget.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        winget.chmod(0o755)
        env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
    assert source.count(marker) == 1
    wrapper.write_text(source.replace(marker, injection + marker), encoding="utf-8")


@pytest.mark.parametrize("suffix", ["ps1", "sh"])
@pytest.mark.parametrize(
    "mode", ["--no-install", "--no-system-install", "--check-only", "--help"]
)
def test_wrappers_missing_python_modes_do_not_run_mock_installer(
    tmp_path, suffix, mode
):
    executable = powershell_executable() if suffix == "ps1" else shell_executable()
    if not executable:
        pytest.skip(f"{suffix} interpreter unavailable")
    root = wrapper_fixture(tmp_path, suffix)
    env = wrapper_environment(tmp_path)
    env["WRAPPER_INSTALLER_RECORD"] = str(tmp_path / "installer.json")
    bootstrap_test_wrapper(root, suffix, env)
    arguments = [mode, "--yes", "--default-admin-password", SECRET]
    command = [
        executable,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(root / "launch.ps1"),
        *arguments,
    ]
    if suffix == "sh":
        command = [
            executable,
            "-c",
            shlex.join(["sh", str(root / "launch.sh"), *arguments]),
        ]
    result = subprocess.run(
        command,
        check=False,
        cwd=tmp_path,
        env=env,
        input="",
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert result.returncode == (0 if mode == "--help" else 2), result.stderr
    assert not (tmp_path / "installer.json").exists()
    assert (
        not (tmp_path / "argv.json").exists()
        and SECRET not in result.stdout + result.stderr
    )


@pytest.mark.parametrize("suffix", ["ps1", "sh"])
def test_wrapper_password_value_cannot_supply_installer_yes_consent(tmp_path, suffix):
    executable = powershell_executable() if suffix == "ps1" else shell_executable()
    if not executable:
        pytest.skip(f"{suffix} interpreter unavailable")
    root = wrapper_fixture(tmp_path, suffix)
    env = wrapper_environment(tmp_path)
    env["WRAPPER_INSTALLER_RECORD"] = str(tmp_path / "installer.json")
    bootstrap_test_wrapper(root, suffix, env)
    arguments = ["--default-admin-password", "--yes"]
    command = [
        executable,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(root / "launch.ps1"),
        *arguments,
    ]
    if suffix == "sh":
        command = [
            executable,
            "-c",
            shlex.join(["sh", str(root / "launch.sh"), *arguments]),
        ]
    result = subprocess.run(
        command,
        check=False,
        cwd=tmp_path,
        env=env,
        input="",
        capture_output=True,
        text=True,
        timeout=40,
    )
    assert result.returncode == 2, result.stderr
    assert (
        not (tmp_path / "installer.json").exists()
        and not (tmp_path / "argv.json").exists()
    )
