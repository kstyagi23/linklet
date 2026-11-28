"""Portable launcher tests that never spawn servers or alter networking."""

import importlib.util
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def module(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def test_dev_rejects_missing_tools(monkeypatch, capsys) -> None:
    dev = module("dev")
    monkeypatch.setattr(dev.sys, "argv", ["dev.py"])
    monkeypatch.setattr(dev.shutil, "which", lambda _: None)
    with pytest.raises(SystemExit) as error:
        dev.main()
    assert error.value.code == 2
    assert "Install uv" in capsys.readouterr().err


def test_dev_rejects_production(tmp_path, monkeypatch, capsys) -> None:
    dev = module("dev")
    (tmp_path / "services/control-plane").mkdir(parents=True)
    (tmp_path / "services/control-plane/pyproject.toml").touch()
    monkeypatch.setattr(dev, "ROOT", tmp_path)
    monkeypatch.setattr(dev.sys, "argv", ["dev.py", "--api-only"])
    monkeypatch.setattr(dev.shutil, "which", lambda name: name)
    monkeypatch.setenv("LINKLET_ENV", "production")
    with pytest.raises(SystemExit) as error:
        dev.main()
    assert error.value.code == 2
    assert "development-only" in capsys.readouterr().err


def test_dev_supervises_children_without_bootstrap_secret(
    tmp_path, monkeypatch
) -> None:
    dev = module("dev")
    (tmp_path / "services/control-plane").mkdir(parents=True)
    (tmp_path / "services/control-plane/pyproject.toml").touch()
    (tmp_path / "node_modules").mkdir()
    monkeypatch.setattr(dev, "ROOT", tmp_path)
    monkeypatch.setattr(dev.sys, "argv", ["dev.py"])
    monkeypatch.setattr(dev.shutil, "which", lambda name: name)
    monkeypatch.setenv("LINKLET_ENV", "development")
    monkeypatch.setenv("LINKLET_HOST", "127.0.0.1")
    monkeypatch.delenv("LINKLET_CORS_ORIGINS", raising=False)
    monkeypatch.setenv("LINKLET_BOOTSTRAP_PASSWORD", "not-a-real-bootstrap-credential")
    calls = []
    stopped = []
    children = []

    class Child:
        def __init__(self, command, **kwargs):
            self.pid = 9000 + len(children)
            self.code = 7 if not children else None
            self.waited = False
            children.append(self)
            calls.append((command, kwargs))

        def poll(self):
            return self.code

        def wait(self, timeout=None):
            self.waited = True
            return self.code or 0

    monkeypatch.setattr(dev.subprocess, "Popen", Child)
    monkeypatch.setattr(
        dev.subprocess, "run", lambda command, **_: stopped.append(command)
    )
    monkeypatch.setattr(dev.signal, "signal", lambda *_: None)
    if os.name != "nt":
        monkeypatch.setattr(dev.os, "killpg", lambda pid, _: stopped.append(pid))
    assert dev.main() == 7
    assert len(calls) == 2
    assert "LINKLET_BOOTSTRAP_PASSWORD" not in calls[0][1]["env"]
    assert calls[0][1]["env"]["NODE_TLS_REJECT_UNAUTHORIZED"] == "1"
    assert calls[0][1]["env"]["LINKLET_HOST"] == "127.0.0.1"
    assert "127.0.0.1:5173" in calls[0][1]["env"]["LINKLET_CORS_ORIGINS"]
    assert calls[0][1]["cwd"] == tmp_path
    assert stopped
    assert all(child.waited for child in children)


def test_check_stops_at_first_failure(monkeypatch) -> None:
    check = module("check")
    monkeypatch.setattr(check.sys, "argv", ["check.py"])
    monkeypatch.setattr(check.shutil, "which", lambda name: name)
    calls = []

    class Result:
        returncode = 17

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return Result()

    monkeypatch.setattr(check.subprocess, "run", run)
    assert check.main() == 17
    assert len(calls) == 1
    assert calls[0][1]["env"]["NODE_TLS_REJECT_UNAUTHORIZED"] == "1"
