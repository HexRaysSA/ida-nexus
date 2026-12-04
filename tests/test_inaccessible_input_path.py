"""Databases whose stored input file sits on an inaccessible volume (#83)."""

from pathlib import Path

from ida_nexus import instances
from ida_nexus.paths import resolve_or_keep


def _locked(*_args, **_kwargs):
    raise OSError("This drive is locked by BitLocker Drive Encryption")


def test_resolve_or_keep_keeps_stored_path_on_oserror(monkeypatch):
    monkeypatch.setattr(Path, "resolve", _locked)
    assert resolve_or_keep("X:\\locked\\a.exe") == "X:\\locked\\a.exe"


def test_resolve_or_keep_handles_empty_and_resolves(tmp_path):
    assert resolve_or_keep("") == ""
    assert resolve_or_keep(str(tmp_path)) == str(tmp_path.resolve())


def test_path_exists_treats_oserror_as_missing(monkeypatch):
    monkeypatch.setattr(Path, "exists", _locked)
    assert instances._path_exists("X:\\locked\\a.exe") is False
