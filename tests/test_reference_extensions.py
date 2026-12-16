"""Plugin documents, snapshot lifetime, and the no-database CLI path."""

import importlib.util
import json
import os
import subprocess
import sys
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from ida_nexus import (
    DatabaseManager,
    reference,
    register_reference,
    unregister_reference,
)
from ida_nexus import _reference_cache as cache
from ida_nexus.cli import main


def test_registration_replaces_documents_without_changing_api_rankings():
    before = reference("decompile function")
    name = "my_plugin.examples"
    try:
        register_reference(name, "```python\nimport foo_api\n```", keywords="emulation")
        for query in (name, "foo_api", "emulation"):
            text = reference(query)
            assert "Additional references:" in text and name in text
            assert "import foo_api" in text
            assert "No matching" not in text
        assert "emulation" not in reference("foo_api")
        register_reference(name, "decompile function using bar_api")
        assert name not in reference("foo_api")
        output = reference("decompile function")
        assert output.count(name) == 1 and "bar_api" in output
        # The guide can now appear between API results, not just after them.
        sources = [line for line in before.splitlines() if line.startswith("Source: ")]
        assert sources
        assert [
            line for line in output.splitlines() if line.startswith("Source: ")
        ] == sources
    finally:
        unregister_reference(name)
    unregister_reference(name)
    assert reference("decompile function") == before


@pytest.mark.parametrize("name,content", [(" ", "content"), ("plugin", "")])
def test_invalid_document(name, content):
    with pytest.raises(ValueError):
        register_reference(name, content)


@pytest.mark.parametrize(
    ("name", "content", "keywords"),
    [
        (123, "content", ""),
        ("plugin", None, ""),
        ("plugin", "content", ["emulation"]),
    ],
)
def test_non_string_document_fields_rejected(name, content, keywords):
    with pytest.raises(TypeError):
        register_reference(name, content, keywords=keywords)


@pytest.fixture
def exporter(tmp_path, monkeypatch):
    idat = tmp_path / "idat"
    idat.touch()
    monkeypatch.setattr(cache, "find_ida_executable", lambda name: idat)
    monkeypatch.setattr(cache, "nexus_plugin_installed", lambda: True)
    monkeypatch.setattr(cache, "_idausr_dirs", lambda: [tmp_path / "idausr"])
    monkeypatch.setattr(cache, "get_state_dir", lambda: tmp_path)
    monkeypatch.delenv("IDA_NEXUS_IDALIB_ONLY", raising=False)
    monkeypatch.delenv("IDAPYTHON_VENV_EXECUTABLE", raising=False)
    cache._cached.cache_clear()
    calls = []

    def run(command, *, cwd, env, **kwargs):
        calls.append(command)
        assert command[:4] == [str(idat), "-A", "-t", "-a"]
        assert command[4].startswith("-L")
        assert env["TVHEADLESS"] == "1" and "VIRTUAL_ENV" not in env
        snapshot = {
            "version": "test",
            "entries": [],
            "packages": [],
            "examples": [],
            "documents": [
                {"name": "probe", "keywords": "", "content": f"export {len(calls)}"}
            ],
        }
        (Path(cwd) / "reference.json").write_text(
            json.dumps(snapshot), encoding="utf-8"
        )

    monkeypatch.setattr(cache.subprocess, "run", run)
    return calls, cache._cache_path(idat)


def test_default_shared_between_cli_and_manager(exporter, capsys):
    calls, path = exporter
    manager = DatabaseManager()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(manager.reference, ["probe"] * 4))
    assert all("export 1" in result for result in results)
    assert len(calls) == 1
    assert main(["reference", "probe"]) == 0
    assert capsys.readouterr().out == results[0] + "\n"
    assert len(calls) == 1
    assert main(["reference", "--refresh"]) == 0
    assert "export 2" in manager.reference("probe")
    assert main(["reference", "--refresh", "probe"]) == 0
    assert "export 3" in capsys.readouterr().out
    os.utime(path, (0, 0))
    assert "export 4" in manager.reference("probe")
    path.write_text("not-json")
    assert "export 5" in manager.reference("probe")
    assert len(calls) == 5


def test_invalid_document_fields_regenerate_snapshot(exporter):
    calls, path = exporter
    cache.default_reference("probe")
    data = json.loads(path.read_bytes())
    data["documents"][0]["keywords"] = ["not", "a string"]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert "export 2" in cache.default_reference("probe")
    assert len(calls) == 2


def test_cached_snapshot_invalidates_even_with_identical_mtime(exporter, tmp_path):
    _calls, path = exporter
    assert "export 1" in cache.default_reference("probe")
    original_mtime = path.stat().st_mtime_ns
    replacement = tmp_path / "replacement.json"
    replacement.write_text(
        json.dumps(
            {
                "version": "test",
                "entries": [],
                "packages": [],
                "examples": [],
                "documents": [{"name": "probe", "keywords": "", "content": "replaced"}],
            }
        ),
        encoding="utf-8",
    )
    os.utime(replacement, ns=(original_mtime, original_mtime))
    os.replace(replacement, path)
    assert "replaced" in cache.default_reference("probe")


def test_cache_key_tracks_idapython_venv(exporter, monkeypatch):
    _calls, default_path = exporter
    idat = default_path.parents[1] / "idat"
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", "/venv/a/bin/python")
    path_a = cache._cache_path(idat)
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", "/venv/b/bin/python")
    path_b = cache._cache_path(idat)
    assert len({default_path, path_a, path_b}) == 3


def test_export_failure_preserves_snapshot_and_includes_diagnostics(
    exporter, monkeypatch
):
    calls, path = exporter
    cache.default_reference("probe")
    before = path.read_bytes()

    def fail(command, *, cwd, **kwargs):
        calls.append(command)
        (Path(cwd) / "idat.log").write_text("ImportError: no ida_nexus\n")
        raise subprocess.CalledProcessError(
            1, command, output=b"fatal startup failure\n"
        )

    monkeypatch.setattr(cache.subprocess, "run", fail)
    with pytest.raises(cache.WorkerStartError) as err:
        cache.refresh_reference()
    assert "ImportError: no ida_nexus" in str(err.value)
    assert "fatal startup failure" in str(err.value)
    assert path.read_bytes() == before

    def timeout(command, **kwargs):
        calls.append(command)
        raise subprocess.TimeoutExpired(command, 120, output=b"partial output")

    monkeypatch.setattr(cache.subprocess, "run", timeout)
    with pytest.raises(SystemExit) as exc:
        main(["reference", "--refresh"])
    assert exc.value.code == 1 and path.read_bytes() == before
    os.utime(path, (0, 0))
    assert cache.default_reference("Names.get_at") == reference("Names.get_at")
    assert len(calls) == 3  # No automatic retry immediately after a failed export.
    with pytest.raises(cache.WorkerStartError, match="partial output"):
        cache.refresh_reference()
    assert len(calls) == 4  # Explicit refresh always retries.


def test_no_export_for_empty_idalib_only_or_missing_plugin(exporter, monkeypatch):
    calls, _ = exporter
    with pytest.raises(ValueError, match="must not be empty"):
        cache.default_reference("  ")

    monkeypatch.setattr(cache, "nexus_plugin_installed", lambda: False)
    assert cache.default_reference("Names.get_at") == reference("Names.get_at")
    with pytest.raises(cache.WorkerStartError, match="plugin is not installed"):
        cache.refresh_reference()
    assert not calls

    monkeypatch.setattr(cache, "nexus_plugin_installed", lambda: True)
    monkeypatch.setenv("IDA_NEXUS_IDALIB_ONLY", "1")
    assert cache.default_reference("Names.get_at") == reference("Names.get_at")
    try:
        register_reference("clientonly", "Not available in IDA")
        assert "Not available in IDA" not in cache.default_reference("clientonly")
    finally:
        unregister_reference("clientonly")
    assert not calls


def test_cli_validation_and_unopened_database(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["reference"])
    assert exc.value.code == 2
    assert "required" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["reference", "--database", str(tmp_path / "missing.i64"), "--refresh"])
    assert exc.value.code == 2
    capsys.readouterr()

    with pytest.raises(SystemExit) as exc:
        main(["reference", "--database", str(tmp_path / "missing.i64"), "probe"])
    assert exc.value.code == 1
    assert "ida-nexus reference:" in capsys.readouterr().err


def test_bootstrap_reference_script_exports_and_handles_errors(
    tmp_path, monkeypatch, capsys
):
    output = tmp_path / "snapshot.json"
    exit_codes: list[int] = []
    db_flags: list[int] = []

    ida_pro = types.ModuleType("ida_pro")
    ida_pro.qexit = exit_codes.append  # type: ignore[attr-defined]
    idc = types.ModuleType("idc")
    idc.ARGV = ["ida_nexus_reference.py", str(output)]  # type: ignore[attr-defined]
    ida_loader = types.ModuleType("ida_loader")
    ida_loader.DBFL_KILL = 0x20  # type: ignore[attr-defined]
    ida_loader.set_database_flag = db_flags.append  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "ida_pro", ida_pro)
    monkeypatch.setitem(sys.modules, "idc", idc)
    monkeypatch.setitem(sys.modules, "ida_loader", ida_loader)

    def run_bootstrap() -> None:
        spec = importlib.util.spec_from_file_location(
            "_test_ida_nexus_reference", cache._BOOTSTRAP
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

    try:
        register_reference("boot.probe", "bootstrap doc", keywords="bootkw")
        run_bootstrap()
    finally:
        unregister_reference("boot.probe")

    assert exit_codes == [0]
    assert db_flags == [0x20]
    loaded = cache._read(output)
    assert {
        "name": "boot.probe",
        "content": "bootstrap doc",
        "keywords": "bootkw",
    } in loaded.documents.items

    # An unwritable output path reports a traceback and exits 1 cleanly.
    idc.ARGV = ["ida_nexus_reference.py", str(tmp_path)]  # type: ignore[attr-defined]
    run_bootstrap()
    assert exit_codes == [0, 1]
    assert db_flags == [0x20, 0x20]
    assert "Traceback" in capsys.readouterr().err
