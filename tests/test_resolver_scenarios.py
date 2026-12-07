"""Safety gates before starting IDA; inject failures only at OS/race boundaries."""

import json
import os
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock

import pytest
from test_database_state import write_id0

import ida_nexus._resolver as resolver
from ida_nexus import (
    AmbiguousDatabaseError,
    DatabaseBusyError,
    DatabaseOpenError,
    NoDatabaseInstanceError,
    WorkerStartError,
    probe_database_state,
)
from ida_nexus._registry import (
    REGISTRY_DIR,
    SPAWN_DIR,
    BackendName,
    DiscoveredDatabase,
    FileLock,
    InstanceIdentity,
    InstanceRegistration,
    InstanceState,
    idb_key,
)
from ida_nexus.database_state import expected_idb_path


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"original input")
    return path


@pytest.fixture
def records(source):
    with ExitStack() as cleanup:

        def create(
            *,
            backend: BackendName = "idalib",
            state=InstanceState.READY,
            path=None,
            record_suffix=None,
        ):
            registration = InstanceRegistration(
                REGISTRY_DIR,
                InstanceIdentity(
                    str(path or expected_idb_path(source)),
                    str(source),
                    backend,
                ),
                token="test-token",
                record_suffix=record_suffix,
            )
            cleanup.callback(registration.release)
            return DiscoveredDatabase(
                registration.publish(12345), state, "owner is draining"
            )

        yield create


def never_spawn(*_args):
    pytest.fail("unsafe state must not launch a worker")


@pytest.mark.parametrize("backend", ["gui", "idalib"])
@pytest.mark.parametrize(
    "ambiguous", [False, True], ids=["blocked-owner", "two-owners"]
)
def test_unavailable_or_ambiguous_owner_is_never_replaced(
    source, records, monkeypatch, backend, ambiguous
):
    owners = [records(backend=backend, state=InstanceState.BLOCKED)]
    if ambiguous:
        owners.append(records(backend=backend))
    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: owners)
    error = AmbiguousDatabaseError if ambiguous else DatabaseBusyError
    with pytest.raises(error):
        resolver.resolve_instance(source, spawner=never_spawn)


@pytest.mark.parametrize("late_owner", [False, True])
def test_fresh_database_refuses_owner_on_either_side_of_spawn_lock(
    source, records, monkeypatch, late_owner
):
    owner = records()
    scans = iter([[], [owner]] if late_owner else [[owner]])
    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: next(scans))
    with pytest.raises(DatabaseBusyError, match="fresh database"):
        resolver.resolve_instance(source, new_database=True, spawner=never_spawn)
    assert source.read_bytes() == b"original input"
    lock = FileLock(SPAWN_DIR / f"{idb_key(expected_idb_path(source))}.lock")
    try:
        lock.acquire(timeout=0)
    finally:
        lock.close()


def test_explicit_output_does_not_attach_to_gui_for_same_executable(
    source, records, monkeypatch
):
    gui = records(backend="gui")
    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: [gui])
    assert resolver.resolve_instance(source, spawn=False) == gui.instance
    with pytest.raises(NoDatabaseInstanceError):
        resolver.resolve_instance(
            source,
            output_database=source.parent / "custom.i64",
            spawn=False,
            spawner=never_spawn,
        )


@pytest.mark.parametrize("relative", [False, True])
def test_missing_source_releases_spawn_lock_for_later_retry(
    source, monkeypatch, relative
):
    source.unlink()
    monkeypatch.chdir(source.parent)
    path = source.name if relative else source
    with pytest.raises(FileNotFoundError) as error:
        resolver.resolve_instance(path, spawner=never_spawn)
    assert str(error.value) == f"File not found: {source.resolve()}"
    lock = FileLock(SPAWN_DIR / f"{idb_key(expected_idb_path(source))}.lock")
    try:
        lock.acquire(timeout=0)
    finally:
        lock.close()


@pytest.mark.parametrize(
    "dirty", [False, True], ids=["clean-unpacked", "crashed-unpacked"]
)
def test_custom_unpacked_output_without_packed_base_is_preserved(source, dirty):
    output = source.parent / "custom.i64"
    id0 = output.with_suffix(".id0")
    write_id0(id0, dirty=dirty)
    original = id0.read_bytes()
    with pytest.raises(DatabaseOpenError, match="custom output"):
        resolver.resolve_instance(source, output_database=output, spawner=never_spawn)
    assert id0.read_bytes() == original
    assert not output.exists()


@pytest.mark.parametrize("failure", ["backup", "in_use", "unknown"])
def test_failed_or_racing_crash_backup_never_starts_worker(
    source, monkeypatch, failure
):
    idb = Path(expected_idb_path(source))
    idb.write_bytes(b"last saved database")
    id0 = idb.with_suffix(".id0")
    write_id0(id0, dirty=True)
    before = id0.read_bytes()
    original_backup = resolver._backup_unpacked_database

    def backup(state):
        if failure == "backup":
            raise OSError("disk full")
        result = original_backup(state)
        # The owner/state changes after the actual copy, before IDA opens it.
        changed = dict(state, state=failure, error="header changed")
        monkeypatch.setattr(resolver, "probe_database_state", lambda *_a, **_k: changed)
        return result

    monkeypatch.setattr(resolver, "_backup_unpacked_database", backup)
    error = DatabaseBusyError if failure == "in_use" else DatabaseOpenError
    with pytest.raises(error):
        resolver.resolve_instance(source, spawner=never_spawn)
    assert id0.read_bytes() == before
    assert idb.read_bytes() == b"last saved database"
    assert source.read_bytes() == b"original input"


def test_launcher_failure_reports_child_log_and_allows_retry(source, tmp_path):
    log = tmp_path / "abcdef.log"
    log.write_text("IDA could not open database: loader failure", encoding="utf-8")
    calls = []

    def failed_spawn(*_args):
        calls.append(True)
        return resolver.SpawnedWorker(
            Mock(spec=subprocess.Popen, pid=123, poll=Mock(return_value=7)),
            log,
            "abcdef",
        )

    for _ in range(2):
        with pytest.raises(WorkerStartError, match="status 7") as error:
            resolver.resolve_instance(source, spawner=failed_spawn)
        assert "loader failure" in str(error.value)
    assert len(calls) == 2
    assert probe_database_state(source)["state"] == "missing"


@pytest.mark.parametrize("same_database", [False, True])
def test_await_ready_ignores_unrelated_record_with_same_pid(
    source, records, monkeypatch, tmp_path, same_database
):
    unrelated = records(
        path=None if same_database else tmp_path / "other.i64",
        record_suffix="111111",
    )
    launched = records(record_suffix="abcdef")
    # Different PID namespaces can publish the same numeric PID. Both real
    # registrations here use this process's PID to reproduce that collision.
    assert unrelated.instance.pid == launched.instance.pid
    monkeypatch.setattr(
        resolver, "_scan_until", lambda *_a, **_k: [unrelated, launched]
    )

    result = resolver._await_ready(
        resolver.SpawnedWorker(
            Mock(
                spec=subprocess.Popen,
                pid=launched.instance.pid,
                poll=Mock(return_value=None),
            ),
            tmp_path / "abcdef.log",
            "abcdef",
        ),
        expected_idb_path(source),
        time.monotonic() + 1,
    )

    assert result == launched.instance


def test_worker_ready_for_wrong_database_is_never_returned(
    source, records, monkeypatch, tmp_path
):
    wrong = records(path=tmp_path / "wrong.i64")
    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: [wrong])
    with pytest.raises(WorkerStartError, match="expected"):
        resolver._await_ready(
            resolver.SpawnedWorker(
                Mock(spec=subprocess.Popen, pid=wrong.instance.pid),
                tmp_path / "wrong.log",
                wrong.instance.record_id.rsplit("-", 1)[-1],
            ),
            str(source),
            time.monotonic() + 1,
        )


def test_startup_timeout_keeps_last_health_failure_and_log(
    source, records, monkeypatch, tmp_path
):
    blocked = records(state=InstanceState.BLOCKED)
    unrelated = records()
    # Give the unrelated record a different launcher identity.
    from dataclasses import replace

    unrelated = replace(unrelated, instance=replace(unrelated.instance, pid=999999))
    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: [unrelated, blocked])
    log = tmp_path / "blocked.log"
    log.write_text("waiting for analysis", encoding="utf-8")
    with pytest.raises(WorkerStartError, match="timed out") as error:
        resolver._await_ready(
            resolver.SpawnedWorker(
                Mock(
                    spec=subprocess.Popen,
                    pid=blocked.instance.pid,
                    poll=Mock(return_value=None),
                ),
                log,
                blocked.instance.record_id.rsplit("-", 1)[-1],
            ),
            expected_idb_path(source),
            time.monotonic() + 0.03,
        )
    assert "owner is draining" in str(error.value)
    assert "waiting for analysis" in str(error.value)


@pytest.mark.parametrize("pinned", [False, True])
def test_launch_guard_preserves_worker_environment_and_directory_policy(
    source, monkeypatch, tmp_path, pinned
):
    """Adding the private guard must not leak the parent's environment."""
    monkeypatch.setenv("IDA_NEXUS_IDALIB_ONLY", "1")
    monkeypatch.setenv("NEXUS_PARENT_SECRET", "do not leak")
    monkeypatch.setattr(resolver, "_find_console_script", lambda _name: sys.executable)
    report = tmp_path / "environment.json"
    child_cwd = tmp_path / "child"
    child_cwd.mkdir()
    script = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "from ida_nexus._launch import _STARTUP_GUARD_ENV, _disarm_startup_cleanup\n"
        "guard = Path(os.environ[_STARTUP_GUARD_ENV])\n"
        "assert guard.is_file()\n"
        "_disarm_startup_cleanup()\n"
        "assert not guard.exists()\n"
        "Path(sys.argv[1]).write_text(json.dumps({\n"
        " 'secret': os.environ.get('NEXUS_PARENT_SECRET'),\n"
        " 'cwd': os.getcwd(), 'pinned': os.environ.get('NEXUS_PINNED')}))\n"
    )
    monkeypatch.setattr(
        resolver,
        "worker_command",
        lambda *_a, **_k: [sys.executable, "-c", script, str(report)],
    )
    environment = {"NEXUS_PINNED": "yes"}
    for key in ("SYSTEMROOT", "APPDATA"):
        if key in os.environ:
            environment[key] = os.environ[key]
    spawned = resolver.spawn_worker(
        str(source),
        expected_idb_path(source),
        20,
        resolver.WorkerLaunchOptions(
            worker_env=environment if pinned else None,
            worker_cwd=str(child_cwd) if pinned else None,
        ),
    )
    try:
        assert spawned.process.wait(timeout=10) == 0
        result = json.loads(report.read_text())
        assert result["secret"] == (None if pinned else "do not leak")
        assert result["pinned"] == ("yes" if pinned else None)
        assert Path(result["cwd"]) == (child_cwd if pinned else Path.cwd()).resolve()
    finally:
        if spawned.process.poll() is None:
            spawned.process.kill()
            spawned.process.wait(timeout=10)
        if spawned.startup_guard is not None:
            spawned.startup_guard.unlink(missing_ok=True)


def test_resolve_instance_hands_the_pin_to_the_spawner(source, monkeypatch):
    seen = {}

    def capture(_source, _expected_idb, _lease_grace, options):
        seen["options"] = options
        raise WorkerStartError("stop before starting IDA")

    monkeypatch.setattr(resolver, "_scan_until", lambda *_a, **_k: [])
    with pytest.raises(WorkerStartError):
        resolver.resolve_instance(
            source,
            worker_env={"HOME": "/tmp"},
            worker_cwd=Path("/srv/work"),
            spawner=capture,
        )
    assert dict(seen["options"].worker_env) == {"HOME": "/tmp"}
    assert seen["options"].worker_cwd == str(Path("/srv/work"))
