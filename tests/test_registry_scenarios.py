"""Registry metadata may be damaged; a live lifetime lock still owns the IDB."""

import json

import pytest

from ida_nexus import _registry as registry
from ida_nexus._registry import (
    FileLock,
    InstanceIdentity,
    InstanceRegistration,
    InstanceState,
)


@pytest.fixture
def published(tmp_path):
    registration = InstanceRegistration(
        tmp_path / "registry",
        InstanceIdentity(str(tmp_path / "db.i64"), "", "idalib", managed=True),
        token="test-token",
    )
    try:
        entry = registration.publish(12345)
        yield registration, entry
    finally:
        registration.release()


def test_invalid_live_record_is_not_reaped_until_lock_is_released(published):
    registration, _entry = published
    path = registration.registry_path
    path.write_text("{partial JSON", encoding="utf-8")
    assert registry.scan_instances(registration.directory) == []
    assert path.exists()
    registration.release()
    assert path.exists()  # release cannot authenticate malformed metadata
    assert registry.scan_instances(registration.directory) == []
    assert not path.exists()


@pytest.mark.parametrize("payload", [{"token": "someone-else"}, [], "malformed"])
def test_withdraw_never_deletes_unauthenticated_record(published, payload):
    registration, _entry = published
    path = registration.registry_path
    data = payload if isinstance(payload, str) else json.dumps(payload)
    path.write_text(data, encoding="utf-8")
    registration.release()
    registration.release()
    assert path.read_text(encoding="utf-8") == data
    lock = FileLock(registration.lock.path)
    try:
        lock.acquire(timeout=0)
    finally:
        lock.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("record_id", "wrong"),
        ("backend", "other"),
        ("pid", True),
        ("pid", 0),
        ("port", 0),
        ("port", 65536),
        ("token", ""),
        ("version", True),
        ("idb_path", ""),
        ("idb_key", "wrong"),
        ("exe_path", None),
        ("managed", "yes"),
        ("started_at", "yesterday"),
    ],
)
def test_invalid_identity_fields_cannot_be_loaded_or_reap_live_owner(
    published, field, value
):
    registration, entry = published
    payload = entry._registry_payload()
    payload[field] = value
    path = registration.registry_path
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises((ValueError, TypeError)):
        registry.load_registry_entry(path)
    assert registry.scan_instances(registration.directory) == []
    assert path.exists()


@pytest.mark.parametrize("boundary", ["fsync", "replace"])
def test_failed_publication_leaves_no_partial_record_and_can_retry(
    tmp_path, monkeypatch, boundary
):
    registration = InstanceRegistration(
        tmp_path / "registry",
        InstanceIdentity(str(tmp_path / "db.i64"), "", "idalib"),
        token="test-token",
    )
    try:
        with monkeypatch.context() as patch:

            def fail(*_args):
                raise OSError("publication failed")

            patch.setattr(registry.os, boundary, fail)
            with pytest.raises(OSError, match="publication failed"):
                registration.publish(12345)
        assert list(registration.directory.glob("*.json")) == []
        assert list(registration.directory.glob("*.tmp")) == []
        entry = registration.publish(12345)
        assert registration.publish(54321) is entry
        assert registration.registry_path is not None
        assert registry.load_registry_entry(registration.registry_path) == entry
    finally:
        registration.release()


def test_failed_health_probe_blocks_live_owner_without_reaping(published, monkeypatch):
    registration, entry = published
    monkeypatch.setattr(
        registry, "probe_health", lambda *_a, **_k: (False, "identity mismatch")
    )
    found = registry.scan_instances(registration.directory)
    assert len(found) == 1
    assert found[0].instance == entry
    assert found[0].state is InstanceState.BLOCKED
    assert found[0].detail is not None
    assert "identity mismatch" in found[0].detail
    assert registration.registry_path.exists()


def test_probe_health_reports_http_status_timeout_and_success(tmp_path):
    from dataclasses import replace

    from test_instance_management import StaticBackend

    from ida_nexus._runtime import AnalysisState
    from ida_nexus._server import NexusHTTPServer

    server = NexusHTTPServer(
        StaticBackend(),
        InstanceIdentity(str(tmp_path / "db.i64"), "", "idalib", managed=False),
        AnalysisState(),
        tmp_path / "registry",
        token="secret-token",
    )
    server.start()
    try:
        assert server.entry is not None
        assert registry.probe_health(server.entry) == (True, None)

        bad_token = replace(server.entry, _token="wrong-token")
        assert registry.probe_health(bad_token) == (False, "HTTP 401")

        bad_identity = replace(server.entry, pid=server.entry.pid + 1)
        ok, detail = registry.probe_health(bad_identity)
        assert not ok
        assert detail == "health identity did not match the registry entry"
    finally:
        server.stop()
        server.release_registration()

    ok, detail = registry.probe_health(server.entry or bad_token, timeout=0.5)
    assert not ok
    assert detail is not None


def test_probe_health_reports_timeout_cleanly(published, monkeypatch):
    _registration, entry = published

    class TimeoutConnection:
        def __init__(self, *_a, **_k):
            pass

        def request(self, *_a, **_k):
            raise TimeoutError("timed out")

        def close(self):
            pass

    monkeypatch.setattr(registry.http.client, "HTTPConnection", TimeoutConnection)
    assert registry.probe_health(entry, timeout=0.1) == (False, "timeout")


def test_registration_update_refreshes_idb_path_and_preserves_id0_path(tmp_path):
    old_idb = tmp_path / "x.exe.i64"
    new_idb = tmp_path / "y.i64"
    id0 = tmp_path / "x.exe.id0"
    registration = InstanceRegistration(
        tmp_path / "registry",
        InstanceIdentity(
            str(old_idb), str(tmp_path / "x.exe"), "gui", id0_path=str(id0)
        ),
        token="gui-token",
    )
    try:
        first = registration.publish(12345)
        assert first.id0_path == registry.canonical_path(id0)
        assert registration.registry_path is not None
        assert registry.load_registry_entry(registration.registry_path) == first
        assert first.health_identity()["id0_path"] == first.id0_path

        # Identical identity is a no-op.
        assert registration.update(registration.identity) is first

        updated = registration.update(
            InstanceIdentity(
                str(new_idb), str(tmp_path / "x.exe"), "gui", id0_path=str(id0)
            )
        )
        assert updated is not first
        assert updated.record_id == first.record_id
        assert updated.port == first.port
        assert updated.started_at == first.started_at
        assert updated.idb_path == registry.canonical_path(new_idb)
        assert updated.idb_key == registry.idb_key(new_idb)
        assert updated.id0_path == registry.canonical_path(id0)
        assert registry.load_registry_entry(registration.registry_path) == updated
    finally:
        registration.release()


def test_load_registry_entry_tolerates_missing_id0_path_from_older_peer(published):
    registration, entry = published
    assert registration.registry_path is not None
    payload = entry._registry_payload()
    assert "id0_path" not in payload
    assert "id0_path" not in entry.health_identity()
    loaded = registry.load_registry_entry(registration.registry_path)
    assert loaded.id0_path == ""


def test_sync_database_paths_retries_after_transient_update_failure(
    tmp_path, monkeypatch
):
    import sys
    from types import SimpleNamespace

    from ida_nexus._session import NexusSession

    new_idb = str(tmp_path / "y.i64")
    exe = str(tmp_path / "x.exe")
    id0 = str(tmp_path / "x.exe.id0")
    fake_loader = SimpleNamespace(
        PATH_TYPE_IDB=1,
        PATH_TYPE_ID0=2,
        get_path=lambda kind: new_idb if kind == 1 else id0,
    )
    fake_nalt = SimpleNamespace(get_input_file_path=lambda: exe)
    monkeypatch.setitem(sys.modules, "ida_loader", fake_loader)
    monkeypatch.setitem(sys.modules, "ida_nalt", fake_nalt)

    attempts: list[tuple[str, str, str]] = []

    class FlakyServer:
        def update_identity(self, *, idb_path, exe_path, id0_path):
            attempts.append((idb_path, exe_path, id0_path))
            if len(attempts) == 1:
                raise OSError("transient sharing violation")
            return object()

    session = NexusSession(backend="gui", managed=False)
    session.server = FlakyServer()  # type: ignore[assignment]
    session._last_raw_paths = (str(tmp_path / "x.exe.i64"), exe, id0)

    with pytest.raises(OSError, match="transient sharing violation"):
        session.sync_database_paths()
    assert session._last_raw_paths == (str(tmp_path / "x.exe.i64"), exe, id0)

    # Next sync must retry and only cache the new paths once update_identity succeeds.
    session.sync_database_paths()
    assert len(attempts) == 2
    assert session._last_raw_paths == (new_idb, exe, id0)

    # Subsequent sync with unchanged paths is a no-op.
    session.sync_database_paths()
    assert len(attempts) == 2
