"""Exact attachment and at-most-once requests over real HTTP/SSE connections."""

import http.client
import time
from types import SimpleNamespace

import pytest
from test_manager_scenarios import (
    database_servers,  # noqa: F401 -- shared server fixture
)

import ida_nexus.handle as handle_module
from ida_nexus import (
    DatabaseHandle,
    DatabaseOpenOptions,
    NexusConnectionError,
    RemoteError,
)


@pytest.mark.parametrize("second_fails", [False, True])
def test_open_re_resolves_once_when_owner_dies_before_lease_handshake(
    databases, monkeypatch, second_fails
):
    first, path, _ = databases()
    second, _, _ = databases()
    entries = [first.entry, second.entry]
    resolves = []
    handshakes = []
    real_handshake = DatabaseHandle._open_lease

    def resolve(*_a, **_k):
        resolves.append(True)
        assert len(resolves) <= 2, "open must not retry indefinitely"
        return entries[len(resolves) - 1]

    def handshake(self, entry):
        handshakes.append(entry)
        if len(handshakes) == 1 or second_fails:
            raise NexusConnectionError("owner crossed shutdown boundary")
        return real_handshake(self, entry)

    monkeypatch.setattr(handle_module, "resolve_instance", resolve)
    monkeypatch.setattr(DatabaseHandle, "_open_lease", handshake)
    if second_fails:
        with pytest.raises(NexusConnectionError):
            DatabaseHandle.open(str(path))
    else:
        with DatabaseHandle.open(str(path)) as handle:
            assert handle.instance == second.entry
            assert handle.execute_python("1")["result"]["code"] == "1"
    assert handshakes == entries
    assert len(resolves) == 2


def test_exact_attach_never_resolves_a_replacement(databases, monkeypatch):
    server, _, _ = databases()

    def forbidden_resolve(*_a, **_k):
        pytest.fail("exact attachment must not resolve a different owner")

    def failed_handshake(*_a):
        raise NexusConnectionError("owner stopped")

    monkeypatch.setattr(handle_module, "resolve_instance", forbidden_resolve)
    monkeypatch.setattr(DatabaseHandle, "_open_lease", failed_handshake)
    with pytest.raises(NexusConnectionError, match="owner stopped"):
        DatabaseHandle.attach(server.entry)


@pytest.mark.parametrize(
    "failure", [TimeoutError, OSError, http.client.RemoteDisconnected]
)
def test_lost_response_never_replays_mutation_and_next_request_reconnects(
    databases, monkeypatch, failure
):
    server, _, _ = databases()
    with DatabaseHandle.attach(server.entry) as handle:
        effects = []
        execute = server.backend.execute_python

        def record_effect(code, *args, **kwargs):
            effects.append(code)
            return execute(code, *args, **kwargs)

        monkeypatch.setattr(server.backend, "execute_python", record_effect)
        connection = handle._rpc_connection_for(handle.instance, 5)
        getresponse = connection.getresponse

        def lose_reply():
            # The server really completed the POST. Lose only its response.
            response = getresponse()
            response.read()
            response.close()
            raise failure("reply lost after mutation")

        monkeypatch.setattr(connection, "getresponse", lose_reply)
        with pytest.raises(NexusConnectionError, match="reply lost"):
            handle.execute_python("mutate-once", operation_id="lost-request")
        assert effects == ["mutate-once"]
        assert handle.connected
        assert handle._active_operation_id is None
        assert handle.execute_python("next")["result"]["code"] == "next"
        assert effects == ["mutate-once", "next"]
        assert handle._rpc_connection is not connection


def test_idle_rpc_connection_is_recycled_without_replacing_lease(databases):
    server, _, _ = databases()
    with DatabaseHandle.attach(server.entry) as handle:
        handle.execute_python("first")
        connection = handle._rpc_connection
        assert connection is not None
        origin = handle.event_origin_id
        handle._rpc_last_used = time.monotonic() - 60
        handle.execute_python("second")
        assert handle._rpc_connection is not connection
        assert connection.sock is None
        assert handle.event_origin_id == origin
        assert handle.instance == server.entry


@pytest.mark.parametrize(
    "status,body,error_type,match",
    [
        (200, b"not json", NexusConnectionError, "not valid JSON"),
        (502, b"proxy failure", NexusConnectionError, "HTTP 502"),
        (200, b"[]", NexusConnectionError, "not a JSON object"),
        (200, b'{"ok":false}', NexusConnectionError, "HTTP 200"),
        (
            409,
            b'{"error":{"code":"save_failed","message":"disk full","retryable":false}}',
            RemoteError,
            "disk full",
        ),
    ],
)
def test_invalid_or_failed_rpc_reply_does_not_poison_lease(
    databases, monkeypatch, status, body, error_type, match
):
    server, _, _ = databases()
    with DatabaseHandle.attach(server.entry) as handle:
        connection = handle._rpc_connection_for(handle.instance, 5)
        getresponse = connection.getresponse

        def replace_reply():
            response = getresponse()
            response.read()
            response.close()
            return SimpleNamespace(status=status, read=lambda: body, close=lambda: None)

        with monkeypatch.context() as patch:
            patch.setattr(connection, "getresponse", replace_reply)
            with pytest.raises(error_type, match=match) as error:
                handle.save_database()
            if error_type is RemoteError:
                assert error.value.code == "save_failed"
                assert error.value.details == {"retryable": False}
        assert handle.connected
        assert handle.execute_python("still usable")["result"]["code"] == "still usable"


def test_close_reuses_idle_rpc_connection_for_release_lease(databases, monkeypatch):
    server, _, _ = databases()
    handle = DatabaseHandle.attach(server.entry)
    try:
        assert handle.execute_python("warm")["result"]["code"] == "warm"
        assert handle._rpc_connection is not None
        assert server._active_leases == 1

        def forbid_new_connection(*_args, **_kwargs):
            pytest.fail("_release_remote_lease should reuse idle _rpc_connection")

        monkeypatch.setattr(
            handle_module.http.client, "HTTPConnection", forbid_new_connection
        )
        handle.close()
        assert server._active_leases == 0
    finally:
        handle.close()


def test_close_falls_back_to_fresh_connection_when_reused_socket_drops(
    databases, monkeypatch
):
    server, _, _ = databases()
    handle = DatabaseHandle.attach(server.entry)
    try:
        assert handle.execute_python("warm")["result"]["code"] == "warm"
        connection = handle._rpc_connection
        assert connection is not None

        def fail_request(*_args, **_kwargs):
            raise http.client.RemoteDisconnected("idle socket closed")

        monkeypatch.setattr(connection, "request", fail_request)
        handle.close()
        assert server._active_leases == 0
    finally:
        handle.close()


def test_stateless_handle_skips_sse_lease_and_runs_rpcs(databases, monkeypatch):
    server, path, _ = databases()

    def forbid_lease(*_args, **_kwargs):
        pytest.fail("stateless handle must not open an SSE lease")

    monkeypatch.setattr(DatabaseHandle, "_open_lease", forbid_lease)

    with DatabaseHandle.open(
        str(path),
        options=DatabaseOpenOptions(spawn=False, lease=False),
    ) as handle:
        assert handle.leased is False
        assert handle.connected is True
        assert handle._lease_connection is None
        assert handle._lease_thread is None
        assert server._active_leases == 0

        assert handle.execute_python("stateless")["result"]["code"] == "stateless"
        connection = handle._rpc_connection
        assert connection is not None
        assert handle.poll_autoanalysis()["complete"] is False
        assert handle.wait_autoanalysis()["complete"] is True
        assert handle.save_database()["saved"] is True
        assert handle._rpc_connection is connection

        assert handle.owns_event({"origin_id": None}) is False
        assert handle.cancel_operation("op-1") is False
        with pytest.raises(ValueError, match="leased"):
            handle.execute_python("x = 1", persist_globals=True)
        with pytest.raises(ValueError, match="leased"):
            handle.shutdown_database()
        with pytest.raises(ValueError, match="event origin"):
            _ = handle.event_origin_id
        with pytest.raises(ValueError, match="leased"):
            handle.set_disconnect_callback(lambda *_a: None)

    assert handle.connected is False
    assert server._active_leases == 0


def test_stateless_options_validation(databases):
    server, path, _ = databases()
    with pytest.raises(ValueError, match="spawn=False"):
        DatabaseOpenOptions(lease=False)
    with pytest.raises(ValueError, match="keepalive"):
        DatabaseOpenOptions(spawn=False, lease=False, keepalive=1.0)
    with pytest.raises(ValueError, match="idle_timeout"):
        DatabaseOpenOptions(spawn=False, lease=False, idle_timeout=1.0)
    with pytest.raises(ValueError, match="on_disconnect"):
        DatabaseHandle.open(
            str(path),
            options=DatabaseOpenOptions(spawn=False, lease=False),
            on_disconnect=lambda *_a: None,
        )
    with pytest.raises(ValueError, match="keepalive"):
        DatabaseHandle.attach(server.entry, lease=False, keepalive=1.0)
    with pytest.raises(ValueError, match="idle_timeout"):
        DatabaseHandle.attach(server.entry, lease=False, idle_timeout=1.0)
    with pytest.raises(ValueError, match="on_disconnect"):
        DatabaseHandle.attach(server.entry, lease=False, on_disconnect=lambda *_a: None)


def test_cli_python_one_shot_cancels_remote_operation_on_interrupt(
    databases, monkeypatch
):
    import threading

    from test_instance_management import StaticBackend

    from ida_nexus.cli import python as cli_python

    class BlockingBackend(StaticBackend):
        def __init__(self) -> None:
            self.started = threading.Event()
            self.cancelled = threading.Event()

        def execute_python(self, code, *args, **kwargs):
            del code, args, kwargs
            self.started.set()
            assert self.cancelled.wait(5), "interrupted CLI did not cancel operation"
            raise RuntimeError("cancelled")

        def cancel_active(self) -> None:
            self.cancelled.set()

    backend = BlockingBackend()
    server, path, _ = databases(backend=backend)
    real_execute = DatabaseHandle.execute_python

    def interrupted_execute(self, *args, **kwargs):
        result_box: list[BaseException] = []

        def run_rpc() -> None:
            try:
                real_execute(self, *args, **kwargs)
            except BaseException as exc:  # noqa: BLE001 -- expected cancel/close error
                result_box.append(exc)

        worker = threading.Thread(target=run_rpc, daemon=True)
        worker.start()
        assert backend.started.wait(2)
        raise KeyboardInterrupt

    monkeypatch.setattr(DatabaseHandle, "execute_python", interrupted_execute)
    with pytest.raises(KeyboardInterrupt):
        cli_python.main([str(path), "-c", "while True: pass"])
    assert backend.cancelled.wait(2)
    assert server._active_leases == 0


def test_save_as_identity_update_routes_new_idb_blocks_old_idb_and_updates_handle(
    tmp_path,
):
    from test_database_state import write_id0
    from test_instance_management import StaticBackend

    from ida_nexus import (
        DatabaseBusyError,
        DatabaseCrashedError,
        DatabaseManager,
        discover_databases,
        find_database_owner,
    )
    from ida_nexus._registry import REGISTRY_DIR, InstanceIdentity, canonical_path
    from ida_nexus._resolver import resolve_instance
    from ida_nexus._runtime import AnalysisState
    from ida_nexus._server import NexusHTTPServer

    exe_path = tmp_path / "x.exe"
    old_idb = tmp_path / "x.exe.i64"
    old_id0 = tmp_path / "x.exe.id0"
    new_idb = tmp_path / "y.i64"
    exe_path.write_bytes(b"binary")
    old_idb.write_bytes(b"old-idb")

    server = NexusHTTPServer(
        StaticBackend(),
        InstanceIdentity(
            str(old_idb),
            str(exe_path),
            "gui",
            managed=False,
            id0_path=str(old_id0),
        ),
        AnalysisState(),
        REGISTRY_DIR,
        heartbeat_interval=5.0,
    )
    server.start()
    manager = DatabaseManager()
    try:
        opened = manager.open_database(str(old_idb), set_current=True)
        session = manager._instances[opened["instance_id"]]
        handle = session.handle

        # Simulate File > Save As y.i64: PATH_TYPE_IDB updates while PATH_TYPE_ID0 stays x.exe.id0.
        new_idb.write_bytes(b"new-idb")
        updated = server.update_identity(
            idb_path=str(new_idb),
            id0_path=str(old_id0),
        )
        assert updated is not None
        assert updated.idb_path == canonical_path(new_idb)
        assert updated.id0_path == canonical_path(old_id0)

        # Wait briefly for the live SSE health event to update the already-attached handle.
        deadline = time.monotonic() + 2.0
        while (
            handle.instance.idb_path != canonical_path(new_idb)
            and time.monotonic() < deadline
        ):
            time.sleep(0.01)
        assert handle.instance.idb_path == canonical_path(new_idb)
        assert handle.instance.id0_path == canonical_path(old_id0)

        # Opening y.i64 attaches to the existing GUI instead of spawning a duplicate worker.
        resolved_new = resolve_instance(str(new_idb), spawn=False)
        assert resolved_new.record_id == server.entry.record_id

        # Opening the old x.exe.i64 refuses to silently route into y.i64 or spawn over x.exe.id0.
        with pytest.raises(DatabaseBusyError) as busy:
            resolve_instance(str(old_idb), spawn=False)
        assert canonical_path(new_idb) in str(busy.value)
        assert canonical_path(old_id0) in str(busy.value)

        # Manager also must not silently reuse the renamed session when asked for old x.exe.i64.
        with pytest.raises(DatabaseBusyError):
            manager.open_database(str(old_idb), set_current=False)

        # Discovery reports the live owner for both paths and publishes the updated y.i64 path.
        assert find_database_owner(str(new_idb)) == updated
        assert find_database_owner(str(old_idb)) == updated
        discovered = discover_databases()
        assert [item.instance.idb_path for item in discovered] == [
            canonical_path(new_idb)
        ]

        # Simulate a GUI crash leaving dirty x.exe.id0 (no y.id0 exists).
        write_id0(old_id0, dirty=True)
        server.stop()
        server.release_registration()

        deadline = time.monotonic() + 2.0
        while handle.connected and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not handle.connected
        assert handle.disconnect_reason is not None
        assert canonical_path(old_id0) in handle.disconnect_reason
        assert canonical_path(new_idb) in handle.disconnect_reason

        with pytest.raises(DatabaseCrashedError) as crashed:
            manager.execute_python("1", opened["instance_id"])
        assert canonical_path(old_id0) in str(crashed.value)
        assert canonical_path(new_idb) in str(crashed.value)
        assert crashed.value.database_state["id0_path"] == canonical_path(old_id0)
        assert crashed.value.database_state["idb_path"] == canonical_path(new_idb)
    finally:
        manager.shutdown()
        server.stop()
        server.release_registration()
