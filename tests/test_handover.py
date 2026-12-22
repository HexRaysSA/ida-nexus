"""Tests for headless-to-GUI database handover and worker plugin isolation."""

from __future__ import annotations

import ctypes
import http.client
import json
import sys
import threading
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from ida_nexus._handover import (
    HeldDatabaseHook,
    InstanceHandover,
    _escape_ida_format,
    open_database_in_new_ida_window,
    request_headless_handover,
)
from ida_nexus._launch import _STARTUP_GUARD_ENV
from ida_nexus._registry import (
    HOST,
    InstanceIdentity,
    InstanceRegistration,
    find_headless_owner,
)
from ida_nexus._runtime import AnalysisState
from ida_nexus._server import NexusHTTPServer
from ida_nexus.paths import WORKER_ENV_VAR


class _FakeBackend:
    def __init__(self) -> None:
        self.cancelled = False

    def execute_python(
        self,
        code: str,
        timeout: float | None,
        *,
        lease_id: str | None = None,
        operation_id: str | None = None,
        operation_label: str | None = None,
        persist_globals: bool = False,
        filename: str | None = None,
        flush_database: bool = False,
    ) -> Any:
        return {"result": None, "stdout": "", "stderr": ""}

    def cancel_active(self) -> None:
        self.cancelled = True

    def release_session(self, lease_id: str) -> None:
        pass

    def advance_autoanalysis(self) -> dict[str, Any]:
        return {"status": "complete", "complete": True}

    def wait_autoanalysis(self, timeout: float | None) -> dict[str, Any]:
        return {"status": "complete", "complete": True}

    def save_database(self) -> dict[str, Any]:
        return {"path": "/tmp/sample.i64"}

    def enable_idb_change_hook(self) -> None:
        pass

    def disable_idb_change_hook(self) -> None:
        pass

    def subscribe_idb_changes(self) -> Any:
        return None

    def wait_idb_change(self, subscriber: Any, timeout: float) -> dict[str, Any] | None:
        return None


def _post_json(
    port: int, token: str, path: str, body: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    connection = http.client.HTTPConnection(HOST, port, timeout=5.0)
    try:
        connection.request(
            "POST",
            path,
            body=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw)
    finally:
        connection.close()


def test_find_headless_owner_matches_live_non_gui_records(tmp_path: Path) -> None:
    idb = tmp_path / "target.i64"
    other = tmp_path / "other.i64"

    gui_reg = InstanceRegistration(
        tmp_path,
        InstanceIdentity(str(idb), "", backend="gui", managed=False),
        token="gui-token",
    )
    try:
        gui_reg.publish(10001)
        assert find_headless_owner(idb, tmp_path) is None
    finally:
        gui_reg.release()

    for backend in ("idalib", "idat"):
        reg = InstanceRegistration(
            tmp_path,
            InstanceIdentity(str(idb), "", backend=backend, managed=True),
            token=f"{backend}-token",
        )
        try:
            entry = reg.publish(10002)
            assert find_headless_owner(idb, tmp_path) == entry
            assert find_headless_owner(other, tmp_path) is None
        finally:
            reg.release()
        assert find_headless_owner(idb, tmp_path) is None


def test_force_shutdown_succeeds_for_managed_and_unmanaged_headless(
    tmp_path: Path,
) -> None:
    for managed in (True, False):
        shutdown_event = threading.Event()
        backend = _FakeBackend()
        server = NexusHTTPServer(
            backend,
            InstanceIdentity(
                str(tmp_path / f"sample-{managed}.i64"),
                "",
                backend="idalib",
                managed=managed,
            ),
            AnalysisState(),
            tmp_path,
            on_shutdown=shutdown_event.set,
        )
        server.start()
        try:
            assert server.port is not None
            # Even with an active lease on a managed worker, force=True succeeds.
            lease = server._lease_opened("lease-1", keepalive=60.0)
            assert lease is not None

            status, payload = _post_json(
                server.port,
                server.token,
                "/shutdown_database",
                {"save": True, "force": True},
            )
            assert status == 200
            assert payload == {
                "ok": True,
                "result": {"shutting_down": True, "save": True},
            }
            assert shutdown_event.wait(timeout=5.0)
            assert server.save_on_shutdown is True
            assert lease.stop.is_set()
        finally:
            server.stop()
            server.release_registration()


def test_force_shutdown_cancels_active_operation_without_operation_id(
    tmp_path: Path,
) -> None:
    started = threading.Event()
    cancelled = threading.Event()

    class _BlockingBackend(_FakeBackend):
        def execute_python(self, *args: Any, **kwargs: Any) -> Any:
            started.set()
            cancelled.wait(timeout=5.0)
            return {"result": None, "stdout": "", "stderr": ""}

        def cancel_active(self) -> None:
            super().cancel_active()
            cancelled.set()

    shutdown_event = threading.Event()
    backend = _BlockingBackend()
    server = NexusHTTPServer(
        backend,
        InstanceIdentity(
            str(tmp_path / "busy.i64"), "", backend="idalib", managed=True
        ),
        AnalysisState(),
        tmp_path,
        on_shutdown=shutdown_event.set,
    )
    server.start()
    try:
        assert server.port is not None
        worker_thread = threading.Thread(
            target=_post_json,
            args=(server.port, server.token, "/execute_python", {"code": "1 + 1"}),
            daemon=True,
        )
        worker_thread.start()
        assert started.wait(timeout=5.0)

        status, payload = _post_json(
            server.port,
            server.token,
            "/shutdown_database",
            {"save": True, "force": True},
        )
        assert status == 200
        assert payload["ok"] is True
        assert cancelled.wait(timeout=5.0)
        assert backend.cancelled is True
        assert shutdown_event.wait(timeout=5.0)
        worker_thread.join(timeout=5.0)
    finally:
        cancelled.set()
        server.stop()
        server.release_registration()


def test_force_shutdown_rejected_for_gui_and_invalid_type(tmp_path: Path) -> None:
    server = NexusHTTPServer(
        _FakeBackend(),
        InstanceIdentity(str(tmp_path / "gui.i64"), "", backend="gui", managed=False),
        AnalysisState(),
        tmp_path,
    )
    server.start()
    try:
        assert server.port is not None
        status, payload = _post_json(
            server.port,
            server.token,
            "/shutdown_database",
            {"save": True, "force": True},
        )
        assert status == 409
        assert payload["error"]["code"] == "shutdown_not_supported"

        status, payload = _post_json(
            server.port,
            server.token,
            "/shutdown_database",
            {"save": True, "force": "yes"},
        )
        assert status == 400
        assert payload["error"]["code"] == "invalid_force"
    finally:
        server.stop()
        server.release_registration()


def test_request_headless_handover_waits_for_lock_release(tmp_path: Path) -> None:
    server_holder: list[NexusHTTPServer] = []

    def on_shutdown() -> None:
        # Simulate worker.py closing the DB and releasing the lifetime lock.
        server_holder[0].release_registration()

    server = NexusHTTPServer(
        _FakeBackend(),
        InstanceIdentity(
            str(tmp_path / "handover.i64"), "", backend="idalib", managed=True
        ),
        AnalysisState(),
        tmp_path,
        on_shutdown=on_shutdown,
    )
    server_holder.append(server)
    server.start()
    entry = server.entry
    assert entry is not None

    try:
        ok, error = request_headless_handover(
            entry,
            registry_dir=tmp_path,
            timeout=5.0,
            poll_interval=0.02,
        )
        assert ok is True
        assert error is None
        assert find_headless_owner(entry.idb_path, tmp_path) is None
    finally:
        server.stop()
        server.release_registration()


def test_request_headless_handover_times_out_if_lock_stays_held(
    tmp_path: Path,
) -> None:
    server = NexusHTTPServer(
        _FakeBackend(),
        InstanceIdentity(
            str(tmp_path / "stuck.i64"), "", backend="idalib", managed=True
        ),
        AnalysisState(),
        tmp_path,
        on_shutdown=lambda: None,  # deliberately never releases registration lock
    )
    server.start()
    entry = server.entry
    assert entry is not None

    polls = 0

    def on_poll() -> None:
        nonlocal polls
        polls += 1

    try:
        ok, error = request_headless_handover(
            entry,
            registry_dir=tmp_path,
            timeout=0.1,
            poll_interval=0.02,
            on_poll=on_poll,
        )
        assert ok is False
        assert error is not None and "in time" in error
        assert polls >= 1
    finally:
        server.stop()
        server.release_registration()


def test_instance_handover_claim_and_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    idb = tmp_path / "foo%20bar.i64"
    reg = InstanceRegistration(
        tmp_path,
        InstanceIdentity(str(idb), "", backend="idalib", managed=True),
        token="tok",
    )
    entry = reg.publish(12345)

    fake_kernwin = types.SimpleNamespace(
        ASKBTN_YES=1,
        ASKBTN_NO=0,
        ASKBTN_CANCEL=-1,
        ask_buttons=MagicMock(return_value=1),
        show_wait_box=MagicMock(),
        hide_wait_box=MagicMock(),
        user_cancelled=MagicMock(return_value=False),
        warning=MagicMock(),
    )
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_kernwin)

    reopened: list[str] = []
    request = MagicMock(return_value=(True, None))
    monkeypatch.setattr("ida_nexus._handover.request_headless_handover", request)
    monkeypatch.setattr(
        "ida_nexus._handover.open_database_in_new_ida_window",
        lambda database, **kwargs: reopened.append(database) or True,
    )

    logs: list[str] = []
    handover = InstanceHandover(log=logs.append, registry_dir=tmp_path)
    try:
        # Unowned database is left to IDA.
        assert handover.claim(str(tmp_path / "unowned.i64")) is False

        # User declines ("Leave it"): still returns True to cancel open, no reopen.
        fake_kernwin.ask_buttons.return_value = 0
        assert handover.claim(str(idb)) is True
        handover.on_database_closed()
        request.assert_not_called()
        assert reopened == []

        # User accepts ("Move to IDA"): percent signs are escaped, and the worker
        # is left alone until IDA has cancelled its own open.
        fake_kernwin.ask_buttons.return_value = 1
        assert handover.claim(str(idb)) is True
        prompt = fake_kernwin.ask_buttons.call_args.args[4]
        assert _escape_ida_format(str(idb)) in prompt
        request.assert_not_called()
        fake_kernwin.show_wait_box.assert_not_called()

        # On close the worker saves and stops, then the database is reopened.
        handover.on_database_closed()
        request.assert_called_once()
        assert request.call_args.args == (entry,)
        fake_kernwin.show_wait_box.assert_called_once()
        fake_kernwin.hide_wait_box.assert_called_once()
        fake_kernwin.warning.assert_not_called()
        assert reopened == [str(idb)]
        # Consumed once; a second close neither asks again nor relaunches.
        handover.on_database_closed()
        request.assert_called_once()
        assert reopened == [str(idb)]
    finally:
        reg.release()


def test_open_database_in_new_ida_window_strips_worker_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_ida = tmp_path / "ida"
    fake_ida.write_text("", encoding="utf-8")
    monkeypatch.setenv(WORKER_ENV_VAR, "1")
    monkeypatch.setenv(_STARTUP_GUARD_ENV, "/tmp/guard")

    captured: dict[str, Any] = {}

    def fake_popen(cmd: list[str], **kwargs: Any) -> MagicMock:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return MagicMock()

    monkeypatch.setattr("ida_nexus._handover.subprocess.Popen", fake_popen)

    assert (
        open_database_in_new_ida_window("/tmp/sample.i64", executable=fake_ida) is True
    )
    assert captured["cmd"] == [str(fake_ida), "/tmp/sample.i64"]
    env = captured["kwargs"]["env"]
    assert WORKER_ENV_VAR not in env
    assert _STARTUP_GUARD_ENV not in env


def test_is_interactive_gui_respects_worker_env_var(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_kernwin = types.SimpleNamespace(
        is_idaq=lambda: True,
        is_ida_library=lambda *_args: False,
        UI_Hooks=type("UI_Hooks", (), {}),
    )
    fake_idaapi = types.SimpleNamespace()
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_kernwin)
    monkeypatch.setitem(sys.modules, "idaapi", fake_idaapi)

    import ida_nexus.plugin as plugin_mod

    monkeypatch.setattr(plugin_mod, "ida_kernwin", fake_kernwin)

    monkeypatch.setenv("IDA_IS_INTERACTIVE", "1")
    monkeypatch.delenv(WORKER_ENV_VAR, raising=False)
    assert plugin_mod.is_interactive_gui() is True

    monkeypatch.setenv(WORKER_ENV_VAR, "1")
    assert plugin_mod.is_interactive_gui() is False

    monkeypatch.delenv(WORKER_ENV_VAR, raising=False)
    fake_kernwin.is_ida_library = lambda *_args: True
    assert plugin_mod.is_interactive_gui() is False


def test_plugin_init_term_refcounts_multiple_providers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_kernwin = types.SimpleNamespace(
        is_idaq=lambda: True,
        is_ida_library=lambda *_args: False,
        UI_Hooks=type(
            "UI_Hooks", (), {"hook": lambda self: True, "unhook": lambda self: True}
        ),
        msg=lambda _text: None,
        execute_ui_requests=lambda _reqs: None,
    )
    fake_idaapi = types.SimpleNamespace(get_kernel_version=lambda: "9.5")
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_kernwin)
    monkeypatch.setitem(sys.modules, "idaapi", fake_idaapi)

    import ida_nexus.plugin as plugin_mod

    monkeypatch.setattr(plugin_mod, "ida_kernwin", fake_kernwin)
    monkeypatch.setattr(plugin_mod, "idaapi", fake_idaapi)
    monkeypatch.setattr(
        plugin_mod,
        "_ReadyToRunHook",
        type(
            "_FakeReadyToRunHook",
            (),
            {
                "__init__": lambda self, component: None,
                "hook": lambda self: True,
                "unhook": lambda self: True,
            },
        ),
    )
    monkeypatch.setattr(plugin_mod, "_component", None)
    monkeypatch.setattr(plugin_mod, "_component_refs", 0)
    monkeypatch.setattr(plugin_mod, "current_database_paths", lambda: ("", "", ""))
    monkeypatch.setattr(plugin_mod.InstanceHandover, "install", lambda self: True)
    monkeypatch.setattr(plugin_mod.InstanceHandover, "uninstall", lambda self: None)
    monkeypatch.setenv("IDA_IS_INTERACTIVE", "1")
    monkeypatch.delenv(WORKER_ENV_VAR, raising=False)

    assert plugin_mod.init(owner="ida-nexus") is True
    assert plugin_mod.init(owner="ida-mcp") is True
    assert plugin_mod._component is not None
    assert plugin_mod._component_refs == 2

    # First provider unloading (e.g., older non-PLUGIN_FIX wrapper on DB close)
    # must not tear down the shared component.
    plugin_mod.term()
    assert plugin_mod._component is not None
    assert plugin_mod._component_refs == 1

    # Final provider unloading tears it down cleanly.
    plugin_mod.term()
    assert plugin_mod._component is None
    assert plugin_mod._component_refs == 0


_ASK_BUTTONS_CODE = 7


class _FakeLibida:
    """Runs hooks like the kernel: the probe first, then the installed one."""

    def __init__(self) -> None:
        self.callback: Any = None
        self.hook_to_notification_point = MagicMock(side_effect=self._hook)
        self.unhook_from_notification_point = MagicMock(return_value=1)

    def _hook(self, _hook_type: int, callback: Any, _user_data: Any) -> bool:
        self.callback = callback
        return True


@pytest.mark.parametrize(
    ("idb", "requested", "expected"),
    [
        ("saved.i64", "saved.i64", "saved.i64"),
        # Never packed: IDA asks to overwrite before it sets the database path.
        ("", "sample.elf", "sample.elf.i64"),
        ("", "", None),
    ],
)
def test_hook_finds_the_database_ida_is_opening(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    idb: str,
    requested: str,
    expected: str | None,
) -> None:
    def in_tmp(name: str) -> str:
        return str(tmp_path / name) if name else ""

    libida = _FakeLibida()
    paths = {"idb": in_tmp(idb), "cmd": in_tmp(requested)}
    fake_kernwin = types.SimpleNamespace(
        ASKBTN_CANCEL=-1,
        mbox_warning=3,
        ask_buttons=lambda *args: libida.callback(None, _ASK_BUTTONS_CODE, None),
        warning=lambda *args: None,
        cvar=types.SimpleNamespace(batch=False),
    )
    fake_loader = types.SimpleNamespace(
        PATH_TYPE_IDB="idb", PATH_TYPE_CMD="cmd", get_path=paths.__getitem__
    )
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_kernwin)
    monkeypatch.setitem(sys.modules, "ida_loader", fake_loader)
    monkeypatch.setattr("ida_nexus._handover._load_libida", lambda: libida)

    claimed: list[str] = []
    hook = HeldDatabaseHook(lambda database: claimed.append(database) or True)
    assert hook.install() is True
    try:
        answer = libida.callback(None, _ASK_BUTTONS_CODE, None)
    finally:
        hook.uninstall()

    if expected is None:
        assert claimed == []
        assert answer == 0
    else:
        assert [Path(path) for path in claimed] == [(tmp_path / expected).resolve()]
        assert answer == fake_kernwin.ASKBTN_CANCEL


@pytest.mark.parametrize(
    ("kind", "idb", "claimed_expected"),
    [
        ("warning", "held.i64", True),
        ("info", "held.i64", False),
        # Before IDA sets the database path a warning may be about anything.
        ("warning", "", False),
    ],
)
def test_hook_claims_only_warnings_about_the_database(
    monkeypatch: pytest.MonkeyPatch, kind: str, idb: str, claimed_expected: bool
) -> None:
    kinds = {"info": ctypes.c_int(1), "warning": ctypes.c_int(3)}
    mbox_code = 9
    libida = _FakeLibida()

    def show(name: str) -> int:
        return libida.callback(None, mbox_code, ctypes.addressof(kinds[name]))

    fake_kernwin = types.SimpleNamespace(
        ASKBTN_CANCEL=-1,
        mbox_warning=kinds["warning"].value,
        ask_buttons=lambda *args: libida.callback(None, _ASK_BUTTONS_CODE, None),
        warning=lambda *args: show("warning"),
        cvar=types.SimpleNamespace(batch=False),
    )
    paths = {"idb": idb, "cmd": "held.elf"}
    fake_loader = types.SimpleNamespace(
        PATH_TYPE_IDB="idb", PATH_TYPE_CMD="cmd", get_path=paths.__getitem__
    )
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_kernwin)
    monkeypatch.setitem(sys.modules, "ida_loader", fake_loader)
    monkeypatch.setattr("ida_nexus._handover._load_libida", lambda: libida)
    monkeypatch.setattr("ida_nexus._handover._va_list_is_pointer", lambda: True)

    claimed: list[str] = []
    hook = HeldDatabaseHook(lambda database: claimed.append(database) or True)
    assert hook.install() is True
    try:
        answer = show(kind)
    finally:
        hook.uninstall()

    assert claimed == ([idb] if claimed_expected else [])
    assert bool(answer) is claimed_expected
