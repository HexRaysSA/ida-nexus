"""Move a database from a running headless IDA Nexus worker into GUI IDA.

When a headless worker (``idalib`` or ``idat``) has a database open, IDA's
unpacked working files sit beside the ``.i64``/``.idb`` and are locked. A GUI
IDA asked to open that database sees those unpacked files, assumes a crash, and
calls ``ask_buttons()`` before opening.

This module intercepts ``ui_ask_buttons`` via IDA's ``HT_UI`` notification
point (probed dynamically so no enum value is hardcoded). When a live headless
Nexus worker owns the database IDA is opening, the user is offered to move it
to GUI IDA: the plugin cancels the in-progress open (which cannot safely resume
after the packed file changed) and, on the ``database_closed`` that follows,
has the worker save and exit via an authenticated local HTTP request, waits
until the worker's lifetime lock is released, and spawns a fresh GUI IDA window.

When the user opens the input file of a database that was never packed, IDA
asks whether to overwrite the unpacked files. It has not set the database path
by then, so the path is derived from the file it was asked to open.

On Windows a database the worker has not packed yet cannot be read at all, so
IDA shows an "access denied" ``warning()`` instead of that prompt. It arrives
as ``ui_mbox`` and is claimed the same way. So is the "read error" warning on
Apple silicon when such a database is opened by its future ``.i64`` path.
"""

from __future__ import annotations

import ctypes
import http.client
import json
import os
import platform
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ._launch import _STARTUP_GUARD_ENV
from ._registry import (
    HOST,
    REGISTRY_DIR,
    DatabaseInstance,
    FileLock,
    _reap_locked_record,
    ensure_private_directory,
    find_headless_owner,
    protocol_mismatch,
)
from .database_state import expected_idb_path
from .paths import WORKER_ENV_VAR, find_ida_executable

_HT_UI = 1
_CLAIMED_WARNING_RESULT = 1
_SHUTDOWN_REQUEST_TIMEOUT_SECONDS = 10.0
_HANDOVER_WAIT_TIMEOUT_SECONDS = 120.0
_HANDOVER_POLL_INTERVAL_SECONDS = 0.1


def _escape_ida_format(text: str) -> str:
    """Escape ``%`` so IDA's printf-style dialogs render literal paths safely."""
    return text.replace("%", "%%")


def _va_list_is_pointer() -> bool:
    """Whether this ABI's ``va_list`` is a plain pointer to the argument slots."""
    return sys.platform == "win32" or (
        sys.platform == "darwin" and platform.machine() == "arm64"
    )


def _mbox_kind(va: int | None) -> int | None:
    """Read the ``mbox_kind_t`` that leads the arguments of ``ui_mbox``.

    Valid only if ``_va_list_is_pointer()``.
    """
    if not va:
        return None
    return ctypes.cast(va, ctypes.POINTER(ctypes.c_int))[0]


def _requested_database() -> str:
    """The database belonging to the file IDA was asked to open, or ``""``."""
    import ida_loader

    source = ida_loader.get_path(ida_loader.PATH_TYPE_CMD) or ""
    return expected_idb_path(source) if source else ""


def _load_libida() -> ctypes.CDLL:
    import ida_diskio

    library = {
        "win32": "ida.dll",
        "darwin": "libida.dylib",
    }.get(sys.platform, "libida.so")
    return ctypes.CDLL(ida_diskio.idadir(library))


def find_running_ida_gui_executable() -> Path | None:
    """Locate the GUI ``ida`` executable for the currently running IDA install."""
    try:
        import ida_diskio
    except ImportError:
        return find_ida_executable("ida")

    install_dir = Path(ida_diskio.idadir(""))
    names = ("ida.exe", "ida") if sys.platform == "win32" else ("ida",)
    for name in names:
        candidate = install_dir / name
        if candidate.is_file():
            return candidate
    return find_ida_executable("ida")


def open_database_in_new_ida_window(
    database: str, *, executable: Path | None = None
) -> bool:
    """Start a detached GUI IDA window on ``database``."""
    if not database:
        return False
    program = (
        executable if executable is not None else find_running_ida_gui_executable()
    )
    if program is None or not program.is_file():
        return False

    env = dict(os.environ)
    env.pop(WORKER_ENV_VAR, None)
    env.pop(_STARTUP_GUARD_ENV, None)

    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        )
    else:
        kwargs["start_new_session"] = True

    try:
        subprocess.Popen([str(program), database], **kwargs)
    except OSError:
        return False
    return True


def _post_force_shutdown(
    entry: DatabaseInstance,
    *,
    save: bool = True,
    timeout: float = _SHUTDOWN_REQUEST_TIMEOUT_SECONDS,
) -> tuple[bool, str | None]:
    body = json.dumps({"save": save, "force": True}).encode("utf-8")
    connection = http.client.HTTPConnection(HOST, entry.port, timeout=timeout)
    try:
        connection.request(
            "POST",
            "/shutdown_database",
            body=body,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {entry._token}",
                "Content-Type": "application/json",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        try:
            raw = response.read()
            status = response.status
        finally:
            response.close()
    except (http.client.HTTPException, OSError) as exc:
        return False, str(exc) or type(exc).__name__
    finally:
        connection.close()

    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None

    if status == 200 and isinstance(payload, dict) and payload.get("ok") is True:
        return True, None

    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            return False, error["message"]
        if isinstance(error, str):
            return False, error
    return False, f"HTTP {status}"


def request_headless_handover(
    entry: DatabaseInstance,
    *,
    registry_dir: str | os.PathLike[str] | None = None,
    timeout: float = _HANDOVER_WAIT_TIMEOUT_SECONDS,
    poll_interval: float = _HANDOVER_POLL_INTERVAL_SECONDS,
    on_poll: Callable[[], Any] | None = None,
) -> tuple[bool, str | None]:
    """Ask a headless worker to save and exit, then wait until its lock clears."""
    if protocol_mismatch(entry):
        return (
            False,
            f"the headless worker uses unsupported protocol version {entry.version}",
        )

    ok, error = _post_force_shutdown(entry, save=True)
    if not ok:
        return False, error

    directory = ensure_private_directory(
        REGISTRY_DIR if registry_dir is None else registry_dir
    )
    lock_path = directory / f"{entry.record_id}.lock"
    record_path = directory / f"{entry.record_id}.json"
    deadline = time.monotonic() + timeout

    while True:
        lock = FileLock(lock_path)
        acquired = False
        try:
            acquired = lock.try_acquire()
        except OSError:
            acquired = False
        if acquired:
            _reap_locked_record(record_path, lock)
            return True, None
        lock.close()

        if time.monotonic() >= deadline:
            return (
                False,
                "the headless worker did not finish saving and closing in time",
            )
        if on_poll is not None:
            on_poll()
        time.sleep(poll_interval)


class HeldDatabaseHook:
    """Low-level ``HT_UI`` listener that intercepts ``ui_ask_buttons``.

    IDAPython's ``UI_Hooks`` does not expose ``ui_ask_buttons``, so this hooks
    ``hook_to_notification_point(HT_UI, ...)`` directly via ``ctypes`` and
    probes the ``ui_ask_buttons`` notification code dynamically at install time.

    On Windows and Apple silicon it also intercepts the ``warning()`` IDA shows
    when it cannot read a held database (``ui_mbox`` with ``mbox_warning``),
    probed likewise.
    """

    _CALLBACK_TYPE = ctypes.CFUNCTYPE(
        ctypes.c_ssize_t,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
    )

    def __init__(self, claim: Callable[[str], bool]) -> None:
        self._claim = claim
        self._libida: ctypes.CDLL | None = None
        self._callback: Any = None
        self._ask_buttons_code: int | None = None
        self._mbox_code: int | None = None
        self._claiming = False
        self._installed = False

    def install(self) -> bool:
        if self._installed:
            return True

        import ida_kernwin
        import ida_loader

        libida = _load_libida()
        libida.hook_to_notification_point.argtypes = [
            ctypes.c_int,
            self._CALLBACK_TYPE,
            ctypes.c_void_p,
        ]
        libida.hook_to_notification_point.restype = ctypes.c_bool
        libida.unhook_from_notification_point.argtypes = [
            ctypes.c_int,
            self._CALLBACK_TYPE,
            ctypes.c_void_p,
        ]
        libida.unhook_from_notification_point.restype = ctypes.c_int

        claim_warnings = _va_list_is_pointer()
        captured: list[tuple[int, int | None]] = []

        @self._CALLBACK_TYPE
        def probe_cb(_user_data: Any, code: int, va: Any) -> int:
            try:
                kind = _mbox_kind(va) if claim_warnings else None
            except Exception:  # noqa: BLE001 -- never raise across IDA C hook
                kind = None
            captured.append((code, kind))
            return int(ida_kernwin.ASKBTN_CANCEL)

        if not libida.hook_to_notification_point(_HT_UI, probe_cb, None):
            return False
        try:
            ida_kernwin.ask_buttons("", "", "", ida_kernwin.ASKBTN_CANCEL, "")
            asked = len(captured)
            if claim_warnings:
                ida_kernwin.warning("")
        finally:
            libida.unhook_from_notification_point(_HT_UI, probe_cb, None)

        if not asked:
            return False
        ask_buttons_code = captured[0][0]
        mbox_code: int | None = None
        if len(captured) > asked:
            probed_code, kind = captured[asked]
            if kind == ida_kernwin.mbox_warning:
                mbox_code = probed_code

        @self._CALLBACK_TYPE
        def ui_cb(_user_data: Any, code: int, va: Any) -> int:
            if self._claiming:
                return 0
            if code == ask_buttons_code:
                claimed_result = int(ida_kernwin.ASKBTN_CANCEL)
            elif code == mbox_code:
                # ui_mbox also carries wait boxes and info boxes: leave those.
                try:
                    if _mbox_kind(va) != ida_kernwin.mbox_warning:
                        return 0
                except Exception:  # noqa: BLE001 -- never raise across IDA C hook
                    return 0
                claimed_result = _CLAIMED_WARNING_RESULT
            else:
                return 0
            try:
                if bool(ida_kernwin.cvar.batch):
                    return 0
                database = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
                if not database and code == ask_buttons_code:
                    # "Database already exists, overwrite?" comes before IDA
                    # sets the path. Warnings this early may be unrelated.
                    database = _requested_database()
                if not database:
                    return 0
            except Exception:  # noqa: BLE001 -- never raise across IDA C hook
                return 0

            self._claiming = True
            try:
                claimed = bool(self._claim(database))
            except Exception:  # noqa: BLE001 -- never raise across IDA C hook
                claimed = False
            finally:
                self._claiming = False
            return claimed_result if claimed else 0

        if not libida.hook_to_notification_point(_HT_UI, ui_cb, None):
            return False

        self._libida = libida
        self._callback = ui_cb
        self._ask_buttons_code = ask_buttons_code
        self._mbox_code = mbox_code
        self._installed = True
        return True

    def uninstall(self) -> None:
        if not self._installed:
            return
        try:
            if self._libida is not None and self._callback is not None:
                self._libida.unhook_from_notification_point(
                    _HT_UI, self._callback, None
                )
        finally:
            self._installed = False
            self._callback = None
            self._libida = None
            self._ask_buttons_code = None
            self._mbox_code = None


class InstanceHandover:
    """Coordinate moving a headless Nexus database into GUI IDA."""

    def __init__(
        self,
        *,
        log: Callable[[str], None],
        title: str = "IDA Nexus",
        registry_dir: str | os.PathLike[str] | None = None,
    ) -> None:
        self._log = log
        self._title = title
        self._registry_dir = registry_dir
        self._hook: HeldDatabaseHook | None = None
        self._pending_move: tuple[str, DatabaseInstance] | None = None
        self._finishing_move = False
        self._ida_executable: Path | None = None

    def install(self) -> bool:
        if self._hook is not None:
            return True
        self._ida_executable = find_running_ida_gui_executable()
        hook = HeldDatabaseHook(self.claim)
        if not hook.install():
            return False
        self._hook = hook
        return True

    def uninstall(self) -> None:
        hook, self._hook = self._hook, None
        self._pending_move = None
        if hook is not None:
            hook.uninstall()

    def claim(self, database: str) -> bool:
        if self._finishing_move:
            return False  # our own dialogs, not IDA opening a database
        holder = find_headless_owner(database, registry_dir=self._registry_dir)
        if holder is None:
            return False

        # Do not offer a move that cannot be requested.
        if protocol_mismatch(holder):
            self._log(
                f"{database} stays with headless worker {holder.record_id}: "
                f"unsupported protocol version {holder.version}"
            )
            return False

        import ida_kernwin

        escaped_database = _escape_ida_format(database)
        escaped_title = _escape_ida_format(self._title)
        answer = ida_kernwin.ask_buttons(
            "~M~ove to IDA",
            "~L~eave it",
            "",
            ida_kernwin.ASKBTN_YES,
            (
                f"TITLE {escaped_title}\n"
                "ICON QUESTION\n"
                "HIDECANCEL\n"
                f"A headless {escaped_title} worker has this database open:\n"
                f"{escaped_database}\n\n"
                f"Move it to IDA? {escaped_title} saves the worker's changes, stops the\n"
                "headless worker, and opens the database in a new IDA window.\n\n"
                "If you leave it, the worker keeps the database and it is not opened here."
            ),
        )
        if answer != ida_kernwin.ASKBTN_YES:
            self._log(f"{database} stays with headless worker {holder.record_id}")
            return True

        self._pending_move = (database, holder)
        return True

    def on_database_closed(self) -> None:
        pending, self._pending_move = self._pending_move, None
        if pending is None:
            return
        database, holder = pending
        self._finishing_move = True
        try:
            self._finish_move(database, holder)
        finally:
            self._finishing_move = False

    def _finish_move(self, database: str, holder: DatabaseInstance) -> None:
        import ida_kernwin

        escaped_database = _escape_ida_format(database)
        escaped_title = _escape_ida_format(self._title)
        ida_kernwin.show_wait_box(
            "HIDECANCEL\nSaving the database and stopping the headless worker..."
        )
        try:
            ok, reason = request_headless_handover(
                holder,
                registry_dir=self._registry_dir,
                on_poll=ida_kernwin.user_cancelled,
            )
        finally:
            ida_kernwin.hide_wait_box()

        if not ok:
            escaped_reason = _escape_ida_format(reason or "unknown error")
            ida_kernwin.warning(
                f"TITLE {escaped_title}\n"
                "The database was not moved. The headless worker could not save it "
                f"and stop:\n{escaped_reason}\n\n"
                "The headless worker may still hold the database."
            )
            return

        self._log(f"Moved {database} from headless worker {holder.record_id}")
        if not open_database_in_new_ida_window(
            database, executable=self._ida_executable
        ):
            ida_kernwin.warning(
                f"TITLE {escaped_title}\n"
                "The database was moved from the headless worker, but a new IDA "
                f"window could not be started. Open it again:\n{escaped_database}"
            )
