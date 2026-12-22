"""Reusable IDA GUI plugin lifecycle for the shared Nexus service.

This module is intended to be imported by IDAPython plugin entry points.  Each
entry point keeps its own ``plugin_t`` metadata and delegates explicitly to
``init()``, ``run()``, and ``term()``.  Module state makes those lifecycle calls
idempotent when several installed plugins provide Nexus integration.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import ida_kernwin
import idaapi

from ._handover import InstanceHandover
from ._registry import find_gui_owner
from ._session import NexusSession, current_database_paths
from .paths import WORKER_ENV_VAR


class _ReadyToRunHook(ida_kernwin.UI_Hooks):
    def __init__(self, component: _NexusPluginComponent) -> None:
        super().__init__()
        self.component = component

    def database_inited(self, is_new_database: int, idc_script: str) -> None:
        try:
            self.component.on_database_inited()
        except Exception as exc:  # noqa: BLE001 -- IDA startup may raise SWIG errors
            self.component.log(f"failed to initialize database hooks: {exc}")

    def ready_to_run(self) -> None:
        try:
            self.component.start_server()
        except Exception as exc:  # noqa: BLE001 -- IDA startup may raise SWIG errors
            self.component.log(f"failed to start: {exc}")

    def saved(self, path: str) -> None:
        del path
        self.component.sync_database_paths()

    def postprocess_action(self) -> None:
        # IDA has restored the runtime analyzer from the persistent IDB setting
        # by this point. Reconcile explicit disable actions and queue-draining
        # scripts that did not emit auto_empty_finally.
        self.component.reconcile_autoanalysis()
        self.component.sync_database_paths()

    def database_closed(self) -> None:
        try:
            self.component.on_database_closed()
        except Exception as exc:  # noqa: BLE001 -- best-effort teardown
            self.component.log(f"failed during database close: {exc}")


class _NexusPluginComponent:
    def __init__(self, *, owner: str) -> None:
        self.owner = owner
        self.session: NexusSession | None = None
        self._ui_hook: _ReadyToRunHook | None = None
        self._handover: InstanceHandover | None = None
        self._external_registration = False

    def log(self, message: str) -> None:
        ida_kernwin.msg(f"[{self.owner}] {message}\n")

    def _ensure_session(self) -> NexusSession:
        if self.session is None:
            session = NexusSession(
                backend="gui",
                managed=False,
                unattributed_operation_label="IDA GUI",
                log=self.log,
            )
            session.hook_analysis()
            self.session = session
        return self.session

    def init(self) -> bool:
        # IDA's idalib UI compatibility shim reports is_idaq(), hence both checks.
        if not is_interactive_gui():
            return False
        if sys.version_info < (3, 11):  # noqa: UP036 -- plugin bypasses package metadata
            running = ".".join(str(part) for part in sys.version_info[:3])
            self.log(f"Python 3.11 or newer is required (running {running})")
            return False
        version = tuple(
            int(part) for part in idaapi.get_kernel_version().split(".")[:2]
        )
        if version < (9, 4):
            self.log("IDA 9.4 or newer is required")
            return False

        # Intercept IDA's crash-recovery prompt (and, where it can, the "access
        # denied" warning) when opening a database already held by a headless
        # Nexus worker, before any database is open.
        title = "IDA MCP" if self.owner == "ida-mcp" else "IDA Nexus"
        handover = InstanceHandover(log=self.log, title=title)
        try:
            if handover.install():
                self._handover = handover
            else:
                self.log("Headless-to-GUI database handover unavailable")
        except Exception as exc:  # noqa: BLE001 -- best-effort native hook
            self.log(f"Headless-to-GUI database handover unavailable: {exc}")

        # If a database is already open (e.g. non-PLUGIN_FIX caller or manual
        # reload), track analysis immediately. For PLUGIN_FIX startup before any
        # database opens, database_inited() creates and hooks the session.
        idb_path, _exe_path, _id0_path = current_database_paths()
        if idb_path:
            self._ensure_session()

        # IDA's SWIG stubs model hook constructors with spurious arguments.
        hook_type: Any = _ReadyToRunHook
        ui_hook = hook_type(self)
        ui_hook.hook()
        self._ui_hook = ui_hook
        return True

    def on_database_inited(self) -> None:
        self._ensure_session()

    def reconcile_autoanalysis(self) -> None:
        if self.session is not None:
            self.session.reconcile_autoanalysis(disabled_is_complete=True)

    def sync_database_paths(self) -> None:
        if self.session is not None:
            try:
                self.session.sync_database_paths()
            except Exception as exc:  # noqa: BLE001 -- best-effort UI hook refresh
                self.log(f"failed to refresh database registration: {exc}")

    def start_server(self) -> None:
        session = self._ensure_session()
        if session.server is not None or self._external_registration:
            return
        self.reconcile_autoanalysis()

        idb_path, _exe_path, id0_path = current_database_paths()

        # Back off if an older or otherwise independent provider already
        # registered this GUI database. New providers importing this module are
        # coordinated by the module-level component before reaching this check.
        if idb_path and find_gui_owner(idb_path, id0_path=id0_path) is not None:
            self._external_registration = True
            self.log("Database already registered, skipping...")
            return

        # The GUI runs analysis in its own event loop; nothing to drive here.
        session.start(autoanalysis=False)
        self.log("Database registered successfully!")

    def on_database_closed(self) -> None:
        session, self.session = self.session, None
        self._external_registration = False
        if session is not None:
            session.stop()
            session.release()
        if self._handover is not None:
            self._handover.on_database_closed()

    def run(self, *, caller: str) -> None:
        attribution = f" (initialized by {self.owner})" if caller != self.owner else ""
        server = self.session.server if self.session is not None else None
        if server is not None:
            message = f"Shared IDA Nexus server running at {server.url}{attribution}"
        elif self._external_registration:
            message = f"IDA Nexus database registered by another provider{attribution}"
        else:
            message = f"IDA Nexus server not running{attribution}"
        ida_kernwin.msg(f"[{caller}] {message}\n")

    def term(self) -> None:
        global _pending_release
        handover, self._handover = self._handover, None
        if handover is not None:
            handover.uninstall()
        if self._ui_hook is not None:
            self._ui_hook.unhook()
            self._ui_hook = None
        session = self.session
        if session is not None:
            session.stop()
            # qexit() unloads plugins before closing the native database. Defer
            # release until normal UI dispatch resumes; on process exit the OS
            # releases the retained lifetime lock instead.
            _pending_release = session

            def release_when_idle() -> bool:
                global _pending_release
                if _pending_release is session:
                    _pending_release = None
                session.release()
                return False

            ida_kernwin.execute_ui_requests((release_when_idle,))
            self.session = None
        self._external_registration = False


_component: _NexusPluginComponent | None = None
_component_refs = 0
_pending_release: NexusSession | None = None


def init(*, owner: str) -> bool:
    """Initialize the shared GUI integration once.

    The first successful caller supplies both the owner name and lifecycle log
    prefix. Later callers increment the reference count and return ``True`` so
    a non-``PLUGIN_FIX`` provider unloading on database close cannot tear down
    a ``PLUGIN_FIX`` provider's hooks.
    """

    global _component, _component_refs, _pending_release
    if _component is not None:
        _component_refs += 1
        return True
    if not owner.strip():
        raise ValueError("owner must not be empty")
    # A synchronous unload/reload can precede the queued release callback.
    pending, _pending_release = _pending_release, None
    if pending is not None:
        pending.release()

    component = _NexusPluginComponent(owner=owner)
    try:
        initialized = component.init()
    except Exception:
        component.term()
        raise
    if not initialized:
        return False
    _component = component
    _component_refs = 1
    return True


def start() -> None:
    """Start an initialized GUI service after its database becomes available."""

    component = _component
    if component is None:
        raise RuntimeError("IDA Nexus plugin is not initialized")
    component.start_server()


def run(*, caller: str) -> None:
    """Report shared service status for the plugin menu item being invoked."""

    component = _component
    if component is None:
        ida_kernwin.msg(f"[{caller}] IDA Nexus server not running\n")
        return
    component.run(caller=caller)


def term() -> None:
    """Tear down the shared GUI integration when the last provider unloads."""

    global _component, _component_refs
    if _component is None:
        return
    if _component_refs > 1:
        _component_refs -= 1
        return
    _component_refs = 0
    component, _component = _component, None
    component.term()


def is_interactive_gui() -> bool:
    """True only for the Qt GUI, never idat or idalib."""

    if os.environ.get(WORKER_ENV_VAR) == "1":
        return False
    kernwin: Any = ida_kernwin
    is_library = getattr(kernwin, "is_ida_library", None)
    if callable(is_library) and is_library(None, 0, None):
        return False
    return bool(ida_kernwin.is_idaq() and os.environ.get("IDA_IS_INTERACTIVE") == "1")
