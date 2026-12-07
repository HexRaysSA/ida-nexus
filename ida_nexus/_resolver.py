from __future__ import annotations

import math
import os
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict

if TYPE_CHECKING:
    import subprocess

from ._launch import (
    _STARTUP_GUARD_ENV,
    WorkerLaunchOptions,
    ida_command,
    ida_environment,
    select_backend,
    worker_command,
)
from ._registry import (
    DEFAULT_TIMEOUT,
    LOG_DIR,
    SPAWN_DIR,
    BackendName,
    DatabaseInstance,
    DiscoveredDatabase,
    FileLock,
    InstanceState,
    canonical_path,
    ensure_private_directory,
    idb_key,
    scan_instances,
)
from .database_state import (
    _backup_unpacked_database,
    _discard_failed_launch_extraction,
    expected_idb_path,
    probe_database_state,
    unpacked_database_paths,
)
from .errors import (
    AmbiguousDatabaseError,
    DatabaseBusyError,
    DatabaseOpenError,
    NoDatabaseInstanceError,
    WorkerStartError,
)
from .paths import WORKER_ENV_VAR, _find_console_script


@dataclass(frozen=True)
class SpawnedWorker:
    """What a spawner hands back: the process plus how to recognize its record."""

    process: subprocess.Popen[bytes]
    log_path: Path
    record_suffix: str
    backend: BackendName = "idalib"
    startup_guard: Path | None = None
    console_log_path: Path | None = None


WorkerSpawner = Callable[
    [str, str, float, WorkerLaunchOptions],
    SpawnedWorker,
]


def _string_tuple(values: Sequence[str]) -> tuple[str, ...]:
    return (values,) if isinstance(values, str) else tuple(values)


def _single(
    instances: list[DiscoveredDatabase],
    description: str,
) -> DiscoveredDatabase | None:
    if not instances:
        return None
    if len(instances) > 1:
        records = ", ".join(item.instance.record_id for item in instances)
        raise AmbiguousDatabaseError(
            f"multiple live instances match {description}: {records}"
        )
    return instances[0]


def _resolve_existing(
    instances: list[DiscoveredDatabase],
    source: str,
    expected_idb: str,
) -> DatabaseInstance | None:
    # Match on the case-insensitive identity key, never the real (case-preserving)
    # path string: a GUI instance registered as Foo.exe.i64 must still match a
    # lookup spelled foo.exe.i64 on case-insensitive volumes.
    if not source.lower().endswith((".i64", ".idb")):
        source_key = idb_key(source)
        gui = _single(
            [
                item
                for item in instances
                if item.instance.backend == "gui"
                and item.instance.exe_path
                and idb_key(item.instance.exe_path) == source_key
            ],
            f"executable {source}",
        )
        if gui is not None:
            if gui.state is InstanceState.READY:
                return gui.instance
            raise DatabaseBusyError(
                f"GUI instance {gui.instance.record_id} for {source} is unavailable: "
                f"{gui.detail or 'health probe failed'}"
            )

    expected_key = idb_key(expected_idb)
    owner = _single(
        [item for item in instances if item.instance.idb_key == expected_key],
        f"IDB {expected_idb}",
    )
    if owner is None:
        expected_id0_key = idb_key(unpacked_database_paths(expected_idb)[0])
        id0_holder = _single(
            [
                item
                for item in instances
                if item.instance.id0_path
                and idb_key(item.instance.id0_path) == expected_id0_key
            ],
            f"unpacked database for {expected_idb}",
        )
        if id0_holder is not None:
            # After File > Save As in IDA, the session saves to a new .i64 while
            # keeping the old .id0 locked. Do not attach (requests would hit the
            # renamed database) and do not spawn (IDA cannot open a locked .id0).
            raise DatabaseBusyError(
                f"cannot open {expected_idb} while instance "
                f"{id0_holder.instance.record_id} "
                f"(saving to {id0_holder.instance.idb_path}) still holds "
                f"{id0_holder.instance.id0_path}; close that session or open "
                f"{id0_holder.instance.idb_path} instead"
            )
        return None
    if owner.state is InstanceState.READY:
        return owner.instance
    raise DatabaseBusyError(
        f"instance {owner.instance.record_id} owns {expected_idb} but is unavailable: "
        f"{owner.detail or 'health probe failed'}"
    )


class _SpawnEnvironment(TypedDict, total=False):
    env: dict[str, str]
    cwd: str


def spawn_worker(
    source: str,
    expected_idb: str,
    lease_grace: float,
    options: WorkerLaunchOptions | None = None,
) -> SpawnedWorker:
    """Start the IDA process that will own ``expected_idb``.

    :func:`select_backend` decides which executable runs. The idalib worker logs
    to ``logs/<suffix>.log`` itself; ``idat`` and ``ida`` are told to log there
    with ``-L`` unless the caller asked for its own IDA log file, which then
    doubles as the worker log.
    """
    options = options or WorkerLaunchOptions()
    backend, executable = select_backend(gui=options.gui)
    suffix = os.urandom(3).hex()
    log_path = ensure_private_directory(LOG_DIR) / f"{suffix}.log"
    # Separate from IDA's -L file so the two writers never share an offset,
    # and present from process creation so pre-Python failures are visible.
    console_log_path = log_path.with_suffix(".console.log")
    # Preserve the caller's environment selection; add only the private
    # launch guard below, after host-specific environment preparation.
    spawn_environment: _SpawnEnvironment = {}
    if options.worker_env is not None:
        spawn_environment["env"] = dict(options.worker_env)
    if options.worker_cwd is not None:
        spawn_environment["cwd"] = options.worker_cwd

    hidden = True
    if executable is None:
        try:
            console_script = _find_console_script("ida-nexus")
        except FileNotFoundError as error:
            raise DatabaseOpenError(str(error)) from error
        command = worker_command(
            console_script,
            source,
            expected_idb,
            lease_grace,
            options,
            record_suffix=suffix,
        )
    else:
        if options.log_file:
            log_path = Path(options.log_file)
            if not log_path.is_absolute():
                log_path = Path(options.worker_cwd or os.getcwd()) / log_path
            log_path = log_path.absolute()
        command = ida_command(
            executable,
            backend,
            source,
            expected_idb,
            lease_grace,
            options,
            record_suffix=suffix,
            log_path=log_path,
        )
        environment = ida_environment(
            options.worker_env if options.worker_env is not None else os.environ
        )
        if backend == "idat":
            # IDA's text UI runs without a terminal only when told so.
            environment["TVHEADLESS"] = "1"
            environment[WORKER_ENV_VAR] = "1"
        else:
            environment.pop(WORKER_ENV_VAR, None)
            hidden = False
        spawn_environment["env"] = environment

    import subprocess
    import tempfile

    popen_options: dict[str, Any] = dict(spawn_environment)
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
        if hidden:
            creationflags |= subprocess.CREATE_NO_WINDOW
        popen_options["creationflags"] = creationflags
    else:
        popen_options["start_new_session"] = True
    fd, guard_name = tempfile.mkstemp(
        prefix=f"{suffix}-", suffix=".startup", dir=ensure_private_directory(SPAWN_DIR)
    )
    os.close(fd)
    startup_guard = Path(guard_name)
    environment = popen_options.get("env")
    if environment is None:
        environment = dict(os.environ)
        popen_options["env"] = environment
    environment[_STARTUP_GUARD_ENV] = str(startup_guard)
    if backend != "gui":
        environment[WORKER_ENV_VAR] = "1"
    try:
        fd = os.open(console_log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as console:
            process: Any = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=console,
                stderr=subprocess.STDOUT,
                text=False,
                **popen_options,
            )
    except BaseException:
        with suppress(OSError):
            startup_guard.unlink(missing_ok=True)
        raise
    return SpawnedWorker(
        process, log_path, suffix, backend, startup_guard, console_log_path
    )


def _log_tail(path: Path, limit: int = 16 * 1024) -> str:
    try:
        with path.open("rb") as file:
            file.seek(0, os.SEEK_END)
            size = file.tell()
            file.seek(max(0, size - limit))
            return file.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _startup_diagnostics(spawned: SpawnedWorker) -> str:
    sections = []
    for label, path in (
        ("Worker log", spawned.log_path),
        ("Worker stdout/stderr", spawned.console_log_path),
    ):
        if path is not None:
            tail = _log_tail(path)
            sections.append(f"{label}: {path}" + (f"\n{tail}" if tail else ""))
    return "\n\n".join(sections)


def _scan_until(
    deadline: float,
    *,
    probe_timeout: float = DEFAULT_TIMEOUT,
) -> list[DiscoveredDatabase]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out scanning Nexus instances")
    return scan_instances(
        timeout=min(probe_timeout, remaining),
        deadline=deadline,
    )


def _launcher_exit_is_fatal(returncode: int, platform: str) -> bool:
    """Whether a launcher exit proves that no worker child can become ready."""

    return platform != "nt" or returncode != 0


def _await_ready(
    spawned: SpawnedWorker, expected_idb: str, deadline: float
) -> DatabaseInstance:
    process, backend = spawned.process, spawned.backend
    expected_key = idb_key(expected_idb)
    # Launcher and worker PIDs may differ, and unrelated workers in different
    # PID namespaces may share a numeric PID. Only the random suffix passed
    # explicitly to the worker identifies this launch. The GUI plugin registers
    # on its own and never sees the suffix, so there the IDA process itself,
    # which we started directly, is the identity.
    record_suffix = spawned.record_suffix
    last_detail: str | None = None
    while True:
        now = time.monotonic()
        if now >= deadline:
            message = f"timed out waiting for {backend} worker {process.pid}"
            if last_detail:
                message += f": {last_detail}"
            message += f"\n\n{_startup_diagnostics(spawned)}"
            raise WorkerStartError(message)

        try:
            instances = _scan_until(
                deadline,
                probe_timeout=0.25,
            )
        except TimeoutError:
            # Let the top of the loop produce the worker-specific timeout with
            # any available startup log and last health detail.
            continue
        matched_record = False
        for instance in instances:
            entry = instance.instance
            launched_by_us = entry.record_id.endswith(f"-{record_suffix}") or (
                backend == "gui" and entry.pid == process.pid
            )
            if not launched_by_us:
                continue
            matched_record = True
            if entry.idb_key != expected_key:
                raise WorkerStartError(
                    f"worker {entry.pid} opened {entry.idb_path}, "
                    f"expected {expected_idb}"
                )
            if instance.state is InstanceState.READY:
                return entry
            last_detail = instance.detail

        returncode = process.poll()
        # uv/pip console-script launchers on Windows can exit successfully
        # after starting the real Python worker under a different PID. The
        # suffix remains authoritative, so keep waiting for its record.
        # idat and ida are started directly, so their exit is final.
        if (
            returncode is not None
            and not matched_record
            and (backend != "idalib" or _launcher_exit_is_fatal(returncode, os.name))
        ):
            message = f"{backend} worker {process.pid} exited with status {returncode}"
            message += f"\n\n{_startup_diagnostics(spawned)}"
            raise WorkerStartError(message)

        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))


def resolve_instance(
    path: str | os.PathLike[str],
    *,
    spawn: bool = True,
    timeout: float = 120.0,
    lease_grace: float = 20.0,
    output_database: str | os.PathLike[str] | None = None,
    worker_env: Mapping[str, str] | None = None,
    worker_cwd: str | os.PathLike[str] | None = None,
    gui: bool = False,
    auto_analysis: bool = True,
    image_base: int | None = None,
    new_database: bool = False,
    compiler: str | None = None,
    first_pass_directives: Sequence[str] = (),
    second_pass_directives: Sequence[str] = (),
    disable_fpp: bool = False,
    entry_point: int | None = None,
    jit_debugger: bool | None = None,
    log_file: str | os.PathLike[str] | None = None,
    disable_mouse: bool = False,
    plugin_options: str | None = None,
    processor: str | None = None,
    db_compression: str | None = None,
    run_debugger: str | None = None,
    load_resources: bool = True,
    file_type: str | None = None,
    file_member: str | None = None,
    empty_database: bool = False,
    windows_dir: str | os.PathLike[str] | None = None,
    no_segmentation: bool = False,
    debug_flags: int | Sequence[str] = 0,
    spawner: WorkerSpawner = spawn_worker,
) -> DatabaseInstance:
    """Resolve one database owner, applying IDA options only when spawning.

    ``image_base`` uses byte units and must be 16-byte aligned. All remaining
    launch controls become IDA command-line switches for the spawned process.
    """

    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    if not math.isfinite(lease_grace) or lease_grace < 0:
        raise ValueError("lease_grace must be a finite non-negative number")
    source = canonical_path(path)
    expected_idb = (
        canonical_path(output_database)
        if output_database is not None
        else expected_idb_path(source)
    )
    launch_options = WorkerLaunchOptions(
        worker_env=worker_env,
        worker_cwd=os.fspath(worker_cwd) if worker_cwd is not None else None,
        gui=gui,
        auto_analysis=auto_analysis,
        image_base=image_base,
        new_database=new_database,
        compiler=compiler,
        first_pass_directives=_string_tuple(first_pass_directives),
        second_pass_directives=_string_tuple(second_pass_directives),
        disable_fpp=disable_fpp,
        entry_point=entry_point,
        jit_debugger=jit_debugger,
        log_file=os.fspath(log_file) if log_file is not None else None,
        disable_mouse=disable_mouse,
        plugin_options=plugin_options,
        processor=processor,
        db_compression=db_compression,
        run_debugger=run_debugger,
        load_resources=load_resources,
        file_type=file_type,
        file_member=file_member,
        empty_database=empty_database,
        windows_dir=os.fspath(windows_dir) if windows_dir is not None else None,
        no_segmentation=no_segmentation,
        debug_flags=(
            debug_flags if isinstance(debug_flags, int) else _string_tuple(debug_flags)
        ),
    )
    deadline = time.monotonic() + timeout

    # Match a live instance before touching the filesystem: a registered
    # instance (e.g. an unsaved GUI database whose .i64 has not been written)
    # is valid even when the path does not exist. An explicit output path is a
    # request for that IDB identity, so do not attach to a GUI that merely has
    # the same input executable open under a different database path.
    instance = _resolve_existing(
        _scan_until(deadline),
        source if output_database is None else expected_idb,
        expected_idb,
    )
    if instance is not None:
        if new_database:
            raise DatabaseBusyError(
                f"cannot create a fresh database while instance "
                f"{instance.record_id} owns {expected_idb}"
            )
        return instance

    spawn_lock = FileLock(
        ensure_private_directory(SPAWN_DIR) / f"{idb_key(expected_idb)}.lock"
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(f"timed out resolving {expected_idb}")
    spawn_lock.acquire(remaining)
    try:
        instance = _resolve_existing(
            _scan_until(deadline),
            source if output_database is None else expected_idb,
            expected_idb,
        )
        if instance is not None:
            if new_database:
                raise DatabaseBusyError(
                    f"cannot create a fresh database while instance "
                    f"{instance.record_id} owns {expected_idb}"
                )
            return instance
        if not spawn:
            raise NoDatabaseInstanceError(expected_idb)
        if not os.path.exists(source):
            raise FileNotFoundError(f"File not found: {source}")
        file_state = probe_database_state(source, output_database=expected_idb)
        if file_state["state"] == "in_use":
            raise DatabaseBusyError(
                f"an unregistered IDA session owns {file_state['id0_path']}"
            )
        if file_state["state"] == "unknown":
            raise DatabaseOpenError(
                f"cannot safely open database with indeterminate unpacked state: "
                f"{file_state['error'] or file_state['id0_path']}"
            )
        if file_state["state"] in {"crashed", "unpacked"}:
            default_idb = expected_idb_path(source)
            if expected_idb != default_idb and not file_state["packed_database_exists"]:
                raise DatabaseOpenError(
                    "cannot automatically recover an unpacked database at a custom "
                    f"output path: {expected_idb}"
                )
        discard_failed_extraction = file_state["state"] == "packed"
        if file_state["state"] == "crashed":
            if new_database or file_state["packed_database_exists"]:
                try:
                    _backup_unpacked_database(file_state)
                except OSError as error:
                    raise DatabaseOpenError(
                        f"failed to preserve crashed database files: {error}"
                    ) from error
                discard_failed_extraction = True
                after_backup = probe_database_state(
                    source,
                    output_database=expected_idb,
                )
                if after_backup["state"] == "in_use":
                    raise DatabaseBusyError(
                        f"an IDA session acquired {after_backup['id0_path']} "
                        "during crash recovery"
                    )
                if after_backup["state"] == "unknown":
                    raise DatabaseOpenError(
                        "database state became indeterminate during crash recovery: "
                        f"{after_backup['error'] or after_backup['id0_path']}"
                    )
            else:
                launch_options = replace(launch_options, save_after_open=True)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"timed out resolving {expected_idb}")
        spawned = spawner(source, expected_idb, lease_grace, launch_options)
        try:
            return _await_ready(spawned, expected_idb, deadline)
        except WorkerStartError as error:
            # A failed readiness observation does not prove the worker never
            # served a peer. The host revokes this guard before exposing an IDB.
            if (
                not discard_failed_extraction
                or spawned.startup_guard is None
                or not spawned.startup_guard.is_file()
            ):
                raise
            returncode = spawned.process.poll()
            # A successful Windows console launcher may leave a worker child
            # running. As in _await_ready, only a final exit permits cleanup.
            if returncode is None or (
                spawned.backend == "idalib"
                and not _launcher_exit_is_fatal(returncode, os.name)
            ):
                raise
            note = _discard_failed_launch_extraction(source, expected_idb)
            if not note:
                raise
            raise WorkerStartError(f"{error}\n\n{note}") from error
        finally:
            if spawned.startup_guard is not None:
                with suppress(OSError):
                    spawned.startup_guard.unlink(missing_ok=True)
    finally:
        spawn_lock.close()
