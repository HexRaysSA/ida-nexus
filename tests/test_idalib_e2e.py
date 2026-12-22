"""Real process, IDA, disk, and transport tests using disposable input copies."""

import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import pytest

from ida_nexus import (
    DatabaseBusyError,
    DatabaseCrashedError,
    DatabaseDisconnectedError,
    DatabaseHandle,
    DatabaseManager,
    DatabaseOpenError,
    DatabaseOpenOptions,
    DatabaseSelectionError,
    NexusConnectionError,
    RemoteError,
    WorkerStartError,
    discover_databases,
    find_database_owner,
    list_databases,
    probe_database_state,
    wait_database_released,
)
from ida_nexus.paths import find_ida_executable, nexus_plugin_installed

pytestmark = pytest.mark.idalib_e2e

SAMPLE = Path(__file__).with_name("crackme03.elf")
READ_NAME = "db.functions.get_name(next(iter(db.functions)))"
RENAME = """\
func = next(iter(db.functions))
assert db.functions.set_name(func, {name!r})
db.functions.get_name(func)
"""


@pytest.fixture(params=["idat", "idalib"], autouse=True)
def worker_backend(request, monkeypatch, tmp_path: Path) -> str:
    """Run every scenario once per headless host.

    ``idat`` is the default whenever the ida-nexus (or ida-mcp) plugin is
    installed for IDA, so the installed plugin and IDA's Python must import
    this checkout: ``uv pip install -e . --python <IDA's python>``. The idalib
    host is the fallback and is forced through the operator opt-out.
    """
    if request.param == "idalib":
        monkeypatch.setenv("IDA_NEXUS_IDALIB_ONLY", "1")
    else:
        monkeypatch.delenv("IDA_NEXUS_IDALIB_ONLY", raising=False)
        if not nexus_plugin_installed() or find_ida_executable("idat") is None:
            pytest.fail(
                "the idat host needs the ida-nexus or ida-mcp plugin installed for "
                "IDA and a configured IDA installation"
            )
    # An editable install reaches IDA's Python through a .pth entry naming this
    # checkout. Python's site module skips that entry when the process already
    # started in that directory, and IDAPython then drops the working directory
    # from sys.path, so spawned IDA processes must not inherit the repository
    # as their working directory.
    monkeypatch.chdir(tmp_path)
    return request.param


@pytest.fixture
def source(tmp_path: Path) -> Path:
    return Path(shutil.copyfile(SAMPLE, tmp_path / SAMPLE.name))


@pytest.fixture
def analysis_source(tmp_path: Path) -> Path:
    """A compiler-independent ELF with enough real work to interrupt mid-drain."""
    base, offset, stride = 0x400000, 0x1000, 32
    code = bytearray()
    for index in range(20_000):
        # x86-64 frame, constant, call next function, increment, return. The
        # entry point reaches every function; no symbols or Python IDB hooks
        # are needed to drive analysis (hooks could mask a native GIL stall).
        body = bytes.fromhex("55 48 89 e5 b8 2a 00 00 00")
        if index + 1 < 20_000:
            body += b"\xe8" + struct.pack("<i", stride - len(body) - 5)
        body += bytes.fromhex("83 c0 01 5d c3")
        code.extend(body.ljust(stride, b"\x90"))
    size = offset + len(code)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2,
        62,
        1,
        base + offset,
        64,
        0,
        0,
        64,
        56,
        1,
        64,
        0,
        0,
    )
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 0x1000)
    path = tmp_path / "analysis.elf"
    path.write_bytes((header + segment).ljust(offset, b"\x00") + code)
    return path


@pytest.fixture
def open_handle():
    # Register cleanup immediately, including when an assertion fails. These
    # handles own real worker processes and must finish before conftest removes
    # the isolated registry and pytest removes the temporary input directory.
    with ExitStack() as stack:
        instances = {}

        def open_database(path: Path | str, **options) -> DatabaseHandle:
            handle = DatabaseHandle.open(
                str(path), options=DatabaseOpenOptions(**options)
            )
            stack.callback(handle.close, wait_for_database=True, timeout=30)
            instances[handle.instance.record_id] = handle.instance
            return handle

        yield open_database
    for instance in instances.values():
        assert wait_database_released(instance, timeout=30), "test worker leaked"


@pytest.fixture
def manager():
    database_manager = DatabaseManager(open_timeout=120)
    try:
        yield database_manager
    finally:
        database_manager.shutdown(timeout=30)


def wait_until(predicate, *, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition did not become true in time"
        time.sleep(0.05)


# A separate Python client gives each opener its own locks and lease monitor.
# File barriers coordinate real processes without replacing Nexus internals.
CLIENT = """\
import json
import sys
import time
from pathlib import Path
from ida_nexus import DatabaseHandle

source, start, ready, release = map(Path, sys.argv[1:])
ready.with_suffix('.waiting').touch()
while not start.exists():
    time.sleep(0.05)
handle = DatabaseHandle.open(str(source))
try:
    handle.wait_autoanalysis(timeout=60)
    temporary = ready.with_suffix('.tmp')
    temporary.write_text(json.dumps({'record_id': handle.instance.record_id}), encoding='utf-8')
    temporary.replace(ready)
    while not release.exists():
        time.sleep(0.05)
    print(handle.execute_python('db.functions.get_name(next(iter(db.functions)))')['result'], flush=True)
finally:
    handle.close(wait_for_database=True, timeout=30)
"""


@pytest.fixture
def clients(tmp_path: Path):
    processes = []

    def start_client(source: Path, start: Path):
        index = len(processes)
        ready = tmp_path / f"client-{index}.json"
        release = tmp_path / f"release-{index}"
        process = subprocess.Popen(
            [
                sys.executable,
                "-u",
                "-c",
                CLIENT,
                str(source),
                str(start),
                str(ready),
                str(release),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        processes.append((process, start, release))
        return process, ready, release

    try:
        yield start_client
    finally:
        for process, start, release in processes:
            release.touch()
            if process.poll() is None and start.exists():
                try:
                    # Let the client's finally block drain its real worker,
                    # including when the parent test failed an assertion.
                    process.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
            elif process.poll() is None:
                process.kill()
            process.communicate(timeout=10)


def await_client(process, ready: Path) -> dict:
    def ready_or_failed():
        if process.poll() is not None:
            pytest.fail(f"client exited before attaching: {process.communicate()}")
        return ready.exists()

    wait_until(ready_or_failed, timeout=120)
    return json.loads(ready.read_text(encoding="utf-8"))


def test_process_clients_share_one_worker_and_persist_changes(
    source, open_handle, clients, tmp_path, worker_backend
):
    start = tmp_path / "start"
    first, first_ready, first_release = clients(source, start)
    second, second_ready, second_release = clients(source, start)
    wait_until(
        lambda: (
            first_ready.with_suffix(".waiting").exists()
            and second_ready.with_suffix(".waiting").exists()
        )
    )
    start.touch()
    first_info = await_client(first, first_ready)
    second_info = await_client(second, second_ready)
    assert first_info == second_info

    observer = open_handle(source)
    instance = observer.instance
    assert instance.record_id == first_info["record_id"]
    assert instance.backend == worker_backend and instance.managed
    assert [item.instance.record_id for item in discover_databases()] == [
        instance.record_id
    ]
    assert probe_database_state(source)["state"] == "in_use"
    assert (
        observer.execute_python(RENAME.format(name="NEXUS_SHARED"))["result"]
        == "NEXUS_SHARED"
    )
    with pytest.raises(RemoteError) as error:
        observer.shutdown_database(save=False)
    assert error.value.code == "instance_shared"

    first_release.touch()
    output, errors = first.communicate(timeout=30)
    assert first.returncode == 0, errors
    assert output.strip() == "NEXUS_SHARED"
    assert not wait_database_released(instance, timeout=0)
    second_release.touch()
    output, errors = second.communicate(timeout=30)
    assert second.returncode == 0, errors
    assert output.strip() == "NEXUS_SHARED"
    assert observer.execute_python(READ_NAME)["result"] == "NEXUS_SHARED"

    observer.close(wait_for_database=True, timeout=30)
    assert wait_database_released(instance, timeout=0)
    assert probe_database_state(source)["state"] == "packed"
    assert find_database_owner(source) is None
    reopened = open_handle(instance.idb_path)
    assert reopened.instance.record_id != instance.record_id
    assert reopened.recovery == "none"
    assert reopened.execute_python(READ_NAME)["result"] == "NEXUS_SHARED"


def test_abrupt_client_exit_releases_last_lease_and_saves(
    source, open_handle, clients, tmp_path
):
    start = tmp_path / "start"
    process, ready, _release = clients(source, start)
    start.touch()
    await_client(process, ready)
    instance = find_database_owner(source)
    assert instance is not None
    observer = open_handle(source)
    observer.execute_python(RENAME.format(name="NEXUS_BEFORE_CLIENT_EXIT"))
    observer.close(wait_for_database=True, timeout=30)
    # No observer lease: only the dead process's SSE connection retains IDA.
    process.kill()
    process.communicate(timeout=10)
    assert wait_database_released(instance, timeout=30)
    assert probe_database_state(source)["state"] == "packed"
    reopened = open_handle(source)
    assert reopened.execute_python(READ_NAME)["result"] == "NEXUS_BEFORE_CLIENT_EXIT"


def test_unregistered_idalib_owner_is_busy_until_it_closes(
    source, open_handle, tmp_path
):
    ready = tmp_path / "raw-ida-ready.json"
    release = tmp_path / "raw-ida-release"
    script = """\
import sys
import time
from pathlib import Path
from ida_domain import Database

source, ready, release = map(Path, sys.argv[1:])
with Database.open(str(source)) as db:
    ready.write_text('{}', encoding='utf-8')
    while not release.exists():
        time.sleep(0.05)
"""
    process = subprocess.Popen(
        [sys.executable, "-u", "-c", script, str(source), str(ready), str(release)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        await_client(process, ready)
        assert find_database_owner(source) is None
        assert probe_database_state(source)["state"] == "in_use"
        with pytest.raises(DatabaseBusyError, match="unregistered IDA session"):
            open_handle(source, startup_timeout=5)
        assert process.poll() is None
        release.touch()
        _output, errors = process.communicate(timeout=30)
        assert process.returncode == 0, errors
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)
    reopened = open_handle(source)
    assert reopened.recovery == "none"
    assert reopened.execute_python("len(list(db.functions))")["result"] > 0


@pytest.mark.parametrize("background_analysis", [False, True])
def test_explicit_wait_enables_analysis_and_persists_to_saved_database(
    source, open_handle, background_analysis
):
    handle = open_handle(source, auto_analysis=background_analysis)
    if background_analysis:
        wait_until(lambda: handle.poll_autoanalysis()["status"] == "complete")
    flags = (
        "import ida_auto, ida_ida; "
        "[ida_auto.is_auto_enabled(), ida_ida.inf_is_auto_enabled()]"
    )
    assert handle.execute_python(flags)["result"] == [False, False]
    assert handle.wait_autoanalysis(timeout=60)["status"] == "complete"
    assert handle.execute_python(flags)["result"] == [True, True]

    # An explicit later wait must drain new work and enable analysis again,
    # even though the initial barrier remains complete.
    handle.execute_python(
        "import ida_auto, ida_ida; "
        "ida_ida.inf_set_auto_enabled(False); ida_auto.enable_auto(False); "
        "ida_auto.auto_mark_range(ida_ida.inf_get_min_ea(), "
        "ida_ida.inf_get_min_ea() + 16, ida_auto.AU_USED)"
    )
    assert (
        handle.execute_python("import ida_auto; ida_auto.auto_is_ok()")["result"]
        is False
    )
    assert handle.wait_autoanalysis(timeout=60)["status"] == "complete"
    assert handle.execute_python(flags)["result"] == [True, True]
    assert (
        handle.execute_python("import ida_auto; ida_auto.auto_is_ok()")["result"]
        is True
    )
    saved = handle.save_database()["idb_path"]
    handle.close(wait_for_database=True, timeout=30)

    # Inspect the persisted flag without Nexus's worker startup -a override.
    reopened = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, idapro; "
                "assert idapro.open_database(sys.argv[1], False) == 0; "
                "import ida_ida; "
                "assert ida_ida.inf_is_auto_enabled(); "
                "idapro.close_database(False)"
            ),
            saved,
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    assert reopened.returncode == 0, reopened.stdout + reopened.stderr


def test_explicit_wait_drains_work_queued_by_analysis_completion(source, open_handle):
    handle = open_handle(source, auto_analysis=False)
    handle.execute_python(
        """
import ida_auto, ida_ida, ida_idp

class QueueAfterCompletion(ida_idp.IDB_Hooks):
    queued = False

    def auto_empty_finally(self):
        ea = ida_ida.inf_get_start_ea()
        ida_auto.auto_mark_range(ea, ea + 1, ida_auto.AU_USED)
        self.queued = ida_auto.peek_auto_queue(0, ida_auto.AU_USED) == ea

completion_hook = QueueAfterCompletion()
assert completion_hook.hook()
""",
        persist_globals=True,
    )
    try:
        assert handle.wait_autoanalysis(timeout=60) == {
            "status": "complete",
            "complete": True,
        }
        assert handle.execute_python(
            "[completion_hook.queued, ida_auto.auto_is_ok(), "
            "ida_auto.is_auto_enabled(), ida_ida.inf_is_auto_enabled()]",
            persist_globals=True,
        )["result"] == [True, True, True, True]
    finally:
        handle.execute_python("completion_hook.unhook()", persist_globals=True)


def test_close_reports_the_final_lease_and_the_saved_database(
    source, open_handle, worker_backend
):
    """A caller can tell when the worker is gone and where to reopen the IDB."""
    first = open_handle(source)
    second = DatabaseHandle.open(str(source))
    assert second.instance.record_id == first.instance.record_id
    assert second.close(wait_for_database=True, timeout=30) is False
    assert first.connected
    assert first.close(wait_for_database=True, timeout=30) is True
    assert wait_database_released(first.instance, timeout=1)
    saved = Path(first.instance.idb_path)
    assert saved.is_file()

    manager = DatabaseManager()
    opened = manager.open_database(str(saved), set_current=True)
    assert opened["backend"] == worker_backend
    closed = manager.close_database(opened["instance_id"])
    assert closed == {
        "closed": True,
        "final_lease": True,
        "idb_path": first.instance.idb_path,
    }
    assert wait_database_released(first.instance, timeout=1)


def test_current_ea_roundtrip(source, open_handle):
    handle = open_handle(source)
    start = handle.execute_python("db.start_ip")["result"]
    assert isinstance(start, int)
    assert (
        handle.execute_python("db.current_ea = db.start_ip\ndb.current_ea")["result"]
        == start
    )
    assert handle.execute_python("db.current_ea")["result"] == start


def test_analyzed_database_reopen_without_background_analysis_is_complete(
    source, open_handle
):
    original = open_handle(source)
    assert original.wait_autoanalysis(timeout=60)["complete"]
    saved = original.save_database()["idb_path"]
    original.close(wait_for_database=True, timeout=30)

    reopened = open_handle(saved, auto_analysis=False)
    status = reopened.poll_autoanalysis()
    assert status["status"] == "complete"
    assert status["complete"] is True
    assert (
        reopened.execute_python("import ida_auto; ida_auto.auto_is_ok()")["result"]
        is True
    )

    # An already drained database must install its event hooks without an
    # explicit wait or a background analysis tick.
    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        reopened.subscribe_idb_events() as events,
    ):
        renamed = pool.submit(
            lambda: next(event for event in events if event["event_name"] == "renamed")
        )
        reopened.execute_python(RENAME.format(name="NEXUS_ANALYZED_REOPEN"))
        assert renamed.result(timeout=10)["new_name"] == "NEXUS_ANALYZED_REOPEN"


def test_deferred_analysis_namespaces_and_real_idb_events(source, open_handle):
    writer = open_handle(source, auto_analysis=False)
    observer = open_handle(source)
    # A second attachment must not reconfigure the worker's analysis policy.
    assert writer.poll_autoanalysis()["complete"] is False
    assert (
        writer.execute_python("value = 42; value", persist_globals=True)["result"] == 42
    )
    assert (
        observer.execute_python("'value' in globals()", persist_globals=True)["result"]
        is False
    )
    assert writer.execute_python("value", persist_globals=True)["result"] == 42
    assert writer.execute_python("'value' in globals()")["result"] is False
    # Subscribe before analysis finishes to exercise deferred hook setup. Close
    # the stream before joining the reader, including after a failed assertion.
    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        observer.subscribe_idb_events() as events,
    ):
        assert writer.wait_autoanalysis(timeout=60)["complete"]

        def renamed():
            return next(event for event in events if event["event_name"] == "renamed")

        first_event = pool.submit(renamed)
        writer.execute_python(
            RENAME.format(name="NEXUS_EVENT_ONE"),
            operation_id="rename-one",
            operation_label="E2E rename",
        )
        first = first_event.result(timeout=10)
        assert first["new_name"] == "NEXUS_EVENT_ONE"
        assert first["operation_id"] == "rename-one"
        assert first["operation_label"] == "E2E rename"
        assert writer.owns_event(first) and not observer.owns_event(first)
        second_event = pool.submit(renamed)
        observer.execute_python(RENAME.format(name="NEXUS_EVENT_TWO"))
        second = second_event.result(timeout=10)
        assert second["revision"] > first["revision"]
        assert second["operation_label"] is None
        assert observer.owns_event(second) and not writer.owns_event(second)


def test_idle_expiration_spares_active_request_and_other_lease(source, open_handle):
    peer = open_handle(source)
    peer.wait_autoanalysis(timeout=60)
    expired = threading.Event()
    timed = open_handle(source, idle_timeout=1)
    timed.set_disconnect_callback(lambda *_args: expired.set())
    assert (
        timed.execute_python("import time; time.sleep(2); 42", timeout=10)["result"]
        == 42
    )
    assert timed.connected
    assert expired.wait(15), "idle lease did not expire"
    with pytest.raises(DatabaseDisconnectedError):
        timed.execute_python("1")
    assert peer.execute_python("21 * 2")["result"] == 42
    assert not wait_database_released(peer.instance, timeout=0)


def test_keepalive_reuses_worker_then_exclusive_shutdown_discards_changes(
    source, open_handle
):
    original = open_handle(source, keepalive=10)
    original.wait_autoanalysis(timeout=60)
    original.execute_python(RENAME.format(name="NEXUS_SAVED"))
    original.save_database()
    instance = original.instance
    original.close(wait_for_database=True, timeout=30)
    assert not wait_database_released(instance, timeout=0.2)
    reused = open_handle(source)
    assert reused.instance.record_id == instance.record_id
    reused.execute_python(RENAME.format(name="NEXUS_DISCARDED"))
    reused.shutdown_database(save=False)
    assert wait_database_released(instance, timeout=30)
    reopened = open_handle(source)
    assert reopened.execute_python(READ_NAME)["result"] == "NEXUS_SAVED"


@pytest.mark.parametrize(
    "packed_base", [False, True], ids=["repair-unpacked", "restore-packed"]
)
def test_worker_crash_invalidates_handle_and_recovers_database(
    source, open_handle, packed_base
):
    disconnected = threading.Event()
    original = open_handle(source)
    original.set_disconnect_callback(lambda *_args: disconnected.set())
    original.wait_autoanalysis(timeout=60)
    original.execute_python(RENAME.format(name="NEXUS_SAVED"))
    if packed_base:
        original.save_database()
    original.execute_python(RENAME.format(name="NEXUS_FLUSHED"), flush_database=True)
    # os._exit bypasses IDA/Python shutdown without an OS crash dialog or dump.
    # The side-effect file also detects an accidental replay of this request.
    side_effect = source.parent / "crash-count"
    with pytest.raises(DatabaseCrashedError):
        original.execute_python(
            f"import os\nwith open({str(side_effect)!r}, 'a') as f:\n    f.write('once\\n')\nos._exit(73)",
            flush_database=True,
            timeout=10,
        )
    assert disconnected.wait(10)
    assert side_effect.read_text() == "once\n"
    state = probe_database_state(source)
    assert state["state"] == "crashed"
    assert state["packed_database_exists"] is packed_base
    crashed_files = {
        Path(path).name: Path(path).read_bytes() for path in state["unpacked_files"]
    }
    with pytest.raises(DatabaseDisconnectedError):
        original.execute_python("1")

    replacement = open_handle(source)
    assert replacement.instance.record_id != original.instance.record_id
    assert replacement.recovery == ("restored" if packed_base else "repaired")
    assert replacement.execute_python(READ_NAME)["result"] == (
        "NEXUS_SAVED" if packed_base else "NEXUS_FLUSHED"
    )
    assert not original.connected
    assert side_effect.read_text() == "once\n"
    assert Path(replacement.instance.idb_path).is_file(), (
        "repair must create a packed base"
    )
    backups = list(source.parent.glob("*.i64.crash-*"))
    if packed_base:
        assert len(backups) == 1
        assert {
            path.name: path.read_bytes() for path in backups[0].iterdir()
        } == crashed_files
    else:
        assert backups == []


def test_peer_crash_before_creator_observes_ready_preserves_new_work(
    source, open_handle, monkeypatch
):
    import ida_nexus._resolver as resolver

    original = open_handle(source)
    original.wait_autoanalysis(timeout=60)
    original.close(wait_for_database=True, timeout=30)
    idb = Path(original.instance.idb_path)
    scan = resolver._scan_until
    awaiting = threading.Event()
    resume = threading.Event()
    creator_thread = None
    scans = 0

    def delayed_scan(*args, **kwargs):
        nonlocal scans
        if threading.get_ident() == creator_thread:
            scans += 1
            if scans == 3:
                awaiting.set()
                assert resume.wait(30)
        return scan(*args, **kwargs)

    def create_worker():
        nonlocal creator_thread
        creator_thread = threading.get_ident()
        with pytest.raises(WorkerStartError):
            resolver.resolve_instance(idb, timeout=60)

    monkeypatch.setattr(resolver, "_scan_until", delayed_scan)
    with ThreadPoolExecutor(max_workers=1) as pool:
        creating = pool.submit(create_worker)
        try:
            assert awaiting.wait(10)
            wait_until(lambda: find_database_owner(idb) is not None)
            peer = open_handle(idb)
            peer.execute_python(
                RENAME.format(name="NEXUS_PEER_WORK"), flush_database=True
            )
            with pytest.raises(DatabaseCrashedError):
                peer.execute_python("import os; os._exit(77)", timeout=10)
            before = probe_database_state(idb)
            assert before["state"] == "crashed"
            components = {
                path: Path(path).read_bytes() for path in before["unpacked_files"]
            }
            # Reap the dead registry record before the creator ever sees it.
            assert find_database_owner(idb) is None
        finally:
            resume.set()
        creating.result(timeout=10)

    assert probe_database_state(idb)["state"] == "crashed"
    assert {path: Path(path).read_bytes() for path in components} == components
    # With the old packed snapshot removed, native repair must recover the
    # peer's flushed work, not merely retain arbitrary leftover files.
    idb.unlink()
    recovered = open_handle(source)
    assert recovered.execute_python(READ_NAME)["result"] == "NEXUS_PEER_WORK"


def test_rejected_packed_database_retries_leave_no_extraction(source, open_handle):
    original = open_handle(source)
    original.wait_autoanalysis(timeout=60)
    original.close(wait_for_database=True, timeout=30)
    idb = Path(original.instance.idb_path)
    damaged = idb.read_bytes()[:-64]
    idb.write_bytes(damaged)

    for _ in range(3):
        with pytest.raises(WorkerStartError, match="corrupted"):
            open_handle(idb)
        state = probe_database_state(idb)
        assert state["state"] == "packed"
        assert state["unpacked_files"] == []
        assert idb.read_bytes() == damaged
        assert list(source.parent.glob("*.i64.crash-*")) == []


@pytest.mark.parametrize("interrupt", ["cancel", "timeout"])
def test_real_autoanalysis_interrupt_preserves_worker(
    analysis_source, open_handle, interrupt
):
    handle = open_handle(analysis_source, auto_analysis=False)
    assert handle.poll_autoanalysis()["complete"] is False
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as pool:
        analysis = pool.submit(
            handle.wait_autoanalysis,
            timeout=0.25 if interrupt == "timeout" else None,
            operation_id="interrupt-real-analysis",
        )
        if interrupt == "cancel":
            # Let native analysis begin, rather than merely cancelling a queued
            # RPC. The assertions below also require actual analysis progress.
            time.sleep(0.25)
            assert not analysis.done(), "fixture finished before cancellation"
            assert handle.cancel_operation("interrupt-real-analysis")
        with pytest.raises(RemoteError) as error:
            analysis.result(timeout=3)
        assert error.value.code == (
            "operation_timeout" if interrupt == "timeout" else "operation_cancelled"
        )
    assert time.monotonic() - started < 3
    assert handle.connected
    state = handle.execute_python(
        "import ida_auto, ida_ida, ida_funcs; "
        "[ida_funcs.get_func_qty(), ida_auto.auto_is_ok(), "
        "ida_auto.is_auto_enabled(), ida_ida.inf_is_auto_enabled(), "
        "ida_auto.peek_auto_queue(0, ida_auto.AU_CODE) - ida_ida.inf_get_start_ea()]"
    )["result"]
    # IDA marks code one instruction per step and creates functions only once
    # the code queue has drained, so a slow machine shows progress as the code
    # queue head having moved past the entry point rather than as functions. A
    # fast one may already have every function, with later queues still pending.
    assert state[0] > 0 or state[4] > 0, "must begin real analysis before interrupting"
    assert state[1:4] == [False, False, False], "analysis must have been interrupted"
    assert handle.poll_autoanalysis()["complete"] is False
    assert handle.execute_python("6 * 7")["result"] == 42

    # A cancelled drain must not poison its successor, and resumption must
    # analyze all functions rather than treating cancellation as completion.
    assert handle.wait_autoanalysis(timeout=60)["complete"]
    assert (
        handle.execute_python("import ida_funcs; ida_funcs.get_func_qty()")["result"]
        == 20_000
    )
    instance = handle.instance
    handle.close(wait_for_database=True, timeout=3)
    assert wait_database_released(instance, timeout=0)
    assert probe_database_state(analysis_source)["state"] == "packed"


def test_real_autoanalysis_last_close_cancels_and_saves(analysis_source, open_handle):
    handle = open_handle(analysis_source, auto_analysis=False)
    instance = handle.instance
    with ThreadPoolExecutor(max_workers=1) as pool:
        analysis = pool.submit(handle.wait_autoanalysis)
        time.sleep(0.25)
        assert not analysis.done(), "fixture finished before lease release"
        started = time.monotonic()
        # Do not explicitly cancel: final lease release must cancel the orphan
        # and save/close the IDB without waiting for analysis to finish.
        handle.close(wait_for_database=True, timeout=3)
        assert time.monotonic() - started < 3
        assert wait_database_released(instance, timeout=0)
        with pytest.raises((RemoteError, NexusConnectionError)) as error:
            analysis.result(timeout=3)
        if isinstance(error.value, RemoteError):
            assert error.value.code == "operation_cancelled"

    assert probe_database_state(analysis_source)["state"] == "packed"
    reopened = open_handle(instance.idb_path, auto_analysis=False)
    assert reopened.recovery == "none"
    assert reopened.instance.record_id != instance.record_id
    state = reopened.execute_python(
        "import ida_auto, ida_ida, ida_funcs; "
        "[ida_funcs.get_func_qty(), ida_auto.auto_is_ok(), "
        "ida_auto.peek_auto_queue(0, ida_auto.AU_CODE) - ida_ida.inf_get_start_ea()]"
    )["result"]
    # The saved database carries the interrupted analysis: either some functions
    # or a code queue head that has moved past the entry point.
    assert state[0] > 0 or state[2] > 0, "saved database must show partial analysis"
    assert state[1] is False, "shutdown must not drain pending analysis"
    assert reopened.execute_python("6 * 7")["result"] == 42


@pytest.mark.parametrize("code", ["while True: pass", "import time; time.sleep(1)"])
def test_real_execution_timeout_and_cancellation_preserve_worker(
    source, open_handle, tmp_path, code
):
    handle = open_handle(source)
    handle.wait_autoanalysis(timeout=60)
    with pytest.raises(RemoteError) as error:
        handle.execute_python(code, timeout=0.2)
    assert error.value.code == "operation_timeout"
    assert handle.execute_python("6 * 7")["result"] == 42

    started = tmp_path / "executing"
    with ThreadPoolExecutor(max_workers=1) as pool:
        execution = pool.submit(
            handle.execute_python,
            f"from pathlib import Path\nPath({str(started)!r}).touch()\nwhile True: pass",
            timeout=15,
            operation_id="cancel-real-python",
        )
        wait_until(started.exists, timeout=10)
        assert handle.cancel_operation("cancel-real-python")
        with pytest.raises(RemoteError) as error:
            execution.result(timeout=10)
        assert error.value.code == "operation_cancelled"
    assert handle.execute_python("6 * 7")["result"] == 42


@pytest.mark.parametrize(
    "code", ["raise ValueError('bad user code')", "raise SystemExit(19)"]
)
def test_user_python_failure_preserves_database_and_peer(source, open_handle, code):
    writer = open_handle(source)
    peer = open_handle(source)
    writer.wait_autoanalysis(timeout=60)
    writer.execute_python(RENAME.format(name="NEXUS_BEFORE_ERROR"))
    with pytest.raises(RemoteError) as error:
        writer.execute_python(code)
    assert error.value.code == (
        "system_exit" if "SystemExit" in code else "execution_failed"
    )
    assert writer.connected and peer.connected
    assert peer.execute_python(READ_NAME)["result"] == "NEXUS_BEFORE_ERROR"
    assert writer.execute_python("6 * 7")["result"] == 42
    writer.save_database()
    writer.close(wait_for_database=True, timeout=30)
    assert not wait_database_released(peer.instance, timeout=0)
    peer.close(wait_for_database=True, timeout=30)
    assert (
        open_handle(source).execute_python(READ_NAME)["result"] == "NEXUS_BEFORE_ERROR"
    )


def test_custom_output_reopen_and_fresh_replacement(source, open_handle):
    output = source.parent / "chosen-name.i64"
    first = open_handle(source, output_database=str(output))
    first.wait_autoanalysis(timeout=60)
    original_name = first.execute_python(READ_NAME)["result"]
    first.execute_python(RENAME.format(name="NEXUS_CUSTOM_SAVED"))
    first.save_database()
    with pytest.raises(DatabaseBusyError):
        open_handle(source, output_database=str(output), new_database=True)
    assert first.execute_python(READ_NAME)["result"] == "NEXUS_CUSTOM_SAVED"
    first.close(wait_for_database=True, timeout=30)
    reopened = open_handle(source, output_database=str(output), image_base=0x800000)
    assert reopened.execute_python(READ_NAME)["result"] == "NEXUS_CUSTOM_SAVED"
    assert Path(reopened.instance.idb_path) == output
    reopened.close(wait_for_database=True, timeout=30)
    fresh = open_handle(source, output_database=str(output), new_database=True)
    fresh.wait_autoanalysis(timeout=60)
    assert fresh.execute_python(READ_NAME)["result"] == original_name
    assert fresh.recovery == "none"
    assert not source.with_name(source.name + ".i64").exists()


def test_manager_crash_requires_explicit_reopen_and_keeps_other_database(
    source, manager
):
    other = Path(shutil.copyfile(source, source.with_name("unaffected.elf")))
    dead = manager.open_database(str(source), set_current=True)["instance_id"]
    survivor = manager.open_database(str(other), set_current=False)["instance_id"]
    manager.ensure_autoanalysis(dead)
    manager.execute_python(RENAME.format(name="NEXUS_RECOVER_MANAGER"), dead)
    with pytest.raises(DatabaseCrashedError):
        manager.execute_python("import os; os._exit(74)", dead, flush_database=True)
    wait_until(lambda: dead not in manager._instances)
    with pytest.raises(DatabaseCrashedError):
        manager.execute_python("1", dead)
    assert manager.execute_python("6 * 7", survivor)["result"] == 42
    replacement = manager.open_database(str(source), set_current=True)["instance_id"]
    assert replacement != dead
    assert (
        manager.execute_python(READ_NAME, replacement)["result"]
        == "NEXUS_RECOVER_MANAGER"
    )
    with pytest.raises(DatabaseSelectionError):
        manager.execute_python("1", dead)


def test_manager_selection_aliases_and_shutdown_save_every_database(
    source, manager, open_handle
):
    second_source = Path(shutil.copyfile(source, source.with_name("second.elf")))
    first = manager.open_database(str(source), set_current=True)
    manager.ensure_autoanalysis(first["instance_id"])
    manager.execute_python(RENAME.format(name="NEXUS_FIRST"), None)
    second = manager.open_database(str(second_source), set_current=False)
    manager.ensure_autoanalysis(second["instance_id"])
    manager.execute_python(RENAME.format(name="NEXUS_SECOND"), second["instance_id"])
    assert manager.execute_python(READ_NAME, None)["result"] == "NEXUS_FIRST"
    instance = find_database_owner(source)
    assert instance is not None
    alias = manager.open_database(instance.idb_path, set_current=True)
    assert alias["instance_id"] == first["instance_id"]
    assert len(manager.list_databases()["instances"]) == 2
    manager.close_database(None)
    assert wait_database_released(instance, timeout=0), (
        "alias open retained a duplicate lease"
    )
    assert manager.execute_python(READ_NAME, None)["result"] == "NEXUS_SECOND"
    first_reopened = manager.open_database(str(source), set_current=False)
    assert first_reopened["instance_id"] != first["instance_id"]
    with pytest.raises(DatabaseSelectionError):
        manager.execute_python("1", first["instance_id"])
    manager.shutdown(timeout=30)
    manager.shutdown(timeout=30)
    with pytest.raises(DatabaseSelectionError, match="shutting down"):
        manager.open_database(str(source), set_current=True)
    for path, expected in [(source, "NEXUS_FIRST"), (second_source, "NEXUS_SECOND")]:
        assert probe_database_state(path)["state"] == "packed"
        assert find_database_owner(path) is None
        assert open_handle(path).execute_python(READ_NAME)["result"] == expected


def test_shutdown_waits_for_in_flight_real_idalib_open(
    source: Path, manager: DatabaseManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shutdown must include a real worker whose open has not been installed yet."""
    handle_opened = threading.Event()
    allow_open_to_finish = threading.Event()
    shutdown_finished = threading.Event()
    worker_instances: list[Any] = []
    open_errors: list[BaseException] = []
    shutdown_errors: list[BaseException] = []
    real_open = DatabaseHandle.open

    def blocked_open(
        cls: type[DatabaseHandle],
        path: str,
        *,
        options=None,
        on_disconnect=None,
    ) -> DatabaseHandle:
        del cls
        handle = real_open(path, options=options, on_disconnect=on_disconnect)
        worker_instances.append(handle.instance)
        handle_opened.set()
        if not allow_open_to_finish.wait(10):
            handle.close(wait_for_database=True, timeout=30)
            raise TimeoutError("test did not release the in-flight open")
        return handle

    monkeypatch.setattr(DatabaseHandle, "open", classmethod(blocked_open))

    def open_database() -> None:
        try:
            manager.open_database(str(source), set_current=True)
        except BaseException as error:  # noqa: BLE001 -- asserted by the test
            open_errors.append(error)

    def shutdown() -> None:
        try:
            manager.shutdown(timeout=30)
        except BaseException as error:  # noqa: BLE001 -- asserted by the test
            shutdown_errors.append(error)
        finally:
            shutdown_finished.set()

    open_thread = threading.Thread(target=open_database, name="e2e-open")
    shutdown_thread = threading.Thread(target=shutdown, name="e2e-shutdown")
    open_thread.start()
    try:
        assert handle_opened.wait(120), "real idalib worker did not open"
        shutdown_thread.start()
        returned_before_open_finished = shutdown_finished.wait(0.5)
    finally:
        allow_open_to_finish.set()
        open_thread.join(120)
        if shutdown_thread.ident is not None:
            shutdown_thread.join(120)

    assert not returned_before_open_finished
    assert not open_thread.is_alive()
    assert not shutdown_thread.is_alive()
    assert open_errors == []
    assert shutdown_errors == []
    assert worker_instances
    assert wait_database_released(worker_instances[0], timeout=10)


# ---------------------------------------------------------------- hosts


def test_worker_runs_in_the_selected_host(source, open_handle, worker_backend):
    """idat puts the worker in IDA's own Python; idalib keeps this interpreter's."""
    handle = open_handle(source)
    assert handle.instance.backend == worker_backend
    listed = list_databases({"mine": handle.instance}, current="mine")["instances"]
    assert [item["backend"] for item in listed if item["instance_id"] == "mine"] == [
        worker_backend
    ]
    assert handle.execute_python(READ_NAME)["result"]


def test_paths_with_spaces_reach_ida_unharmed(tmp_path, open_handle):
    """Every host quotes for IDA differently; none may mangle a spaced path."""
    folder = tmp_path / "input with spaces"
    folder.mkdir()
    source = Path(shutil.copyfile(SAMPLE, folder / SAMPLE.name))
    output = tmp_path / "output dir" / "custom name.i64"
    output.parent.mkdir()
    handle = open_handle(source, output_database=str(output))
    assert Path(handle.instance.idb_path) == output.resolve()
    assert handle.execute_python(RENAME.format(name="spaced_name"))["result"] == (
        "spaced_name"
    )
    instance = handle.instance
    handle.close(wait_for_database=True, timeout=30)
    assert wait_database_released(instance, timeout=0)
    assert output.is_file()
    # The saved database reopens, again through the spaced paths.
    reopened = open_handle(source, output_database=str(output))
    assert reopened.execute_python(READ_NAME)["result"] == "spaced_name"


def test_missing_nexus_in_idas_python_fails_with_an_update_hint(
    source, tmp_path, monkeypatch, worker_backend, open_handle
):
    """No fallback: a plugin whose ida-nexus is missing or too old is reported."""
    if worker_backend != "idat":
        pytest.skip("only the idat host runs inside IDA's Python")

    # The client and embedded interpreters may have different minor versions.
    # Query the running IDA rather than making a venv with pytest's Python.
    handle = open_handle(source)
    embedded = handle.execute_python(
        "import os, sys; "
        "{'base_prefix': sys.base_prefix, 'version': list(sys.version_info[:2]), "
        "'windows': os.name == 'nt'}"
    )["result"]
    handle.close(wait_for_database=True, timeout=30)
    base = Path(embedded["base_prefix"])
    major, minor = embedded["version"]
    interpreter = (
        base / "python.exe"
        if embedded["windows"]
        else base / "bin" / f"python{major}.{minor}"
    )
    # IDA follows this documented binding; the matching venv has no ida-nexus.
    empty = tmp_path / "empty-venv"
    subprocess.run(
        [str(interpreter), "-m", "venv", "--without-pip", "--copies", str(empty)],
        # idalib mutates native PYTHONHOME without updating os.environ. Do not
        # leak that hidden client-interpreter home into the different Python.
        env=dict(os.environ),
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    python = next(empty.glob("Scripts/python.exe"), None) or empty / "bin" / "python"
    monkeypatch.setenv("IDAPYTHON_VENV_EXECUTABLE", str(python))
    with pytest.raises(WorkerStartError) as error:
        DatabaseHandle.open(
            str(source), options=DatabaseOpenOptions(startup_timeout=60)
        )
    message = str(error.value)
    assert "missing or too old in IDA's Python" in message
    assert "No module named 'ida_nexus'" in message
    assert "IDAPYTHON_VENV_EXECUTABLE" in message
    assert "hcli plugin upgrade" in message
    assert probe_database_state(source)["state"] != "in_use"


def test_early_python_failure_reports_stderr_and_log_path(
    source, tmp_path, worker_backend
):
    if worker_backend != "idalib":
        pytest.skip("native IDA deliberately removes PYTHONHOME")
    environment = {**os.environ, "PYTHONHOME": str(tmp_path / "missing-python-home")}
    before = source.read_bytes()
    with pytest.raises(WorkerStartError) as error:
        DatabaseHandle.open(
            str(source),
            options=DatabaseOpenOptions(worker_env=environment, startup_timeout=20),
        )
    message = str(error.value)
    assert "Fatal Python error" in message
    assert "encodings" in message
    assert "Worker stdout/stderr:" in message
    assert ".console.log" in message
    assert source.read_bytes() == before
    assert list(tmp_path.glob(source.name + "*")) == [source]


# ---------------------------------------------------------------- GUI


@pytest.mark.gui_e2e
def test_gui_open_starts_ida_and_other_clients_attach(source, worker_backend):
    """gui=True starts the IDA GUI, which the installed plugin registers.

    The window stays open for the user: it is unmanaged, so closing the leases
    leaves it running and the test shuts it down through IDA itself.
    """
    options = DatabaseOpenOptions(gui=True, startup_timeout=120)
    if worker_backend == "idalib":
        with pytest.raises(DatabaseOpenError, match="IDA_NEXUS_IDALIB_ONLY"):
            DatabaseHandle.open(str(source), options=options)
        return

    handle = DatabaseHandle.open(str(source), options=options)
    instance = handle.instance
    try:
        assert instance.backend == "gui"
        assert instance.managed is False
        assert handle.execute_python("import ida_kernwin; ida_kernwin.is_idaq()")[
            "result"
        ]
        # The bootstrap turns batch mode off again once IDA has run it, but the
        # runtime switches batch mode on around every remote execution, so that
        # cannot be observed from here; the bootstrap is covered by its own run.
        assert handle.execute_python(RENAME.format(name="from_gui"))["result"] == (
            "from_gui"
        )
        # Ordinary opens reuse the GUI instead of starting a worker.
        other = DatabaseHandle.open(str(source))
        try:
            assert other.instance.record_id == instance.record_id
            assert other.execute_python(READ_NAME)["result"] == "from_gui"
        finally:
            other.close()
        handle.close()
        assert not wait_database_released(instance, timeout=1), "GUI must stay open"
        attached = DatabaseHandle.open(str(source))
        try:
            # Queue shutdown outside Nexus's timer callback. Batch mode must be
            # enabled inside the queued request, after remote execution restores it.
            attached.execute_python(
                "import idc, ida_pro, ida_kernwin\n"
                "def close_gui():\n"
                "    idc.batch(1)\n"
                "    ida_pro.qexit(0)\n"
                "    return False\n"
                "ida_kernwin.execute_ui_requests((close_gui,))\n"
                "None"
            )
        except NexusConnectionError:
            # The queued exit may close HTTP before this request's reply arrives.
            # Native close and persisted contents below are the success criteria.
            pass
        finally:
            attached.close()
        assert wait_database_released(instance, timeout=60)
    finally:
        if not wait_database_released(instance, timeout=0):
            os.kill(instance.pid, 9)
            wait_database_released(instance, timeout=30)
    assert probe_database_state(source)["state"] == "packed"
    reopened = DatabaseHandle.open(str(source))
    try:
        assert reopened.execute_python(READ_NAME)["result"] == "from_gui"
    finally:
        reopened.close(wait_for_database=True, timeout=30)


def test_save_as_refreshes_registration_and_blocks_pre_save_as_path(
    source, open_handle
):
    from ida_nexus._registry import canonical_path

    old_idb = Path(f"{source}.i64")
    old_id0 = Path(f"{source}.id0")
    new_idb = source.with_name("renamed.i64")

    handle = open_handle(source)
    assert handle.instance.id0_path == canonical_path(old_id0)

    handle.execute_python(
        "import ida_loader\n"
        f"new_path = {str(new_idb)!r}\n"
        "ida_loader.set_path(ida_loader.PATH_TYPE_IDB, new_path)\n"
        "assert ida_loader.save_database(new_path, 0)\n"
        "True\n"
    )

    deadline = time.monotonic() + 5.0
    while (
        handle.instance.idb_path != canonical_path(new_idb)
        and time.monotonic() < deadline
    ):
        time.sleep(0.02)
    assert handle.instance.idb_path == canonical_path(new_idb)
    assert handle.instance.id0_path == canonical_path(old_id0)

    # Opening the new Save As path attaches to the same worker instead of spawning a second one.
    peer = open_handle(new_idb)
    assert peer.instance.record_id == handle.instance.record_id

    # Opening the pre-Save-As .i64 must fail with DatabaseBusyError while .id0 is still held.
    with pytest.raises(DatabaseBusyError) as busy:
        DatabaseHandle.open(str(old_idb), options=DatabaseOpenOptions(spawn=False))
    assert canonical_path(new_idb) in str(busy.value)
    assert canonical_path(old_id0) in str(busy.value)


def test_reference_export_and_live_registration(source, open_handle, worker_backend):
    from ida_nexus import _reference_cache as cache

    if worker_backend == "idat":
        snapshot = cache.refresh_reference(force=True)
        assert snapshot.version
        assert snapshot.entries.items
        assert "ida_domain.names.Names.get_at" in cache.default_reference(
            "Names.get_at"
        )
    else:
        with pytest.raises(WorkerStartError, match="IDA_NEXUS_IDALIB_ONLY"):
            cache.refresh_reference(force=True)
        assert "ida_domain.names.Names.get_at" in cache.default_reference(
            "Names.get_at"
        )

    handle = open_handle(source)
    handle.execute_python(
        "from ida_nexus import register_reference\n"
        "register_reference('e2e.plugin', 'use e2e_helper()', keywords='e2erefprobe')\n"
    )
    live = handle.reference("e2erefprobe")
    assert "e2e.plugin" in live and "use e2e_helper()" in live
    handle.execute_python(
        "from ida_nexus import unregister_reference\n"
        "unregister_reference('e2e.plugin')\n"
    )
    assert "use e2e_helper()" not in handle.reference("e2erefprobe")
