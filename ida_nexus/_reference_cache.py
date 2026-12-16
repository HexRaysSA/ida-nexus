"""The no-database reference is a snapshot from *empty* IDA, never a live IDB."""

import hashlib
import json
import logging
import os
import subprocess
import tempfile
import time
from functools import lru_cache
from pathlib import Path

from ._launch import ida_environment, script_switch
from ._registry import FileLock, ensure_private_directory
from .errors import WorkerStartError
from .paths import (
    _idausr_dirs,
    find_ida_executable,
    get_state_dir,
    idalib_only,
    nexus_plugin_installed,
)
from .reference import (
    _GuideIndex,
    _local_reference,
    _Reference,
    _ReferenceIndex,
    _search,
)

_SNAPSHOT_VERSION = 3  # Bump for document format changes, not scoring changes.
_MAX_AGE = 24 * 60 * 60
_LOG_TAIL_LIMIT = 16 * 1024
_BOOTSTRAP = Path(__file__).resolve().with_name("_bootstrap") / "ida_nexus_reference.py"


def _cache_path(idat: Path) -> Path:
    # Only use information available before launching IDA.
    identity = [
        str(idat.resolve()),
        idat.stat().st_mtime_ns,
        *map(str, _idausr_dirs()),
        os.environ.get("IDAPYTHON_VENV_EXECUTABLE", ""),
    ]
    key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:16]
    return get_state_dir() / "reference" / f"v{_SNAPSHOT_VERSION}-{key}.json"


def _read(path: Path) -> _Reference:
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict) or "version" not in data:
        raise ValueError("Invalid reference snapshot")
    version = data["version"]  # null when the exporting plugin disabled ida-domain
    if version is not None and (not isinstance(version, str) or not version):
        raise ValueError("Invalid ida-domain version")

    def section(key: str, *extra_fields: str) -> list[dict[str, str]]:
        items = data.get(key)
        fields = ("name", "content", *extra_fields)
        if not isinstance(items, list) or not all(
            isinstance(item, dict) and all(isinstance(item.get(k), str) for k in fields)
            for item in items
        ):
            raise ValueError(f"Invalid reference {key}")
        return items

    entries = section("entries", "doc")
    examples = section("examples", "doc", "path")
    if version is None and (entries or examples):
        raise ValueError("Unexpected ida-domain documents")
    return _Reference(
        version,
        _ReferenceIndex.build(entries, section("packages", "doc", "keywords")),
        _GuideIndex(examples),
        _GuideIndex(section("documents", "keywords")),
    )


@lru_cache(maxsize=1)
def _cached(path: Path, ino: int, mtime_ns: int, size: int) -> _Reference:
    # A CLI refresh must also invalidate the index held by a long-running MCP.
    return _read(path)


def _fresh(path: Path) -> _Reference | None:
    try:
        st = path.stat()
        if 0 <= time.time_ns() - st.st_mtime_ns < _MAX_AGE * 1_000_000_000:
            return _cached(path, st.st_ino, st.st_mtime_ns, st.st_size)
    except (OSError, ValueError):
        pass  # Missing or corrupt snapshots can be regenerated.
    return None


def _log_tail(path: Path, limit: int = _LOG_TAIL_LIMIT) -> str:
    try:
        with path.open("rb") as file:
            file.seek(0, os.SEEK_END)
            size = file.tell()
            file.seek(max(0, size - limit))
            return file.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _console_tail(output: bytes | str | None, limit: int = _LOG_TAIL_LIMIT) -> str:
    if not output:
        return ""
    if isinstance(output, bytes):
        return output[-limit:].decode("utf-8", errors="replace").strip()
    return output[-limit:].strip()


def _export_diagnostics(log_path: Path, console: bytes | str | None) -> str:
    sections = []
    if log_tail := _log_tail(log_path):
        sections.append(f"idat log:\n{log_tail}")
    if console_tail := _console_tail(console):
        sections.append(f"idat stdout/stderr:\n{console_tail}")
    return "\n\n".join(sections)


def _export(idat: Path, path: Path) -> _Reference:
    with tempfile.TemporaryDirectory(
        dir=path.parent, ignore_cleanup_errors=True
    ) as tmp:
        output = Path(tmp) / "reference.json"
        log_path = Path(tmp) / "idat.log"
        command = [
            str(idat),
            "-A",
            "-t",
            "-a",
            f"-L{log_path}",
            script_switch(_BOOTSTRAP, [str(output)]),
        ]
        console_output: bytes | str | None = None
        try:
            completed = subprocess.run(
                command,
                cwd=tmp,
                env={**ida_environment(os.environ), "TVHEADLESS": "1"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                check=True,
                timeout=120,
            )
            console_output = getattr(completed, "stdout", None)
            index = _read(output)
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            if isinstance(
                exc, (subprocess.CalledProcessError, subprocess.TimeoutExpired)
            ):
                console_output = exc.stdout
            diagnostics = _export_diagnostics(log_path, console_output)
            message = (
                "Could not export the IDA reference. Check that ida-nexus is "
                f"up to date in IDA's Python: {exc}"
            )
            if diagnostics:
                message += f"\n\n{diagnostics}"
            raise WorkerStartError(message) from exc
        if os.name != "nt":
            output.chmod(0o600)
        os.replace(output, path)
        _cached.cache_clear()
        return index


def refresh_reference(*, force: bool = True) -> _Reference:
    if idalib_only():
        raise WorkerStartError("idat is disabled by IDA_NEXUS_IDALIB_ONLY")
    if not nexus_plugin_installed():
        raise WorkerStartError("the ida-nexus plugin is not installed for IDA")
    idat = find_ida_executable("idat")
    if idat is None:
        raise WorkerStartError("idat was not found")
    path = _cache_path(idat).absolute()
    if not force and (index := _fresh(path)) is not None:
        return index
    ensure_private_directory(path.parent)
    with FileLock(path.with_suffix(".lock")):
        if not force and (index := _fresh(path)) is not None:
            return index
        # Older IDAPython environments may not support export yet. Avoid
        # launching idat on every query, including from separate CLI processes.
        failed = path.with_suffix(".failed")
        if not force:
            try:
                failed_mtime = failed.stat().st_mtime
            except OSError:
                failed_mtime = None
            if failed_mtime is not None and 0 <= time.time() - failed_mtime < 60:
                raise WorkerStartError("Recent reference export failed")
        try:
            index = _export(idat, path)
        except WorkerStartError:
            failed.touch(mode=0o600)
            if os.name != "nt":
                failed.chmod(0o600)
            raise
        failed.unlink(missing_ok=True)
        return index


def default_reference(query: str) -> str:
    if not query.strip():
        raise ValueError("reference query must not be empty")
    try:
        index = refresh_reference(force=False)
    except (OSError, WorkerStartError) as exc:
        logging.getLogger(__name__).debug("Using local ida-domain reference: %s", exc)
        # The adapter interpreter's plugins are not installed IDA plugins.
        index = _local_reference(plugins=False)
    return _search(query.strip(), index)
