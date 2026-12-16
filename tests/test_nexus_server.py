import gzip
import json
import socket
import subprocess
import sys
import textwrap
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest

from ida_nexus._http import POST_BODY_LIMIT
from ida_nexus._registry import (
    InstanceIdentity,
    InstanceRegistration,
    load_registry_entry,
)
from ida_nexus._runtime import AnalysisState, IdbChangeState
from ida_nexus._server import NexusHTTPServer


class RecordingBackend:
    def __init__(self, analysis: AnalysisState) -> None:
        self.analysis = analysis
        self.idb_change_state = IdbChangeState()
        self.calls: list[tuple[object, ...]] = []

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
    ):
        self.calls.append(
            (
                "execute_python",
                code,
                timeout,
                lease_id,
                operation_id,
                operation_label,
                persist_globals,
                flush_database,
            )
        )
        if code == "return-bytes":
            return {"bytes": b"not-json"}
        return {"code": code}

    def cancel_active(self) -> None:
        pass

    def release_session(self, lease_id: str) -> None:
        del lease_id

    def advance_autoanalysis(self):
        self.calls.append(("advance",))
        self.analysis.mark_complete()
        return self.analysis.snapshot()

    def wait_autoanalysis(self, timeout: float | None):
        self.calls.append(("wait", timeout))
        self.analysis.mark_complete()
        return self.analysis.snapshot()

    def save_database(self):
        self.calls.append(("save",))
        return {"saved": True, "idb_path": "/tmp/test.i64"}

    def enable_idb_change_hook(self) -> None:
        self.calls.append(("enable_idb_change_hook",))

    def disable_idb_change_hook(self) -> None:
        self.calls.append(("disable_idb_change_hook",))

    def subscribe_idb_changes(self):
        return self.idb_change_state.subscribe()

    def wait_idb_change(self, subscriber, timeout: float):
        return self.idb_change_state.wait(subscriber, timeout)

    def record_idb_event(
        self,
        operation_id: str | None = None,
        operation_label: str | None = None,
        origin_id: str | None = None,
    ) -> None:
        """Test-only stand-in for an IDB_Hooks callback firing."""
        self.idb_change_state.record(
            {"event_name": operation_id or "changed", "timestamp": 1},
            operation_id,
            operation_label,
            origin_id,
        )


def request(
    server: NexusHTTPServer,
    method: str,
    path: str,
    payload: object | None = None,
    *,
    token: str | None = None,
    headers: dict[str, str] | None = None,
):
    body = None if payload is None else json.dumps(payload).encode()
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    request_headers = {
        "Authorization": f"Bearer {token or server.token}",
        **(headers or {}),
    }
    connection.request(method, path, body=body, headers=request_headers)
    response = connection.getresponse()
    data = response.read()
    result = response.status, json.loads(data), dict(response.getheaders())
    connection.close()
    return result


def raw_request(server: NexusHTTPServer, data: bytes):
    connection = socket.create_connection(("127.0.0.1", server.port), timeout=3)
    try:
        connection.sendall(data)
        response = b""
        while b"\r\n\r\n" not in response:
            response += connection.recv(4096)
        head, body = response.split(b"\r\n\r\n", 1)
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        while len(body) < length:
            body += connection.recv(4096)
        return int(head.split(b" ", 2)[1]), body[:length]
    finally:
        connection.close()


@pytest.mark.skipif(
    not hasattr(socket, "SO_NOSIGPIPE") and not hasattr(socket, "MSG_NOSIGNAL"),
    reason="requires socket-level SIGPIPE suppression",
)
@pytest.mark.parametrize("mode", ["response", "error", "continue", "stream"])
def test_http_disconnect_preserves_native_host(mode: str) -> None:
    # Only the child restores SIG_DFL: doing so in pytest would endanger the
    # runner and would not model Python embedded in a native application.
    script = textwrap.dedent(
        r"""
        import signal
        import socket
        import sys
        import threading
        from http.client import HTTPConnection
        from ida_nexus._http import HTTPResponse, LocalHTTPServer, RequestHandler

        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        mode = sys.argv[1]
        entered = threading.Event()
        resume = threading.Event()
        finished = threading.Event()

        def wait_for_disconnect():
            entered.set()
            assert resume.wait(5)

        class Handler(RequestHandler):
            def send_error(self, code, message=None, explain=None):
                if mode == "error":
                    wait_for_disconnect()
                super().send_error(code, message, explain)

            def handle_expect_100(self):
                if mode == "continue":
                    wait_for_disconnect()
                return super().handle_expect_100()

            def finish(self):
                try:
                    super().finish()
                finally:
                    finished.set()

        def stream(file):
            wait_for_disconnect()
            file.write(b"event: health\ndata: {}\n\n")
            file.flush()

        def application(method, path, query, body):
            if path == "/disconnect":
                if mode == "stream":
                    return HTTPResponse(
                        200, content_type="text/event-stream", stream=stream
                    )
                wait_for_disconnect()
                return HTTPResponse(200, b"disconnected")
            return HTTPResponse(200, b"alive")

        server = LocalHTTPServer("test-token", application)
        server.RequestHandlerClass = Handler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = socket.create_connection(("127.0.0.1", server.port), timeout=5)
            host = "invalid" if mode == "error" else f"127.0.0.1:{server.port}"
            expect = "Expect: 100-continue\r\n" if mode == "continue" else ""
            client.sendall(
                (
                    f"GET /disconnect HTTP/1.1\r\nHost: {host}\r\n"
                    f"Authorization: Bearer test-token\r\n{expect}\r\n"
                ).encode()
            )
            assert entered.wait(5)
            with server._worker_condition:
                active = tuple(server._active_connections)
            assert len(active) == 1
            # FIN arrival alone races TCP's first successful write. Shutting
            # down the server write half guarantees EPIPE, and also models
            # LocalHTTPServer.server_close interrupting a live SSE lease.
            active[0].shutdown(socket.SHUT_WR)
            client.close()
            resume.set()
            assert finished.wait(5)

            connection = HTTPConnection("127.0.0.1", server.port, timeout=5)
            connection.request(
                "GET", "/ok",
                headers={"Authorization": "Bearer test-token", "Connection": "close"},
            )
            response = connection.getresponse()
            assert response.status == 200
            assert response.read() == b"alive"
            connection.close()
            assert signal.getsignal(signal.SIGPIPE) == signal.SIG_DFL
        finally:
            resume.set()
            server.shutdown()
            server.server_close()
            thread.join(5)
        assert not thread.is_alive()
        print("survived disconnect and normal request")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script, mode],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert result.stdout.strip() == "survived disconnect and normal request"


def make_server(tmp_path: Path, *, gui: bool = False):
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    identity = InstanceIdentity(
        idb_path="/tmp/test.i64",
        exe_path="/tmp/test.exe",
        backend="gui" if gui else "idalib",
    )
    server = NexusHTTPServer(
        backend,
        identity,
        analysis,
        tmp_path,
        token="test-token",
        heartbeat_interval=0.05,
    )
    server.start()
    return server, backend


def hold_lease_watchdog(monkeypatch):
    entered = threading.Event()

    def held_watchdog(server):
        entered.set()
        server._stream_stop.wait(5.0)

    monkeypatch.setattr(NexusHTTPServer, "_watch_leases", held_watchdog)
    return entered


def start_paused_during_publication(monkeypatch, server: NexusHTTPServer):
    original_publish = InstanceRegistration.publish
    publishing = threading.Event()
    resume = threading.Event()
    errors = []

    def paused_publish(registration, port: int):
        publishing.set()
        assert resume.wait(2.0)
        return original_publish(registration, port)

    def start_server():
        try:
            server.start()
        except (AssertionError, RuntimeError) as exc:
            errors.append(exc)

    monkeypatch.setattr(InstanceRegistration, "publish", paused_publish)
    thread = threading.Thread(target=start_server, daemon=True)
    thread.start()
    assert publishing.wait(2.0)
    return resume, thread, errors


def finish_paused_start(resume, thread, errors):
    resume.set()
    thread.join(timeout=2.0)
    assert not thread.is_alive()
    assert errors == []


def make_managed_server(tmp_path: Path, **kwargs):
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib", managed=True),
        analysis,
        tmp_path,
        heartbeat_interval=0.02,
        **kwargs,
    )
    return server, backend


def test_managed_startup_grace_starts_after_publication(tmp_path: Path, monkeypatch):
    original_publish = InstanceRegistration.publish
    watchdog_entered = hold_lease_watchdog(monkeypatch)

    def delayed_publish(registration, port: int):
        time.sleep(0.5)
        return original_publish(registration, port)

    monkeypatch.setattr(InstanceRegistration, "publish", delayed_publish)
    server, _ = make_managed_server(tmp_path, lease_grace=0.2)
    try:
        server.start()
        assert watchdog_entered.wait(1.0)
        assert server._shutdown_at is not None
        assert server._shutdown_at > time.monotonic()
    finally:
        server.stop()
        server.release_registration()


def test_early_active_lease_keeps_startup_grace_disarmed(tmp_path: Path, monkeypatch):
    server, _ = make_managed_server(tmp_path, lease_grace=0.2)
    resume, thread, errors = start_paused_during_publication(monkeypatch, server)
    try:
        assert server._lease_opened("early", keepalive=0) is not None
        finish_paused_start(resume, thread, errors)
        assert server._shutdown_at is None
        assert server._active_leases == 1
    finally:
        resume.set()
        thread.join(timeout=2.0)
        server._lease_closed("early")
        server.stop()
        server.release_registration()


def test_early_zero_keepalive_release_preserves_immediate_shutdown(
    tmp_path: Path, monkeypatch
):
    watchdog_entered = hold_lease_watchdog(monkeypatch)
    server, _ = make_managed_server(tmp_path, lease_grace=0.2)
    resume, thread, errors = start_paused_during_publication(monkeypatch, server)
    try:
        assert server._lease_opened("early", keepalive=0) is not None
        released, shutdown_pending = server._detach_lease("early")
        assert (released, shutdown_pending) == (True, True)
        server._finish_lease_close("early")
        finish_paused_start(resume, thread, errors)
        assert watchdog_entered.wait(1.0)
        assert server._shutdown_requested
        assert server._shutdown_at is not None
        assert server._shutdown_at <= time.monotonic()
    finally:
        resume.set()
        thread.join(timeout=2.0)
        server.stop()
        server.release_registration()


def test_early_keepalive_release_preserves_client_deadline(tmp_path: Path, monkeypatch):
    watchdog_entered = hold_lease_watchdog(monkeypatch)
    server, _ = make_managed_server(tmp_path, lease_grace=0.2)
    resume, thread, errors = start_paused_during_publication(monkeypatch, server)
    try:
        assert server._lease_opened("early", keepalive=60) is not None
        released, shutdown_pending = server._detach_lease("early")
        assert (released, shutdown_pending) == (True, False)
        server._finish_lease_close("early")
        finish_paused_start(resume, thread, errors)
        assert watchdog_entered.wait(1.0)
        assert server._shutdown_at is not None
        assert server._shutdown_at - time.monotonic() > 30
    finally:
        resume.set()
        thread.join(timeout=2.0)
        server.stop()
        server.release_registration()


def test_unleased_managed_worker_still_exits_after_startup_grace(tmp_path: Path):
    stopped = threading.Event()
    server, _ = make_managed_server(
        tmp_path,
        lease_grace=0.05,
        on_shutdown=stopped.set,
    )
    try:
        server.start()
        assert stopped.wait(1.0)
    finally:
        server.stop()
        server.release_registration()


def test_server_starts_autoanalysis_once_after_publication(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        server.start_autoanalysis()
        server.start_autoanalysis()
        assert backend.analysis.complete.wait(1.0)
        analysis_thread = server._analysis_thread
        assert analysis_thread is not None
        analysis_thread.join(timeout=1.0)
        assert backend.calls.count(("advance",)) == 1
        assert ("wait", None) not in backend.calls
    finally:
        server.stop()
        server.release_registration()


def test_background_autoanalysis_prioritizes_operations_without_reserving_ids(
    tmp_path: Path,
):
    class SlicedBackend(RecordingBackend):
        def __init__(self, analysis: AnalysisState) -> None:
            super().__init__(analysis)
            self.first_slice = threading.Event()
            self.release_first_slice = threading.Event()
            self.slice_count = 0

        def advance_autoanalysis(self):
            self.slice_count += 1
            self.calls.append(("advance", self.slice_count))
            if self.slice_count == 1:
                self.first_slice.set()
                assert self.release_first_slice.wait(1.0)
            else:
                self.analysis.mark_complete()
            return self.analysis.snapshot()

    analysis = AnalysisState()
    backend = SlicedBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib"),
        analysis,
        tmp_path,
        token="test-token",
    )
    server.start()
    result: list[tuple[int, object, object]] = []
    try:
        server.start_autoanalysis()
        assert backend.first_slice.wait(1.0)

        def execute_during_analysis() -> None:
            result.append(
                request(
                    server,
                    "POST",
                    "/execute_python",
                    {
                        "code": "during",
                        "operation_id": "__ida_nexus_startup_autoanalysis__",
                    },
                )
            )

        execution = threading.Thread(target=execute_during_analysis, daemon=True)
        execution.start()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            with server._activity:
                if (
                    None,
                    "__ida_nexus_startup_autoanalysis__",
                ) in server._pending_operations:
                    break
            time.sleep(0.001)
        else:  # pragma: no cover
            raise AssertionError("execution did not queue behind analysis slice")

        backend.release_first_slice.set()
        execution.join(timeout=1.0)
        assert not execution.is_alive()
        assert analysis.complete.wait(1.0)
        assert result[0][0] == 200
        assert backend.calls[:3] == [
            ("advance", 1),
            (
                "execute_python",
                "during",
                None,
                None,
                "__ida_nexus_startup_autoanalysis__",
                None,
                False,
                False,
            ),
            ("advance", 2),
        ]
    finally:
        server.stop()
        server.release_registration()


def test_explicit_wait_takes_over_from_sliced_autoanalysis(tmp_path: Path):
    class TakeoverBackend(RecordingBackend):
        def __init__(self, analysis: AnalysisState) -> None:
            super().__init__(analysis)
            self.slice_started = threading.Event()
            self.release_slice = threading.Event()

        def advance_autoanalysis(self):
            self.calls.append(("advance",))
            self.slice_started.set()
            assert self.release_slice.wait(1.0)
            return self.analysis.snapshot()

    analysis = AnalysisState()
    backend = TakeoverBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib"),
        analysis,
        tmp_path,
        token="test-token",
    )
    server.start()
    result: list[tuple[int, object, object]] = []
    try:
        server.start_autoanalysis()
        assert backend.slice_started.wait(1.0)

        waiter = threading.Thread(
            target=lambda: result.append(
                request(
                    server,
                    "POST",
                    "/wait_autoanalysis",
                    {"operation_id": "mcp-wait"},
                )
            ),
            daemon=True,
        )
        waiter.start()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            with server._activity:
                if (None, "mcp-wait") in server._pending_operations:
                    break
            time.sleep(0.001)
        else:  # pragma: no cover
            raise AssertionError("explicit wait did not queue behind analysis slice")

        backend.release_slice.set()
        waiter.join(timeout=1.0)
        assert not waiter.is_alive()
        assert result[0][0] == 200
        analysis_thread = server._analysis_thread
        assert analysis_thread is not None
        analysis_thread.join(timeout=1.0)
        assert not analysis_thread.is_alive()
        assert backend.calls == [("advance",), ("wait", None)]
    finally:
        server.stop()
        server.release_registration()


def test_stop_prevents_waiting_autoanalysis_slice_from_starting(tmp_path: Path):
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib"),
        analysis,
        tmp_path,
        token="test-token",
    )
    server.start()
    foreground_started = threading.Event()
    release_foreground = threading.Event()

    def hold_backend() -> None:
        foreground_started.set()
        assert release_foreground.wait(1.0)

    foreground = threading.Thread(
        target=lambda: server._run_operation(None, hold_backend, "foreground"),
        daemon=True,
    )
    stopper = threading.Thread(target=server.stop, daemon=True)
    try:
        foreground.start()
        assert foreground_started.wait(1.0)
        server.start_autoanalysis()
        analysis_thread = server._analysis_thread
        assert analysis_thread is not None
        assert analysis_thread.is_alive()

        stopper.start()
        assert server._stream_stop.wait(1.0)
        release_foreground.set()
        foreground.join(timeout=1.0)
        stopper.join(timeout=1.0)

        assert not foreground.is_alive()
        assert not stopper.is_alive()
        assert not analysis_thread.is_alive()
        assert ("advance",) not in backend.calls
    finally:
        release_foreground.set()
        if foreground.ident is not None:
            foreground.join(timeout=1.0)
        if stopper.ident is not None:
            stopper.join(timeout=1.0)
        server.stop()
        server.release_registration()


def test_autoanalysis_requires_published_server(tmp_path: Path):
    analysis = AnalysisState()
    server = NexusHTTPServer(
        RecordingBackend(analysis),
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib"),
        analysis,
        tmp_path,
    )

    try:
        server.start_autoanalysis()
    except RuntimeError as exc:
        assert "must be started" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("analysis started before server publication")


def test_http_handler_workers_are_prewarmed_and_stopped(tmp_path: Path):
    server, _ = make_server(tmp_path)
    httpd = server._httpd
    assert httpd is not None
    try:
        with httpd._worker_condition:
            assert httpd._idle_worker_count >= 4
        for _ in range(10):
            assert request(server, "GET", "/health")[0] == 200
    finally:
        server.stop()
        server.release_registration()
    with httpd._worker_condition:
        assert httpd._worker_count == 0


def test_server_stop_closes_idle_keep_alive_connection(tmp_path: Path):
    server, _ = make_server(tmp_path)
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/health",
            headers={"Authorization": f"Bearer {server.token}"},
        )
        response = connection.getresponse()
        assert response.status == 200
        response.read()
        sock = connection.sock
        assert sock is not None

        server.stop()
        sock.settimeout(1)
        assert sock.recv(1) == b""
    finally:
        connection.close()
        server.stop()
        server.release_registration()


def test_server_rejects_nonfinite_lifecycle_intervals(tmp_path: Path):
    analysis = AnalysisState()
    identity = InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib")
    parameter_sets: tuple[tuple[str, float, float], ...] = (
        ("lease_grace", float("nan"), 1.0),
        ("lease_grace", float("inf"), 1.0),
        ("heartbeat_interval", 1.0, float("nan")),
        ("heartbeat_interval", 1.0, float("inf")),
    )
    for name, lease_grace, heartbeat_interval in parameter_sets:
        try:
            NexusHTTPServer(
                RecordingBackend(analysis),
                identity,
                analysis,
                tmp_path,
                lease_grace=lease_grace,
                heartbeat_interval=heartbeat_interval,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid {name}")


def test_health_registry_and_authentication(tmp_path: Path):
    server, _ = make_server(tmp_path)
    try:
        status, payload, headers = request(server, "GET", "/health")
        assert status == 200
        assert server.entry is not None
        assert payload == {"status": "ok", **server.entry.health_identity()}
        assert headers["Server"].strip().split("/")[0] == "ida-nexus"

        entry = load_registry_entry(tmp_path / f"{server.entry.record_id}.json")
        assert entry.backend == "idalib"
        assert entry._token == "test-token"

        status, body = raw_request(
            server,
            (
                f"GET /health HTTP/1.0\r\nAuthorization: Bearer {server.token}\r\n\r\n"
            ).encode(),
        )
        assert status == 200
        assert json.loads(body) == {"status": "ok", **server.entry.health_identity()}

        status, _ = raw_request(
            server,
            (
                f"GET /health HTTP/1.1\r\nAuthorization: Bearer {server.token}\r\n\r\n"
            ).encode(),
        )
        assert status == 403

        status, payload, _ = request(server, "GET", "/health", token="wrong")
        assert status == 401
        assert payload == {"status": "unauthorized"}
    finally:
        server.stop()
        server.release_registration()


def test_reference_contract(tmp_path: Path):
    from ida_nexus import reference, register_reference, unregister_reference

    server, _ = make_server(tmp_path)
    try:
        route = "/reference"
        query = {"query": "  nexustopic  "}
        assert request(server, "POST", route, query, token="wrong")[0] == 401
        for invalid in ({}, {"query": None}, {"query": " "}, {"query": 42}):
            status, body, _ = request(server, "POST", route, invalid)
            assert status == 400 and body["error"]["code"] == "invalid_query"
        status, body, _ = request(
            server, "POST", route, {**query, "lease_id": "released"}
        )
        assert status == 409 and body["error"]["code"] == "lease_released"
        register_reference("probe.guide", "Example – 使用例", keywords="nexustopic")
        status, body, _ = request(server, "POST", route, query)
        assert status == 200 and body == {"ok": True, "result": reference("nexustopic")}
        assert "Example – 使用例" in body["result"]
        unregister_reference("probe.guide")
        status, body, _ = request(server, "POST", route, query)
        assert status == 200 and "No matching" in body["result"]
        assert request(server, "GET", "/poll_autoanalysis")[1]["complete"] is False
    finally:
        unregister_reference("probe.guide")
        server.stop()
        server.release_registration()


def test_execute_wait_and_save_routes(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {
                "code": "lambda: 1",
                "timeout": 2.5,
                "operation_id": "request-1",
                "operation_label": "IDA Nexus TUI: Duncan",
                "flush_database": True,
            },
        )
        assert status == 200
        assert payload == {"ok": True, "result": {"code": "lambda: 1"}}

        status, payload, _ = request(server, "GET", "/poll_autoanalysis")
        assert payload == {"status": "running", "complete": False}

        status, payload, _ = request(
            server,
            "POST",
            "/wait_autoanalysis",
            {"timeout": 4},
        )
        assert status == 200
        assert payload == {"status": "complete", "complete": True}

        status, payload, _ = request(server, "POST", "/save_database", {})
        assert status == 200
        assert payload["result"]["saved"] is True
        assert backend.calls == [
            (
                "execute_python",
                "lambda: 1",
                2.5,
                None,
                "request-1",
                "IDA Nexus TUI: Duncan",
                False,
                True,
            ),
            ("wait", 4.0),
            ("save",),
        ]
    finally:
        server.stop()
        server.release_registration()


def test_execute_rejects_non_json_result(tmp_path: Path):
    server, _ = make_server(tmp_path)
    try:
        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {"code": "return-bytes"},
        )
        assert status == 500
        assert payload["error"]["code"] == "invalid_result"
        assert "must be valid JSON" in payload["error"]["message"]
    finally:
        server.stop()
        server.release_registration()


def test_execute_rejects_invalid_timeouts(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        for timeout in (0, -1, float("nan"), float("inf"), "1", True):
            status, payload, _ = request(
                server,
                "POST",
                "/execute_python",
                {"code": "lambda: 1", "timeout": timeout},
            )
            assert status == 400
            assert payload["error"]["code"] == "invalid_timeout"
        assert backend.calls == []
    finally:
        server.stop()
        server.release_registration()


def test_execute_rejects_non_boolean_flush_database(tmp_path: Path) -> None:
    server, backend = make_server(tmp_path)
    try:
        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {"code": "lambda: 1", "flush_database": "yes"},
        )
        assert status == 400
        assert payload["error"]["code"] == "invalid_flush_database"
        assert backend.calls == []
    finally:
        server.stop()
        server.release_registration()


def test_execute_rejects_invalid_operation_labels(tmp_path: Path) -> None:
    server, backend = make_server(tmp_path)
    try:
        status, _, _ = request(
            server,
            "POST",
            "/execute_python",
            {"code": "lambda: 1", "operation_label": "x" * 1024},
        )
        assert status == 200
        backend.calls.clear()

        for operation_label in ("", "  ", "x" * 1025, 1, True):
            status, payload, _ = request(
                server,
                "POST",
                "/execute_python",
                {"code": "lambda: 1", "operation_label": operation_label},
            )
            assert status == 400
            assert payload["error"]["code"] == "invalid_operation_label"
        assert backend.calls == []
    finally:
        server.stop()
        server.release_registration()


def test_persistent_globals_require_boolean_and_active_lease(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {"code": "value = 1", "persist_globals": "yes"},
        )
        assert status == 400
        assert payload["error"]["code"] == "invalid_persist_globals"

        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {"code": "value = 1", "persist_globals": True},
        )
        assert status == 400
        assert payload["error"]["code"] == "invalid_lease"
        assert backend.calls == []
    finally:
        server.stop()
        server.release_registration()


def test_compressed_request_body(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        body = gzip.compress(json.dumps({"code": "lambda: 7"}).encode())
        connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
        connection.request(
            "POST",
            "/execute_python",
            body=body,
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Encoding": "gzip",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        response.read()
        connection.close()
        assert backend.calls == [
            ("execute_python", "lambda: 7", None, None, None, None, False, False)
        ]
    finally:
        server.stop()
        server.release_registration()


def test_chunked_framing_browser_gate_and_size_limit(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        body = json.dumps({"code": "lambda: 9"}).encode()
        chunks = (
            b"".join(
                f"{len(part):X}\r\n".encode() + part + b"\r\n"
                for part in (body[:7], body[7:])
            )
            + b"0\r\n\r\n"
        )
        prefix = (
            f"POST /execute_python HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{server.port}\r\n"
            f"Authorization: Bearer {server.token}\r\n"
        ).encode()
        status, response_body = raw_request(
            server,
            prefix + b"Transfer-Encoding: chunked\r\n\r\n" + chunks,
        )
        assert status == 200
        assert json.loads(response_body)["result"] == {"code": "lambda: 9"}
        assert backend.calls == [
            ("execute_python", "lambda: 9", None, None, None, None, False, False)
        ]

        malformed_trailer = f"{len(body):X}\r\n".encode() + body + b"\r\n0\r\n \r\n\r\n"
        status, _ = raw_request(
            server,
            prefix + b"Transfer-Encoding: chunked\r\n\r\n" + malformed_trailer,
        )
        assert status == 400

        status, _ = raw_request(
            server,
            prefix + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        assert status == 400

        status, _ = raw_request(
            server,
            prefix + f"Content-Length: +{len(body)}\r\n\r\n".encode() + body,
        )
        assert status == 400

        status, _ = raw_request(
            server,
            prefix
            + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n"
            + b"Expect: 100-continue\r\n\r\n",
        )
        assert status == 400

        status, _ = raw_request(
            server,
            prefix
            + f"Content-Length: {POST_BODY_LIMIT + 1}\r\n".encode()
            + b"Expect: 100-continue\r\n\r\n",
        )
        assert status == 413

        status, _, _ = request(
            server,
            "GET",
            "/health",
            headers={"Origin": "http://127.0.0.1"},
        )
        assert status == 403
        status, _ = raw_request(
            server,
            (
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                f"Authorization: Bearer {server.token}\r\nContent-Length: 1\r\n\r\nx"
            ).encode(),
        )
        assert status == 400

        bomb = gzip.compress(b"0" * (POST_BODY_LIMIT + 1))
        connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
        connection.request(
            "POST",
            "/execute_python",
            body=bomb,
            headers={
                "Authorization": f"Bearer {server.token}",
                "Content-Encoding": "gzip",
            },
        )
        response = connection.getresponse()
        assert response.status == 413
        response.read()
        connection.close()
    finally:
        server.stop()
        server.release_registration()


def test_close_database_route_is_not_exposed(tmp_path: Path):
    server, backend = make_server(tmp_path)
    try:
        status, payload, _ = request(server, "POST", "/close_database", {})
        assert status == 404
        assert payload == {"ok": False, "error": "Not Found"}
        assert backend.calls == []
        assert request(server, "GET", "/health")[0] == 200
    finally:
        server.stop()
        server.release_registration()


def test_sse_health_holds_and_releases_a_client_lease(tmp_path: Path):
    server, _ = make_server(tmp_path)
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/health?sse=1",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/event-stream"
        assert response.readline() == b"event: health\n"
        deadline = time.monotonic() + 1
        while server._active_leases != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server._active_leases == 1
        response.close()
        connection.close()
        deadline = time.monotonic() + 2
        while server._active_leases and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server._active_leases == 0
    finally:
        connection.close()
        server.stop()
        server.release_registration()


def test_managed_lease_expires_after_its_idle_timeout(tmp_path: Path):
    stopped = threading.Event()
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity(
            "/tmp/test.i64",
            "/tmp/test.exe",
            "idalib",
            managed=True,
        ),
        analysis,
        tmp_path,
        lease_grace=30,
        heartbeat_interval=0.02,
        on_shutdown=stopped.set,
    )
    server.start()
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/health?sse=1&lease_id=timed&idle_timeout=0.1",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.readline() == b"event: health\n"
        while response.readline() != b"event: lease_expired\n":
            pass
        payload = response.readline()
        assert json.loads(payload.removeprefix(b"data: ")) == {
            "reason": "idle_timeout",
            "idle_timeout": 0.1,
        }
        assert stopped.wait(1)
    finally:
        connection.close()
        server.stop()
        server.release_registration()


def test_active_request_suspends_lease_idle_expiration(tmp_path: Path):
    analysis = AnalysisState()
    server = NexusHTTPServer(
        RecordingBackend(analysis),
        InstanceIdentity(
            "/tmp/test.i64",
            "/tmp/test.exe",
            "idalib",
            managed=True,
        ),
        analysis,
        tmp_path,
        lease_grace=30,
        heartbeat_interval=0.02,
    )
    server.start()
    try:
        lease = server._lease_opened("timed", 0, idle_timeout=0.05)
        assert lease is not None
        server._request_started("timed")
        time.sleep(0.1)
        assert not lease.expiring
        server._request_finished("timed")
        deadline = time.monotonic() + 1
        while not lease.expiring and time.monotonic() < deadline:
            time.sleep(0.01)
        assert lease.expiring
        server._lease_closed("timed")
    finally:
        server.stop()
        server.release_registration()


def test_indefinite_lease_keeps_worker_after_timed_lease_expires(
    tmp_path: Path,
):
    stopped = threading.Event()
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity(
            "/tmp/test.i64",
            "/tmp/test.exe",
            "idalib",
            managed=True,
        ),
        analysis,
        tmp_path,
        lease_grace=30,
        heartbeat_interval=0.02,
        on_shutdown=stopped.set,
    )
    server.start()
    timed = HTTPConnection("127.0.0.1", server.port, timeout=3)
    indefinite = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        timed.request(
            "GET",
            "/health?sse=1&lease_id=timed&idle_timeout=0.1",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        timed_response = timed.getresponse()
        assert timed_response.status == 200
        assert timed_response.readline() == b"event: health\n"

        indefinite.request(
            "GET",
            "/health?sse=1&lease_id=indefinite",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        indefinite_response = indefinite.getresponse()
        assert indefinite_response.status == 200
        assert indefinite_response.readline() == b"event: health\n"

        while timed_response.readline() != b"event: lease_expired\n":
            pass
        deadline = time.monotonic() + 1
        while server._active_leases != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server._active_leases == 1
        assert not stopped.is_set()
        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {"lease_id": "indefinite", "code": "1"},
        )
        assert status == 200
        assert payload["result"] == {"code": "1"}

        indefinite_response.close()
        indefinite.close()
        assert stopped.wait(1)
    finally:
        timed.close()
        indefinite.close()
        server.stop()
        server.release_registration()


def test_sse_idb_events_defers_hook_until_analysis_finishes(tmp_path: Path):
    server, backend = make_server(tmp_path)
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/idb_events",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/event-stream"
        assert response.readline() == b": keepalive\n"
        assert ("enable_idb_change_hook",) not in backend.calls

        backend.analysis.mark_complete()
        enable_call = ("enable_idb_change_hook",)
        deadline = time.monotonic() + 1
        while enable_call not in backend.calls and time.monotonic() < deadline:
            time.sleep(0.01)
        assert backend.calls.count(("enable_idb_change_hook",)) == 1

        response.close()
        connection.close()
        deadline = time.monotonic() + 2
        while server._idb_event_subscribers and time.monotonic() < deadline:
            time.sleep(0.01)
        assert server._idb_event_subscribers == 0
        assert backend.calls.count(("disable_idb_change_hook",)) == 1
    finally:
        connection.close()
        server.stop()
        server.release_registration()


def test_sse_idb_events_reports_structured_events(tmp_path: Path):
    server, backend = make_server(tmp_path)
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/idb_events",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        backend.analysis.mark_complete()

        enable_call = ("enable_idb_change_hook",)
        deadline = time.monotonic() + 1
        while enable_call not in backend.calls and time.monotonic() < deadline:
            time.sleep(0.01)
        backend.record_idb_event("first", "first label")
        # A heartbeat may interleave before the notification lands.
        line = response.readline()
        while not line.startswith(b"event:"):
            line = response.readline()
        assert line == b"event: idb_changed\n"
        data_line = response.readline()
        assert data_line.startswith(b"data: ")
        payload = json.loads(data_line[len(b"data: ") :])
        assert payload == {
            "event_name": "first",
            "timestamp": 1,
            "revision": 1,
            "operation_id": "first",
            "operation_label": "first label",
            "origin_id": None,
        }
    finally:
        connection.close()
        server.stop()
        server.release_registration()


def test_execute_state_is_scoped_to_and_released_with_lease(tmp_path: Path):
    class SessionBackend(RecordingBackend):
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
        ):
            self.calls.append(
                (
                    "execute",
                    lease_id,
                    operation_id,
                    operation_label,
                    code,
                    timeout,
                    persist_globals,
                    flush_database,
                )
            )
            return {"lease_id": lease_id}

        def release_session(self, lease_id: str) -> None:
            self.calls.append(("release_session", lease_id))

    analysis = AnalysisState()
    backend = SessionBackend(analysis)
    identity = InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib")
    server = NexusHTTPServer(
        backend,
        identity,
        analysis,
        tmp_path,
        token="test-token",
        heartbeat_interval=0.05,
    )
    server.start()
    lease = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        lease.request(
            "GET",
            "/health?sse=1&lease_id=scoped",
            headers={
                "Accept": "text/event-stream",
                "Authorization": "Bearer test-token",
            },
        )
        response = lease.getresponse()
        assert response.status == 200
        assert response.readline() == b"event: health\n"

        status, payload, _ = request(
            server,
            "POST",
            "/execute_python",
            {
                "lease_id": "scoped",
                "code": "result = 1",
                "persist_globals": True,
            },
        )
        assert status == 200
        assert payload["result"] == {"lease_id": "scoped"}
        release_status, release_payload, _ = request(
            server,
            "POST",
            "/release_lease",
            {"lease_id": "scoped"},
        )
        assert release_status == 200
        assert release_payload["result"] == {
            "released": True,
            "shutdown_pending": False,
        }
        deadline = time.monotonic() + 1
        while ("release_session", "scoped") not in backend.calls:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert backend.calls == [
            ("execute", "scoped", None, None, "result = 1", None, True, False),
            ("release_session", "scoped"),
        ]
    finally:
        lease.close()
        server.stop()
        server.release_registration()


def test_disconnected_sse_skips_startup_grace(tmp_path: Path):
    stopped = threading.Event()
    analysis = AnalysisState()
    backend = RecordingBackend(analysis)
    server = NexusHTTPServer(
        backend,
        InstanceIdentity("/tmp/test.i64", "/tmp/test.exe", "idalib", managed=True),
        analysis,
        tmp_path,
        lease_grace=30,
        heartbeat_interval=0.02,
        on_shutdown=stopped.set,
    )
    server.start()
    connection = HTTPConnection("127.0.0.1", server.port, timeout=3)
    try:
        connection.request(
            "GET",
            "/health?sse=1&lease_id=abandoned&keepalive=0",
            headers={
                "Authorization": f"Bearer {server.token}",
                "Accept": "text/event-stream",
            },
        )
        response = connection.getresponse()
        assert response.status == 200
        assert response.readline() == b"event: health\n"
        response.close()
        connection.close()
        assert stopped.wait(1)
    finally:
        connection.close()
        server.stop()
        server.release_registration()
