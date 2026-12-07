from __future__ import annotations

import argparse
import json
import os
import sys
from typing import TYPE_CHECKING

from ida_nexus import DatabaseHandle, NexusError, RemoteError

if TYPE_CHECKING:
    from ida_nexus import PythonExecutionResult, RemoteExecutor


def _emit_remote_error(error: RemoteError) -> bool:
    if stdout := error.details.get("stdout"):
        sys.stdout.write(stdout)
        sys.stdout.flush()

    if stderr := error.details.get("stderr"):
        sys.stderr.write(stderr)
        sys.stderr.flush()

    if "exit_code" in error.details:
        raise SystemExit(error.details["exit_code"])

    if traceback := error.details.get("traceback"):
        print(traceback, file=sys.stderr)
    else:
        print(f"{type(error).__name__}: {error}", file=sys.stderr, flush=True)
    return False


def _emit_result(result: PythonExecutionResult, json_mode: bool) -> bool:
    if stdout := result["stdout"]:
        stream = sys.stderr if json_mode else sys.stdout
        stream.write(stdout)
        stream.flush()

    if stderr := result["stderr"]:
        sys.stderr.write(stderr)
        sys.stderr.flush()

    obj = result["result"]
    if json_mode:
        print(json.dumps(obj))
    elif obj is not None:
        print(repr(obj))
    return True


def exec(
    handle: RemoteExecutor,
    code: str,
    filename: str,
    json_mode: bool,
    *,
    operation_label: str,
    flush_database: bool = False,
    persist_globals: bool = True,
) -> bool:
    try:
        result = handle.execute_python(
            code,
            operation_label=operation_label,
            persist_globals=persist_globals,
            filename=filename,
            flush_database=flush_database,
        )
    except RemoteError as e:
        return _emit_remote_error(e)
    except NexusError as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return False

    return _emit_result(result, json_mode)


def repl(handle: RemoteExecutor, *, flush_database: bool = False) -> None:
    import codeop

    try:
        import readline  # noqa: F401  -- enables line editing in input()
    except ImportError:
        pass

    compiler, buf = codeop.CommandCompiler(), []
    interactive = sys.stdin.isatty()
    operation_label = "REPL: interactive" if interactive else "REPL: stdin"
    while True:
        try:
            prompt = ("... " if buf else ">>> ") if interactive else ""
            buf.append(input(prompt))
        except (EOFError, KeyboardInterrupt):
            if interactive:
                print()
            return
        try:
            if compiler("\n".join(buf), "<repl>", "single") is None:
                continue  # incomplete block
        except SyntaxError as e:
            print(f"{type(e).__name__}: {e}", file=sys.stderr)
            buf.clear()
            continue
        code, buf = "\n".join(buf), []
        if code:
            exec(
                handle,
                code,
                "<stdin>",
                json_mode=False,
                operation_label=operation_label,
                flush_database=flush_database,
            )


def _script_operation_label(filename: str) -> str:
    prefix = "REPL: script "
    available = 1024 - len(prefix)
    if len(filename) > available:
        filename = f"…{filename[-(available - 1) :]}"
    return f"{prefix}{filename}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ida-nexus python",
        description="Execute Python script or command in the context of an IDA database.",
    )
    parser.add_argument(
        "path",
        help="Path to the IDB/executable to run script against.",
    )
    parser.add_argument(
        "script",
        help="Path to the Python script to run.",
        nargs="?",
    )
    parser.add_argument(
        "-c",
        metavar="cmd",
        help="Python command or snippet to execute in the database context.",
    )
    parser.add_argument(
        "--json", action="store_true", help="Output only JSON to stdout."
    )
    parser.add_argument(
        "--flush-database",
        action="store_true",
        help="flush unpacked IDB buffers before and after each Python execution",
    )
    args = parser.parse_args(argv)

    with DatabaseHandle.open(args.path) as handle:
        if args.c:
            code = args.c
            filename = "<string>"
            operation_label = "REPL: command"
        elif args.script:
            filename = os.path.abspath(args.script)
            with open(filename, "r") as f:
                code = f.read()
            operation_label = _script_operation_label(filename)
        else:
            repl(handle, flush_database=args.flush_database)
            return 0

        if not exec(
            handle,
            code,
            filename,
            args.json,
            operation_label=operation_label,
            flush_database=args.flush_database,
            persist_globals=False,
        ):
            return 1
    return 0


if __name__ == "__main__":
    main()
