# ida-nexus architecture

ida-nexus uses discoverable, shared IDA instances. Each GUI database or
idalib worker exposes the same authenticated loopback HTTP service. MCP servers
attach through client leases rather than owning or terminating IDA processes
directly.

The main data path is:

```text
MCP / TUI / application adapter -> DatabaseManager -> DatabaseHandle
                                                       │
                                      private registry <┤
                                                       ├─ SSE lease
                                                       └─ HTTP RPC
                                                              │
                                             GUI plugin or idalib worker
                                                              │
                                                   IDARuntime -> IDA
```

The filesystem registry provides discovery and process liveness; the SSE
connection expresses one client's interest in an already-running database.

## Components

| Component | Responsibility |
|---|---|
| `ida_nexus/plugin.py` | Idempotent, process-wide GUI plugin lifecycle. The first plugin entry point to call `init(owner=...)` owns lifecycle log attribution; all entry points share one service and call `term()` during IDA shutdown. |
| `ida_nexus_plugin.py` | Standalone `plugin_t` entry point that delegates explicitly to `ida_nexus.plugin`. Other plugins can define their own `plugin_t` metadata and use the same lifecycle. |
| `ida_nexus/_session.py` | One served database inside any IDA process: attaches to the database IDA has open, runs the runtime and HTTP service, and detaches again. Shared by the GUI plugin, the `idat` bootstrap, and the idalib worker. |
| `ida_nexus/_launch.py` | Turns open options into IDA command-line switches, chooses the host executable (`idalib` worker, `idat`, or `ida`), and builds the commands and environment for each. |
| `ida_nexus/_bootstrap/` | The `-S` script `idat` and `ida` run: it imports ida-nexus from IDA's Python, serves the database in `idat`, and hands the GUI window back to the user. |
| `ida_nexus/cli/worker.py` | The idalib host: opens an executable or IDB through `idapro.open_database` with the switches it is given after `--`, serves it, and closes/saves it when its lifecycle ends. Resolver-spawned workers are managed; directly launched workers are unmanaged unless `--managed` is passed. |
| `ida_nexus/_http.py` | Loopback HTTP/1.1 listener, bearer/host/browser checks, bounded framing and decompression, and streamed responses. |
| `ida_nexus/_server.py` | Nexus routes, instance publication, SSE lease/request accounting, and managed idle shutdown. |
| `ida_nexus/_registry.py` | Canonical identity, cross-platform file locks, atomic records, health classification, and stale-record cleanup. |
| `ida_nexus/_resolver.py` | GUI discovery, expected-IDB resolution, serialized spawning of the chosen host, and startup diagnostics. |
| `ida_nexus/handle.py` | Public `DatabaseHandle`, exact instance attachment, SSE lease and IDB-event streams, reusable HTTP RPC, execution, analysis polling/waiting, saving, and exclusive worker shutdown. |
| `ida_nexus/manager.py` | Protocol-agnostic database attachment, local selection and discovery, lease cleanup, and lifecycle events. |
| `ida_nexus/_runtime.py` | Serializes IDA operations onto IDA's main thread and provides the Nexus Python runtime. |
| `ida_nexus/reference.py` | Extracts Python API entries from ASTs and ranks them alongside examples and registered guides. |
| `ida_nexus/_reference_packages.py` | Resolves installed `ida_nexus.reference` entry points and statically maps definitions to public names. |
| `ida_nexus/_reference_cache.py` | Builds the default document snapshot with `idat -t` and the one-shot `_bootstrap/ida_nexus_reference.py` script. |
| `ida_nexus/paths.py` | Resolves the shared state root, the IDA installation (`IDADIR` or `ida-config.json`), its `ida`/`idat` executables, and whether a plugin depending on ida-nexus is installed. |
| `ida_nexus/cli/` | Implements the single `ida-nexus` entry point plus reference, execution, benchmark, and internal worker command adapters. |

## State layout

```text
<state-dir>/
  instances/<record-id>.json       published instance metadata
  instances/<record-id>.lock       held for the instance lifetime
  spawn/<idb-key>.lock             serializes worker creation
  reference/v3-<key>.json          default API, packages, examples and startup plugin documents
  reference/v3-<key>.lock          serializes default reference refreshes
  reference/v3-<key>.failed        suppresses automatic retries for 60s after export failure
  logs/<suffix>.log                worker output (idalib stdout/stderr, or IDA's -L log)
  logs/<suffix>.console.log        child stdout/stderr from process creation onward
  sessions/                         adapter-owned semantic sessions (IDA MCP)
```

`<state-dir>` is `IDA_NEXUS_STATE_DIR` when that variable is set. Otherwise
it is `<IDAUSR>/nexus`, where `<IDAUSR>` is the first directory in the
`IDAUSR` environment variable. When `IDAUSR` is unset, IDA's platform default
is used (`~/.idapro` on Unix-like systems or `%APPDATA%/Hex-Rays/IDA Pro` on
Windows).

`record-id` is `<pid>-<six random hex digits>`. The random suffix prevents a
stale Windows lock filename from colliding with a new process after PID reuse
and also correlates a Windows console launcher with its Python child.

The registry record contains the backend (`gui` or `idalib`), PID, endpoint,
authentication token, protocol version, canonical executable and IDB paths,
IDB key, managed flag, and start time. Nexus registry and log directories are
private to the user; records and worker logs are created with private
permissions. Adapters are responsible for permissions on their own files under
the shared state root.

Only the empty-database export populates the reference cache, and only when the
IDA plugin is installed and `IDA_NEXUS_IDALIB_ONLY` is not set. Its key covers
the `idat` executable path and modification time, the IDA user directories, and
`IDAPYTHON_VENV_EXECUTABLE`. A snapshot lasts 24 hours or until
`ida-nexus reference --refresh` replaces it atomically. Live queries always go
to one instance; its documents are never merged with the snapshot or persisted
by the reference service.

## Database identity

Real paths stored in records preserve their filesystem spelling. Matching and
spawn serialization use a separate comparison identity:

```python
sha256(identity_key(path).encode("utf-8")).hexdigest()[:16]
```

`identity_key()` expands, absolutizes, and resolves the path. Windows then uses
platform case normalization, while macOS case-folds the value so clients on the
usual case-insensitive volumes agree on one identity. Other platforms preserve
case.

Given an executable, the expected database path is `<executable>.i64`. Given a
path ending in `.i64`, that path is already the database identity.

The executable path remains independently useful: a GUI may have saved its IDB
somewhere unusual. Resolution therefore checks a GUI whose input executable
matches before falling back to the expected IDB path.

## Registration and liveness

Registration order is an invariant:

1. Create and exclusively lock `instances/<record-id>.lock`.
2. Bind and start the HTTP service on `127.0.0.1:0`.
3. Atomically publish `instances/<record-id>.json`.

The fixed grace period protects only the interval between publication and the
first lease. Afterward, a managed worker begins idle shutdown immediately when
its final lease disappears, unless that lease requested a bounded keepalive.
A managed-worker lease may also opt into its own idle timeout. Its deadline is
suspended while lease-owned requests are active and reset after they finish;
expiration releases only that lease, so an indefinite or active peer lease
continues to retain the shared worker.
The watchdog marks the service as draining, closes lease streams and the
listener, and asks the idalib main loop to stop. The registry record and its
lifetime lock remain together while the worker saves/closes the IDB, so a
scanner classifies the stopped owner as `BLOCKED` rather than spawning over it.
The idalib host withdraws its record only after closing the IDB. The `idat`
host keeps its lifetime lock through process exit: packing the database does
not release IDA's native unpacked-file lock. Discovery reaps the dead record
after the OS releases ownership. All database hooks detach before native close.
GUI plugin teardown defers registration release to the UI queue. Normal plugin
unloads release it when dispatch resumes; process exit retains it through native
database close. A synchronous plugin reload releases the previous registration
before publishing its replacement.

The JSON file is discovery metadata; the kernel lock is the liveness authority.
Conceptually, a scanner classifies a parseable record as:

- `READY`: lifetime lock is held, the protocol version is supported, and the
  authenticated health identity matches.
- `BLOCKED`: lifetime lock is held but the protocol version is unsupported,
  health is unavailable, or health does not match the published record.
- `DEAD`: lifetime lock is acquirable; the scanner reaps it instead of returning it.

Only `DEAD` records may be removed. Version mismatches, timeouts,
authentication mismatches, and malformed health responses never justify
spawning over a lock-held instance. A malformed registry record is likewise
removed only when its corresponding lock is acquirable.

A hard-killed process leaves files behind, but the kernel releases its lock.
Any scanner may then reap the JSON and lock files idempotently. Acquirable
orphan instance locks are swept opportunistically. Spawn lock files remain on
disk permanently to avoid split-inode locking races.

## Resolution and worker spawning

`DatabaseHandle.open(path)` performs the following:

1. Canonicalize the requested executable or IDB and scan the registry before
   requiring the path to exist. This permits attachment to an unsaved GUI IDB.
2. For an executable request, find a GUI instance matching its input path.
3. Otherwise find the unique owner of the expected IDB.
4. Return a `READY` owner or report a lock-held `BLOCKED` owner.
5. Acquire `spawn/<idb-key>.lock` and repeat the scan.
6. If still absent, validate the source path and start the host chosen by
   `select_backend`: `idat` when the ida-nexus (or ida-mcp) plugin is installed
   for IDA, the `ida-nexus worker` console script of this interpreter
   otherwise, or `ida` for `gui=True`. Headless hosts are hidden, detached
   managed workers; the GUI is unmanaged. `IDA_NEXUS_IDALIB_ONLY=1` forces the
   idalib worker and refuses the GUI. A missing executable or plugin is an
   error, never a silent fallback.
7. Wait for a record with the expected IDB key and launch identity. The random
   record suffix passed to the worker is authoritative, because on Windows the
   console launcher hands off to a Python child. The GUI plugin registers on
   its own, so there the IDA process we started is the identity.
8. By default, start initial autoanalysis asynchronously only after
   publication. idalib's native `run_auto_analysis=True` path blocks
   database opening, so Nexus opens with it deferred and advances bounded
   analysis slices from a server-owned thread. Each slice uses the normal IDA
   operation dispatcher and then releases it, allowing low-level clients to
   execute between slices. An adapter may still choose to wait on the
   completion barrier before model-authored execution.

Every host opens the database from the same IDA command-line switches, built
once by `_launch.ida_switches`. `idat` and `ida` take them on their command
line together with `-A`, `-L<log>` and the `-S` bootstrap; the idalib worker
receives them after `--` and passes them to `idapro.open_database` unchanged.
Public `DatabaseOpenOptions` exposes the import surface behind them: analysis
mode, image base, fresh/output database, compiler, first/second-pass
directives, FPP handling, entry point, JIT setting, kernel log, mouse/plugin/
processor options, database compression, debugger and resource settings,
loader/member selection, empty database, Windows directory, segmentation, and
debug flags. Nexus owns IDA's `-S` switch, so there is no startup-script option;
run startup Python through the handle. A byte image base must be 16-byte
aligned and becomes IDA's paragraph-based `-b` value.

The `idat` and `ida` hosts run in IDA's own Python, where hcli installs the
packages plugins depend on. Their environment drops the client's virtualenv
(`VIRTUAL_ENV` and venv directories on `PATH`), because IDAPython would adopt
it otherwise; `IDAPYTHON_VENV_EXECUTABLE`, IDA's documented binding, is left
alone. When IDA's Python cannot import ida-nexus (or, headless, ida-domain),
the bootstrap prints the traceback and an update hint and exits. There is
deliberately no idalib fallback: an installed plugin that cannot load is a
broken install the user should see and report. In `idat` the session saves the database itself before
releasing its registration and then lets IDA exit without writing again, so a
client that reopens the IDB immediately finds a complete packed base.

An explicit output database resolves by that IDB identity rather than attaching
to a GUI that merely has the same executable open. A fresh-database request
never reuses a live owner. Launch options cannot reconfigure a reused live
instance. When a worker reopens an existing IDB, Nexus
drops source-import options instead of passing invalid loader switches to IDA.
The worker-level `auto_analysis` policy is preserved because it controls whether
analysis starts asynchronously after publication rather than configuring the
loader. These controls belong to `DatabaseOpenOptions`, not compact adapter
surfaces.

The spawn lock is held until the child becomes ready or fails. Startup waiting
checks `Popen.poll()` without mistaking a successful Windows launcher handoff
for worker exit. When startup fails, the error includes the paths and bounded
tails of both the worker log and its console log, so import, licensing, and IDA
load failures are reported directly. The console log is kept separate from
IDA's `-L` file so the two writers never share a file offset, and it captures
failures from before Python initializes. If a
managed worker crosses its zero-lease shutdown boundary between resolution and
the SSE handshake, `DatabaseHandle.open()` resolves once more before failing.

IDA itself remains the final protection against an unregistered IDA process or
a race with an independently opened GUI.

## HTTP and IDA execution

Each per-database Nexus service is bound to loopback, requires the bearer
token from the private registry record, validates `Host`, and rejects
browser-originated requests. Request framing and content encoding are strict,
and both encoded and decompressed body sizes are bounded.

Native IDA does not necessarily ignore `SIGPIPE` as standalone CPython does.
Responses suppress it at the socket boundary (`SO_NOSIGPIPE` on macOS,
`MSG_NOSIGNAL` on platforms providing that flag), covering headers and streams
as well as bodies. A disconnected client raises a normal socket error rather
than terminating IDA and losing unsaved changes. Nexus leaves the host's
process-wide signal disposition unchanged.

Important routes are:

| Route | Purpose |
|---|---|
| `GET /health` | Authenticated record identity and liveness probe. |
| `GET /health?sse=1` | Persistent client lease with periodic heartbeat, optional post-release keepalive, and optional per-lease idle timeout. |
| `GET /idb_events` | Structured database-operation events after initial autoanalysis finishes. |
| `POST /release_lease` | Idempotently release one identified client lease. |
| `POST /reference` | Search this interpreter's current API and plugin documentation. |
| `POST /execute_python` | Execute Nexus Python against the open database. |
| `POST /cancel_operation` | Cooperatively cancel one lease-owned operation without releasing the database handle. |
| `POST /save_database` | Explicitly save a GUI or idalib database. |
| `POST /shutdown_database` | Shut down an exclusively leased managed idalib worker, saving or discarding changes. |
| `GET /poll_autoanalysis` | Observe initial IDA autoanalysis without enabling or advancing it. |
| `GET` or `POST /wait_autoanalysis` | Wait for autoanalysis; POST accepts a timeout. |

Closing an idle leased handle reuses its open HTTP/1.1 RPC connection (falling
back to a fresh control connection if the RPC socket is busy or stale) to
release only its identified lease, then closes its local connections. A separate low-level
shutdown route is available only for a managed idalib worker whose requesting
lease is exclusive; GUI and shared instances reject it. Ordinary RPCs carry
that lease identity so orphaned execution can be cancelled. The reusable
HTTP/1.1 RPC connection is replaced before the server's idle timeout. The listener uses the platform's maximum
backlog and a small prewarmed cache of reusable daemon handler threads; this
avoids paying Windows thread-start scheduling latency on every fresh loopback
connection while still growing for long-lived SSE leases. A failed operation
POST is never retried because its execution status may be ambiguous.

These guarantees apply to the per-database API. Adapters that expose Nexus
beyond loopback must provide their own transport security and authentication.

`IDARuntime` serializes operations and dispatches them through
`ida_kernwin.execute_sync`. Worker background autoanalysis uses bounded
`auto_make_step()` slices, releasing that serialization point between slices;
this mirrors the GUI's idle-driven analysis and preserves the low-level API's
ability to execute while initial analysis is still running. An explicit
`wait_autoanalysis()` remains a synchronous drain for adapters that need a
completion barrier, but also uses `auto_make_step()` rather than native
`auto_wait()`. It retains one operation generation and deadline for the entire
drain, checking cancellation cooperatively between steps so cleanup always
restores the analyzer flags. A false step result is not sufficient for completion:
finalization callbacks can queue more work. The drain continues until a step
returns false and `auto_is_ok()` confirms empty queues on the IDA thread.
Pending work is not cancellation; operation interrupts and IDA's native
cancellation flag are checked separately. Cancellation must still wait for the
current native step to return; unlike background slices, the explicit drain does
not release operation serialization between steps. The current ida-domain
`Database` is available globally as `db`, alongside the imported `ida_domain`
package. Ordinary
statements execute once, and a single or trailing expression becomes the
result. As an alternative, code without a trailing
expression may define `run(db)`, `execute(db)`, or `main(db)` for automatic
invocation. Native IDA cancellation and a targeted asynchronous CPython
exception interrupt both native work and pure-Python loops without installing a
per-line or per-opcode trace hook. Before compilation, Nexus gives every
submitted exception handler a higher-priority cancellation branch so bare
`except` and `except BaseException` clauses cannot consume that private
interrupt. Generation checks prevent a late timeout from poisoning the next
operation.

## Protocol contract and versioning

`PROTOCOL_VERSION` is currently `10`. It is an exact compatibility version for
the private discovery registry and per-database HTTP API. There is no downgrade
or highest-common-version negotiation: a scanner whose local version differs
from a lock-held record marks that owner `BLOCKED` before probing HTTP. This is
deliberate—starting a replacement could corrupt an IDB already owned by a peer
that the scanner does not understand.

The current protocol consists of the following interoperable contracts.

### Discovery contract

A published `instances/<record-id>.json` record has these fields:

| Fields | Contract |
|---|---|
| `record_id` | `<pid>-<six lowercase hex digits>` and equal to the filename stem. |
| `backend` | `gui`, `idalib`, or `idat`: which IDA process serves the database. Everything except `gui` is a headless worker. |
| `pid`, `port` | Positive process ID and loopback TCP port. |
| `token` | Bearer secret used by every per-database HTTP request. |
| `version` | Exact Nexus protocol version. |
| `idb_path`, `exe_path` | Case-preserving canonical paths; the executable path may be empty. |
| `id0_path` | Optional case-preserving canonical path of the active unpacked `.id0` file (`PATH_TYPE_ID0`). After `File > Save As`, `idb_path` updates to the new `.i64` while `id0_path` continues tracking the open `.id0` until IDA closes. |
| `idb_key` | The 16-hex-digit identity described in **Database identity**. |
| `managed` | Whether zero leases trigger worker shutdown. |
| `started_at` | Unix start timestamp. |

The matching lifetime lock, atomic publication order, IDB identity algorithm,
spawn-lock naming, and `READY`/`BLOCKED`/`DEAD` rules are part of this discovery
contract. Readers require all fields above and ignore unknown additive fields.

`GET /health` must return `status: "ok"` plus the record's `record_id`,
`backend`, `pid`, `version`, `idb_path`, `idb_key`, `exe_path`, `managed`,
`started_at`, and (when present) `id0_path`. The port and token are not echoed. A client
compares every known field but ignores unknown additive health fields. When a
session's database path changes (for example after GUI `File > Save As`), the
server atomically rewrites its registry record and emits an updated `health`
event on active SSE leases.

### Wire and lifecycle contract

All non-streaming request bodies are JSON objects. The operation contracts are:

| Route | Request and response contract |
|---|---|
| `GET /health` | Raw health identity object described above. |
| `GET /health?sse=1` | `text/event-stream`; accepts `lease_id`, bounded post-release `keepalive`, and optional positive `idle_timeout` query values. It emits one initial `health` event and heartbeat comments. A timed managed-idalib lease emits `lease_expired` with its timeout before disconnecting when possible. |
| `GET /idb_events` | `text/event-stream`; accepts subscribers immediately but installs its structured IDB hook only after initial autoanalysis completes. Each `idb_changed` payload is one event containing `event_name`, nanosecond Unix `timestamp`, monotonically increasing `revision`, event-specific fields, and nullable `origin_id`, `operation_id`, and `operation_label`. `origin_id` is an opaque, one-way-derived identity for the executing lease; it supports handle-local event recognition without disclosing the control-capable `lease_id`. The GUI plugin uses `IDA GUI` as the operation label outside `execute_python()` calls, covering direct UI actions and GUI-process background work. The hook is removed after the final subscriber disconnects. A subscriber that exceeds its bounded queue is disconnected rather than receiving an incomplete history. |
| `POST /release_lease` | `{lease_id}`; idempotently detaches that lease and returns `{"released":true,"shutdown_pending":bool}`. A true `shutdown_pending` commits final zero-keepalive managed shutdown so the client may wait for the lifetime lock to be released. |
| `POST /reference` | `{query, lease_id?}`; returns `{"ok":true,"result":"..."}`. The server counts the request as active but does not wait for autoanalysis or run an IDA operation. Older servers using protocol 10 may return HTTP 404; the client then asks the user to update ida-nexus in IDA's Python environment. |
| `POST /execute_python` | `{code, timeout?, lease_id?, operation_id?, operation_label?, persist_globals?, filename?}`; success is `{"ok":true,"result":{"result":...,"stdout":...,"stderr":...}}`. The optional operation label is opaque display text containing 1 to 1024 characters and at least one non-whitespace character. Persistence defaults to false and requires an active lease. Execution does not implicitly wait for autoanalysis. |
| `POST /cancel_operation` | `{lease_id, operation_id}`; success is `{"ok":true,"result":{"cancelled":bool}}`. Cancellation is lease-scoped and preserves the handle. |
| `POST /save_database` | `{lease_id?}`; success is `{"ok":true,"result":{"saved":true,"idb_path":...}}`. |
| `POST /shutdown_database` | `{lease_id, save}`; the active lease must be exclusive and own a managed idalib worker. Success is `{"ok":true,"result":{"shutting_down":true,"save":bool}}`, after which teardown uses `Database.close(save=save)`. |
| `GET /poll_autoanalysis` | Raw `{status, complete}` analysis object; accepts an optional `lease_id` query value so handle polling counts as lease activity. Observing it never enables or advances analysis. `status` is `running`, `complete`, or `disabled`. A persistently disabled GUI settles the barrier as `disabled` with `complete: true`; temporary GUI-action suspension does not. |
| `GET` or `POST /wait_autoanalysis` | The same raw analysis object; POST accepts optional `timeout`, `lease_id`, and `operation_id` fields. An omitted timeout waits without a deadline. A successful explicit wait drains current analysis and leaves both runtime and persistent analysis enabled, even after initial completion. Failed or cancelled waits restore the prior settings. |

Request-owned cancellation requires registry protocol version 3. Version 4 adds
opt-in lease-scoped persistent Python namespaces. Version 5 requires execution
results to be directly JSON-serializable and adds exclusive managed-worker
shutdown. Version 6 reports when explicit lease release commits final managed
shutdown. Version 7 distinguishes a persistently disabled GUI autoanalyzer from
temporary runtime suspension. Version 8 adds opt-in, server-enforced per-lease
idle expiration for managed idalib workers. These exact versions prevent a new client from
silently attaching to a GUI plugin or worker that cannot provide the lifecycle
and execution semantics on which it relies.

Operation failures use a non-2xx status and, once application dispatch has
begun, `{"ok":false,"error":{"code":...,"message":...}}`; additional error
details are optional. Authentication, framing, and unknown-route failures may
use simpler non-2xx JSON bodies, so clients must not assume a structured error
for every rejection. Lease release has only lease-scoped authority. Shutdown
requires an exclusive active lease on a managed worker and is unavailable for
GUI instances. Clients must not retry an operation POST whose execution outcome
is unknown.

The execution rules (`db`/`ida_domain`, trailing-expression results, optional
entry functions, strict JSON-compatible results, output capture, and serialized
IDA execution) and the SSE-driven managed shutdown semantics are
also protocol behavior because clients observe them. Execution uses a fresh
namespace by default. A stateless leased execution first discards any namespace
previously retained by that lease. When `persist_globals` is true, imports,
assignments, and definitions remain visible to later opted-in executions through
the same lease. Runtime-owned globals are refreshed, previous
`run`/`execute`/`main` functions are not invoked again implicitly, and `result`
remains a consumed per-call output slot rather than durable state. Results are
encoded with the standard C-backed JSON encoder after leaving IDA's main thread.
They must already be JSON-compatible; unsupported Python or IDA objects and
non-finite floats fail with `invalid_result` rather than being coerced into
lossy strings or containers.

The typed `remote_ida` and `RemoteModule` layer deliberately has a different
lifetime from `persist_globals`. It installs content-addressed modules in the
remote interpreter's `sys.modules`, following ordinary Python import semantics.
Every handle attached to the same IDA process therefore observes the same module
object, globals, caches, mutations, and cache eviction. A local per-handle
installation marker only suppresses redundant checks; it is not an ownership or
isolation boundary. Lease release does not unload these modules. A source change
selects a new module name, and normal interpreter teardown releases all versions.

### Reference compatibility

`register_reference(name: str, content: str, *, keywords: str = "") -> None`
replaces a document by its exact name in the calling interpreter. The name and
Markdown content must be nonblank. `unregister_reference(name: str) -> None`
is idempotent. Searches already in progress may finish with the previous set;
the next search sees a completed change. There are no provider callbacks.

`ida_nexus.reference` entry points name Python packages or modules, not
callables. Discovery runs once per IDA interpreter, including the empty-database
exporter. Nexus uses installed file records or resolves the top-level module
for editable installs. It never loads an entry point or imports its parents.
Only explicit imports within the selected source tree are resolved; wildcard
imports and dynamically computed exports are not evaluated. An invalid provider
is logged and skipped. Adapters only consume the exported documents.

`set_ida_domain_reference_enabled(enabled: bool) -> None` controls the built-in
API and examples together, defaulting to true per interpreter. The last call
wins. Disabled sources are absent from exports. Neither discovery nor this
switch changes the raw ida-domain entries used by exception hints.

`reference(query: str) -> str` is local. `DatabaseHandle.reference(query)`
queries one authenticated server. `DatabaseManager.reference(query, instance_id=None)`
selects that server or the default snapshot; `instance_id` is not a wire field.
`POST /reference` takes a nonblank string `query` and optional active `lease_id`.
A missing, blank or non-string query returns HTTP 400 `invalid_query`. No matches
is a successful text result, not an error. Clients should display the result,
not parse its headings. Scoring, order, formatting, output budgets, private
snapshot fields and package discovery are not part of this wire contract.

The ranker scores discovered symbols like built-in symbols but uses only
ida-domain to estimate term rarity and average field lengths. Installing
unrelated packages cannot change existing scores. Each guide is scored using its
name, optional keywords, leading Markdown heading and text. A direct symbol
lookup takes precedence over prose. The results share one relevance ordering
and output budget.

### When to bump the version

The protocol version is not the package or release version. Readers and writers
should preserve it for:

- implementation, performance, timeout, or heartbeat changes that retain the
  behavior above;
- new optional registry, health, request, response, or error-detail fields;
- new optional routes that old peers may safely reject;
- changes to adapter tools, worker CLI options, semantic traces, dashboard
  output, or agent integrations. Those are outside the private Nexus protocol.

Bump `PROTOCOL_VERSION` only when an existing peer could no longer interoperate
safely—for example, when removing or changing the type or meaning
of a required registry field; changing path identity, lock ownership, auth, or
lease semantics; or incompatibly changing an existing route's method, request,
response, error, execution, or save behavior. A feature that must be relied on
across mixed installations needs either an optional capability probe or a
protocol bump; it must not silently reinterpret an existing field.

## Shared leases and managed shutdown

Each `DatabaseHandle` owns one authenticated SSE lease connection in addition
to its on-demand RPC connection by default; short-lived stateless callers may
opt out with `lease=False` (requiring `spawn=False` on `DatabaseOpenOptions`)
to run unleased RPCs without opening an SSE socket or monitor thread. A leased handle is indefinite by default; a positive
`idle_timeout` opts only that handle into managed-worker idle expiration. GUI
and unmanaged-idalib handles ignore the option. `subscribe_idb_events()` opens an optional,
closeable SSE iterator whose revisions signal consumers to refresh cached IDB
data. Multiple handles, MCP servers, and agents may share the same instance.
Closing one handle closes only its own connections and event subscriptions.
Each handle exposes its opaque `event_origin_id`; `owns_event()` compares it to
an event's optional `origin_id`. The origin is derived from the private lease ID,
so it remains stable for the handle lifetime without revealing the identifier
used for cancellation, release, or persistent namespace ownership.

The server emits heartbeat comments so crashed clients are detected when the
next write fails. A fixed startup grace protects the race between worker
publication and its first lease. Established leases default to zero keepalive,
so their explicit release or detected disappearance starts shutdown without an
additional grace period. Low-level clients may request a bounded keepalive when
opening a lease to retain an idle worker for repeated short-lived invocations.
`keepalive` starts only after release; `idle_timeout` instead determines when an
otherwise-live managed-worker lease releases itself. Lease heartbeats, registry
probes, other clients, event streams, and background analysis do not reset that
deadline. A lease-owned request suspends expiration until it finishes and then
starts a fresh timeout period.

Each RPC carries its owning lease identity. An execution that explicitly opts
into persistence uses a lease-scoped global namespace, giving one handle
REPL-like imports, variables, and definitions without exposing them to other
handles or agents. Stateless execution remains the default and resets any
persistent state previously associated with its lease. Adapters may reserve
private names in the persistent namespace; `ida-domain-multiplex` uses one such
name for its process-bound proxy table. The
runtime clears the namespace on explicit release or SSE disconnection, breaking
function/global cycles so native objects are released promptly. Unleased
requests continue to use fresh execution globals. Releasing a lease cancels its
orphaned operation before session cleanup; cancellation is cooperative and the
worker waits only for safe unwinding, not successful completion. Once no leases
remain and the final lease's keepalive has expired, the worker stops serving,
returns to the idalib main thread, saves/closes the IDB, then withdraws its
registry record and exits.

The `ida-nexus python` adapter supplies an operation label for every execution:
`REPL: interactive`, `REPL: stdin`, `REPL: command`, or
`REPL: script <absolute path>`. Script labels retain the path suffix when the
1024-character protocol limit requires truncation.

A new lease before shutdown begins cancels pending shutdown. GUI instances are
unmanaged and ignore zero leases.

Worker lifetime follows the explicit SSE lease, not the incidental lifetime of
a reusable RPC socket or a fragile client-maintained process refcount. Client
crashes and `kill -9` are handled by socket and kernel-lock cleanup.

## Crash-safe database reopening

IDA holds the unpacked database's `.id0` open under an OS-level denial/exclusive
lock for the session lifetime. Nexus probes that lock before spawning over a
database not represented in the registry. While holding the probe lock, it
reads the B-tree `isTreeOpen` byte: a dirty unlocked `.id0` identifies crash
leftovers; a locked `.id0` identifies a live IDA even when that process has no
Nexus plugin. POSIX header probes are serialized within each client process so
concurrent RPC-failure and SSE-disconnect probes cannot mistake each other's
exclusive reader locks for a live owner. The OS lock attempt remains nonblocking;
an external owner's lock is never bypassed.

Recovery never reconnects an existing handle and never retries an ambiguous
Python POST. The failed handle reports `DatabaseCrashedError` when the dirty
state is observable. Consumers may call `probe_database_state()` and explicitly
open a replacement. An unpacked-only crash is opened without the destructive
`-c -o` import path, repaired by IDA, and immediately packed. When a packed base
also exists, unpacked components are durably copied to `<idb>.crash-*` before
IDA restores the packed base. Indeterminate file states and live foreign owners
fail closed.

Failed startup extraction is discarded while the resolver still holds the spawn
lock, but only if the pre-launch state was packed-only or crash leftovers were
durably backed up immediately before this launch. The worker must have exited
before native opening completed. Each launch carries a private cleanup guard in
`IDA_NEXUS_STARTUP_GUARD`; idalib revokes it after successful native open, the
native bootstrap revokes it before importing the installed package, and the GUI
session revokes it before publication. The resolver removes any remaining guard
when startup waiting ends. No guard means no automatic extraction cleanup.

A failed readiness observation alone cannot authorize deletion: another client
may have attached, changed the database, and crashed the worker before its
creator observed READY. Registry records can also be reaped before that scan.
Such post-open crash files must remain available for ordinary recovery.

Cleanup classifies the leftovers under the native `.id0` exclusion and retains
it through deletion, removing `.id0` last. It stops at the first removal error,
preserving the lock-bearing component if another component remains. This avoids
a probe-to-unlink race with an independently opened IDA. Repeated load failures
therefore neither accumulate crash backups nor silently open partial extraction
instead of the rejected packed base.

Pre-existing clean unpacked databases, unbacked unpacked crashes, and live or
indeterminate post-launch states are preserved. A timeout alone is not proof of
exit; neither is a successful Windows console-launcher exit, because its worker
child may still be running. `WorkerStartError` retains the startup diagnostic and
appends the cleanup result, including any file that could not be removed.

`flush_database=True` on `/execute_python` makes best-effort
`ida_loader.flush_buffers()` calls inside the same IDA main-thread operation
immediately before and after user code. The second flush runs when user code
returns or raises a Python exception; a native process crash cannot reach it.
License configurations that reject flushing do not block execution. Successful
flushes do not pack the IDB. The option defaults to false for the public Python API and CLI. Adapters decide
whether to expose this policy to their callers.


## MCP adapters

IDA Nexus is protocol-agnostic. MCP servers and other adapters build on the
public `DatabaseManager`, `DatabaseHandle`, discovery, and reference APIs. The
official server, semantic session tracing, dashboard, transcript hooks, and log
archive tooling live in [ida-mcp](https://github.com/HexRaysSA/ida-mcp).

For continuity with existing installations, IDA MCP stores semantic sessions
under this repository's shared state root at `sessions/`. Nexus owns resolution
of that state root but does not produce or interpret those session files.

## Failure behavior

| Failure | Result |
|---|---|
| Client exits cleanly | Its leases close; other clients continue. |
| Client is killed | Kernel closes sockets; heartbeat observes the loss. |
| Managed worker is killed | Lifetime lock releases; stale metadata is reaped on scan. |
| Protocol version differs | Instance is `BLOCKED` before HTTP probing; no replacement is spawned. |
| Health times out | Instance is `BLOCKED`; no replacement is spawned. |
| Worker exits during startup | Resolver raises with process status and log tail; safely redundant unpacked files are removed and the cleanup result is included. |
| Worker begins idle shutdown before the first lease | The handle resolves and attempts attachment once more. |
| GUI or worker disappears after opening | Its `instance_id` is invalidated; the next operation tells the agent to list and open again. |
| RPC connection fails during a POST | The connection is discarded, but the operation is not retried because it may already have executed. |
| Response contains an IDA error | Structured code, status, details, and traceback reach the calling adapter. |

The architecture deliberately favors harmless stale files and reloadable
workers over cross-client shutdown authority or ownership bookkeeping.
