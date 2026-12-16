"""Public Python API for authenticated IDA Nexus database sessions."""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ._remote import (
        OperationLabel,
        RemoteCodec,
        RemoteExecutor,
        RemoteFunction,
        RemoteModule,
        remote_ida,
    )
    from .database_state import (
        DatabaseFileState,
        DatabaseFileStateName,
        DatabaseRecovery,
        probe_database_state,
    )
    from .errors import (
        AmbiguousDatabaseError,
        DatabaseBusyError,
        DatabaseCrashedError,
        DatabaseDisconnectedError,
        DatabaseOpenError,
        DatabaseSelectionError,
        NexusConnectionError,
        NexusError,
        NoDatabaseInstanceError,
        RemoteError,
        WorkerStartError,
    )
    from .handle import DatabaseChangeSubscription, DatabaseHandle
    from .instances import (
        DatabaseInstance,
        DiscoveredDatabase,
        InstanceState,
        discover_databases,
        find_database_owner,
        list_databases,
        reachable_path,
        wait_database_released,
    )
    from .manager import (
        CloseDatabaseResult,
        DatabaseEventCallback,
        DatabaseManager,
        OpenDatabaseResult,
        SaveDatabaseResult,
        WaitAutoanalysisResult,
    )
    from .models import (
        AnalysisResult,
        DatabaseChangeEvent,
        DatabaseListing,
        DatabaseStatus,
        ListDatabasesResult,
        PythonExecutionResult,
        SaveResult,
        ShutdownResult,
    )
    from .options import DatabaseOpenOptions
    from .paths import get_state_dir
    from .reference import (
        get_ida_domain_version,
        reference,
        register_reference,
        set_ida_domain_reference_enabled,
        unregister_reference,
    )

_MODULE_EXPORTS: dict[str, tuple[str, ...]] = {
    "_remote": (
        "OperationLabel",
        "RemoteCodec",
        "RemoteExecutor",
        "RemoteFunction",
        "RemoteModule",
        "remote_ida",
    ),
    "database_state": (
        "DatabaseFileState",
        "DatabaseFileStateName",
        "DatabaseRecovery",
        "probe_database_state",
    ),
    "errors": (
        "AmbiguousDatabaseError",
        "DatabaseBusyError",
        "DatabaseCrashedError",
        "DatabaseDisconnectedError",
        "DatabaseOpenError",
        "DatabaseSelectionError",
        "NexusConnectionError",
        "NexusError",
        "NoDatabaseInstanceError",
        "RemoteError",
        "WorkerStartError",
    ),
    "handle": (
        "DatabaseChangeSubscription",
        "DatabaseHandle",
    ),
    "instances": (
        "DatabaseInstance",
        "DiscoveredDatabase",
        "InstanceState",
        "discover_databases",
        "find_database_owner",
        "list_databases",
        "reachable_path",
        "wait_database_released",
    ),
    "manager": (
        "CloseDatabaseResult",
        "DatabaseEventCallback",
        "DatabaseManager",
        "OpenDatabaseResult",
        "SaveDatabaseResult",
        "WaitAutoanalysisResult",
    ),
    "models": (
        "AnalysisResult",
        "DatabaseChangeEvent",
        "DatabaseListing",
        "DatabaseStatus",
        "ListDatabasesResult",
        "PythonExecutionResult",
        "SaveResult",
        "ShutdownResult",
    ),
    "options": ("DatabaseOpenOptions",),
    "paths": ("get_state_dir",),
    "reference": (
        "get_ida_domain_version",
        "reference",
        "register_reference",
        "set_ida_domain_reference_enabled",
        "unregister_reference",
    ),
}

_EXPORT_MODULES: dict[str, str] = {
    name: submodule for submodule, names in _MODULE_EXPORTS.items() for name in names
}

__all__ = [
    "AmbiguousDatabaseError",
    "AnalysisResult",
    "CloseDatabaseResult",
    "DatabaseBusyError",
    "DatabaseChangeEvent",
    "DatabaseChangeSubscription",
    "DatabaseCrashedError",
    "DatabaseDisconnectedError",
    "DatabaseEventCallback",
    "DatabaseFileState",
    "DatabaseFileStateName",
    "DatabaseHandle",
    "DatabaseInstance",
    "DatabaseListing",
    "DatabaseManager",
    "DatabaseOpenError",
    "DatabaseOpenOptions",
    "DatabaseRecovery",
    "DatabaseSelectionError",
    "DatabaseStatus",
    "DiscoveredDatabase",
    "InstanceState",
    "ListDatabasesResult",
    "NexusConnectionError",
    "NexusError",
    "NoDatabaseInstanceError",
    "OpenDatabaseResult",
    "OperationLabel",
    "PythonExecutionResult",
    "RemoteCodec",
    "RemoteError",
    "RemoteExecutor",
    "RemoteFunction",
    "RemoteModule",
    "SaveDatabaseResult",
    "SaveResult",
    "ShutdownResult",
    "WaitAutoanalysisResult",
    "WorkerStartError",
    "discover_databases",
    "find_database_owner",
    "get_ida_domain_version",
    "get_state_dir",
    "list_databases",
    "probe_database_state",
    "reachable_path",
    "reference",
    "register_reference",
    "remote_ida",
    "set_ida_domain_reference_enabled",
    "unregister_reference",
    "wait_database_released",
]


def __getattr__(name: str) -> Any:
    submodule = _EXPORT_MODULES.get(name)
    if submodule is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    exports = _MODULE_EXPORTS[submodule]
    module = __import__(f"{__name__}.{submodule}", fromlist=exports)
    namespace = globals()
    # Populate every sibling export so importing get_ida_domain_version or
    # register_reference also binds the package-level reference function.
    for export in exports:
        namespace[export] = getattr(module, export)
    return namespace[name]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
