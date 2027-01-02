"""Security gates, board binding, and sandboxed proxy helpers."""

import importlib as _importlib

from bounty_hunter.security import (
    active_grant,
    board_store,
    contracts,
    fix_guard,
    proxy_manager,
    registry_guard,
    remediation,
    remediation_queue,
    scope_client,
    scope_guard,
)
from bounty_hunter.security.board_store import (
    DEDICATED_BOARD,
    DEFAULT_BOARD,
    SCHEMA_SQL,
    Task,
    board_dir,
    board_exists,
    bound_db_path,
    check_bound,
    complete_task,
    connect,
    create_board,
    create_task,
    dedicated_db_path,
    get_task,
    kanban_db_path,
    kanban_home,
    link_tasks,
    recompute_ready,
    write_txn,
)

__all__ = [
    "active_grant",
    "board_store",
    "contracts",
    "fix_guard",
    "proxy_manager",
    "registry_guard",
    "remediation",
    "remediation_queue",
    "scope_client",
    "scope_guard",
    "scope_proxy",
    "DEDICATED_BOARD",
    "DEFAULT_BOARD",
    "SCHEMA_SQL",
    "Task",
    "board_dir",
    "board_exists",
    "bound_db_path",
    "check_bound",
    "complete_task",
    "connect",
    "create_board",
    "create_task",
    "dedicated_db_path",
    "get_task",
    "kanban_db_path",
    "kanban_home",
    "link_tasks",
    "recompute_ready",
    "write_txn",
]

# ``scope_proxy`` binds Unix-domain sockets and is imported lazily so Windows
# imports of the security package (including campaign/runtime startup) do not
# touch socketserver.ThreadingUnixStreamServer until the proxy is requested.
_LAZY_SUBMODULES = frozenset({"scope_proxy"})


def __getattr__(name: str):
    if name in _LAZY_SUBMODULES:
        module = _importlib.import_module(f"{__name__}.{name}")
        globals()[name] = module
        return module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
