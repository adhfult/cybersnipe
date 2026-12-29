"""Public compatibility imports. Load adapters only on explicit access."""

from importlib import import_module

_EXPORTS = {
    "ApprovalRecord": "models",
    "BudgetTier": "models",
    "CaseRecord": "models",
    "ComposedPrompt": "prompts",
    "ConfigDiagnostic": "config",
    "CostEntry": "models",
    "DeliverySummary": "notifications",
    "ErrorKind": "models",
    "FindingRecord": "models",
    "Hypothesis": "models",
    "LoadedConfig": "config",
    "LockContentionError": "locking",
    "NotificationDispatcher": "notifications",
    "NotificationEvent": "models",
    "NotificationOutbox": "notifications",
    "PayabilityVerdict": "models",
    "ProgramDetail": "models",
    "ProgramSummary": "models",
    "PromptComposer": "prompts",
    "PromptLayer": "prompts",
    "ReviewRecord": "models",
    "Role": "models",
    "ScopeAsset": "models",
    "ScopeDiff": "models",
    "StrategyBranch": "models",
    "TaskRecord": "models",
    "TaskStatus": "models",
    "WatchdogAction": "models",
    "WatchdogEvent": "models",
    "WorkspaceLock": "locking",
    "load_workspace_config": "config",
    "load_yaml_file": "config",
    "validate_configs": "config",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(name)
    value = getattr(import_module("." + _EXPORTS[name], __name__), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))
