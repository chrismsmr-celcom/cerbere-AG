"""AgentGuard Collector — modular package."""


# ✅ Backward compatibility exports
# Backward-compatible lazy application factory. Importing collector.db or
# collector.migrations must not pull in the Flask app and optional runtime deps.
def create_app(*args, **kwargs):
    from collector.app import create_app as _create_app

    return _create_app(*args, **kwargs)


from collector.db import (
    get_db,
    init_db,
    is_postgres,
    redact_pii,
    sql_false,
    sql_placeholder,
    sql_true,
)

__all__ = [
    "create_app",
    "get_db",
    "init_db",
    "is_postgres",
    "redact_pii",
    "sql_false",
    "sql_placeholder",
    "sql_true",
]
