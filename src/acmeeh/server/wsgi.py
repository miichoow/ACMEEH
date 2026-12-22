"""WSGI entry point for external servers (gunicorn, uWSGI, etc.).

The config file path is read from the ``ACMEEH_CONFIG`` environment
variable.

Example (with the CLI — recommended)::

    python -m acmeeh -c /etc/acmeeh/config.yaml serve

Example (standalone gunicorn)::

    export ACMEEH_CONFIG=/etc/acmeeh/config.yaml
    gunicorn "acmeeh.server.wsgi:app" -c gunicorn.conf.py

Where ``gunicorn.conf.py`` must include::

    from acmeeh.server.wsgi import post_fork, worker_exit  # noqa: F401

This ensures background worker threads are started **after** gunicorn
forks child processes (threads do not survive ``fork()``), and that they
and the DB pool are shut down cleanly when a worker exits.
"""

from __future__ import annotations

import os
import sys

_config_path = os.environ.get("ACMEEH_CONFIG")
if _config_path is None:
    sys.exit(1)

# Bootstrap the singleton before anything else imports it.
from acmeeh.config import AcmeehConfig  # noqa: E402

_config = AcmeehConfig(config_file=_config_path, schema_file="bundled")

from acmeeh.logging import configure_logging  # noqa: E402

configure_logging(_config.settings.logging)

from acmeeh.db import init_database, require_current_schema  # noqa: E402

_db = init_database(_config.settings.database)
require_current_schema(_db)

from acmeeh.app import create_app  # noqa: E402

app = create_app(config=_config, database=_db)


def post_fork(server, worker):  # noqa: ANN001, ARG001
    """Gunicorn ``post_fork`` hook — reinit pool and start workers."""
    from acmeeh.db import reinit_pool_after_fork  # noqa: PLC0415

    reinit_pool_after_fork()

    from acmeeh.app.factory import start_workers  # noqa: PLC0415

    start_workers(app)


def worker_exit(server, worker):  # noqa: ANN001, ARG001
    """Gunicorn ``worker_exit`` hook — stop workers, then close the pool."""
    from acmeeh.app.factory import stop_workers  # noqa: PLC0415
    from acmeeh.db import close_pool  # noqa: PLC0415

    stop_workers(app)
    close_pool()
