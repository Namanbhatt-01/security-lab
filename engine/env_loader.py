"""
engine.env_loader
=================
Loads the project ``.env`` file into ``os.environ`` without any third-party
dependency (no ``python-dotenv`` required).

Design decisions
----------------
* Uses ``os.environ.setdefault`` — environment variables that are already set
  (e.g. from the shell or a CI runner) are **never overwritten**.
* Silently skips blank lines and comment lines (``#``).
* Splits on the **first** ``=`` only so values may contain ``=`` characters
  (e.g. base64 tokens).
* The ``.env`` file is resolved relative to the **repository root** (the
  directory two levels above this file), so the loader works regardless of
  the current working directory when the process starts.

Usage
-----
Every module that needs credentials calls this at import time::

    from engine.env_loader import load_env
    load_env()

Calling ``load_env()`` multiple times is safe — ``setdefault`` is idempotent.
"""

import os
from pathlib import Path

# Resolved once at import time; cheap and deterministic.
_ENV_PATH: Path = Path(__file__).parent.parent / ".env"


def load_env() -> None:
    """Populate ``os.environ`` from the repository ``.env`` file.

    Existing environment variables are never overwritten (``setdefault``
    semantics).  If the file does not exist, this is a no-op so the module
    is safe to use in CI or Docker environments where secrets come from the
    host environment instead.
    """
    if not _ENV_PATH.exists():
        return

    for raw_line in _ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        # Skip blank lines and comments.
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue

        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())
