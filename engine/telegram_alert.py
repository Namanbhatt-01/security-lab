"""
engine.telegram_alert
=====================
Telegram Bot alerting for HomeSOC — **zero third-party dependencies**.

Uses only Python stdlib (``urllib.request``, ``ssl``, ``json``) so this
module works with any Python ≥ 3.9 installation without ``pip install``.

Configuration
-------------
Two environment variables are required (loaded from ``.env`` via
``engine.env_loader``):

``TELEGRAM_BOT_TOKEN``
    The HTTP API token issued by @BotFather.  Format: ``123456:ABC-...``

``TELEGRAM_CHAT_ID``
    The numeric chat / channel ID that should receive the alerts.
    Obtain it by sending a message to your bot and calling::

        https://api.telegram.org/bot<TOKEN>/getUpdates

Design notes
------------
* ``send_telegram()`` is **best-effort** — it logs failures but never
  raises, so a transient Telegram outage never crashes the threat engine.
* The function is intentionally blocking (no ``asyncio``).  Telegram API
  calls take < 500 ms under normal conditions; blocking for that duration
  is acceptable in the HomeSOC lab context.

Running standalone (smoke-test)
--------------------------------
::

    python3 -m engine.telegram_alert
"""

import json
import logging
import os
import ssl
import sys
import urllib.request

from engine.env_loader import load_env

# ── Bootstrap ─────────────────────────────────────────────────────────────────
load_env()

log = logging.getLogger(__name__)

# ── Credentials (resolved once at import time) ────────────────────────────────
_TOKEN:   str = os.getenv("TELEGRAM_BOT_TOKEN", "")
_CHAT_ID: str = os.getenv("TELEGRAM_CHAT_ID", "")

_API_URL = "https://api.telegram.org/bot{token}/sendMessage"


# ══════════════════════════════════════════════════════════════════════════════
# PRIVATE HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _is_configured() -> bool:
    """Return True if both credentials are present and appear non-placeholder."""
    return bool(_TOKEN and _CHAT_ID and "your_" not in _TOKEN)


def _build_request(message: str) -> urllib.request.Request:
    """Build and return the Telegram ``sendMessage`` HTTP request object."""
    try:
        chat_id = int(_CHAT_ID)
    except ValueError:
        raise ValueError(
            f"TELEGRAM_CHAT_ID must be a numeric string; got {_CHAT_ID!r}"
        ) from None

    payload = json.dumps({"chat_id": chat_id, "text": message}).encode("utf-8")
    return urllib.request.Request(
        url=_API_URL.format(token=_TOKEN),
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )


# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════════

def send_telegram(message: str) -> bool:
    """Send *message* to the configured Telegram chat.

    Parameters
    ----------
    message:
        Plain-text message body.  Keep under 4096 characters (Telegram limit).

    Returns
    -------
    bool
        ``True`` if the Telegram API returned ``ok: true``,
        ``False`` on any error (network, credentials, API rejection).

    Notes
    -----
    This function never raises — all exceptions are caught and logged at
    ERROR level so a Telegram outage never propagates up to the caller.
    """
    if not _is_configured():
        log.debug("[TELEGRAM] Not configured — skipping alert.")
        return False

    try:
        req = _build_request(message)
        ctx = ssl.create_default_context()

        from engine.config import Timing
        with urllib.request.urlopen(req, context=ctx, timeout=Timing.TELEGRAM_TIMEOUT) as resp:
            body = json.loads(resp.read())

        if body.get("ok"):
            log.info("[TELEGRAM] ✅ Alert delivered.")
            return True

        log.error("[TELEGRAM] ❌ API rejected the message: %s", body)
        return False

    except ValueError as exc:
        log.error("[TELEGRAM] ❌ Configuration error: %s", exc)
        return False
    except Exception as exc:
        log.error("[TELEGRAM] ❌ Send failed: %s", exc)
        return False


# ══════════════════════════════════════════════════════════════════════════════
# CLI SMOKE-TEST
# ══════════════════════════════════════════════════════════════════════════════

def _smoke_test() -> None:
    """Send a test message to confirm the bot token and chat ID are working."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")

    if not _is_configured():
        print(
            "[TELEGRAM] Not configured.\n"
            "Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env"
        )
        sys.exit(1)

    print("Sending smoke-test message …")
    success = send_telegram(
        "🛡️ HomeSOC Lab — smoke test\n"
        "Threat engine: ✅ Running\n"
        "Auto-block: ✅ Active"
    )
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    _smoke_test()
