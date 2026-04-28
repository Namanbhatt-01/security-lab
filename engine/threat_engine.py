"""
engine.threat_engine
====================
HomeSOC main detection loop.

Responsibilities
----------------
1. Tail ``/opt/homebrew/var/log/suricata/eve.json`` in real time.
2. Score each source IP by attack-signature severity (see ``engine.config``).
3. Fire a **single** Telegram warning once a per-IP score crosses
   ``Thresholds.TELEGRAM_WARN`` — tracked in ``_alerted`` so it fires
   exactly once per IP per run.
4. Fire a **single** Telegram block notification **and** add the IP to the
   macOS pf ``blocklist`` table once the score crosses
   ``Thresholds.TELEGRAM_BLOCK``.  Also marks the IP in ``_alerted`` so the
   lower-tier warning is never sent afterwards.

State model
-----------
All state (``_ip_scores``, ``_ip_events``, ``_alerted``, ``_blocked``) is
in-process and resets on restart.  This is intentional: ``f.seek(0, 2)``
means only events *arriving after startup* are processed, so a restart
never replays history.  Persistent state would risk double-alerting on
events that were already handled before the restart.

Running
-------
::

    # From the repository root:
    python3 -m engine.threat_engine

    # Or via the Makefile:
    make engine
"""

import json
import logging
import sys
import time
from collections import defaultdict

from engine.config import ATTACK_SCORES, Paths, Thresholds, Timing
from engine.env_loader import load_env

# ── Bootstrap ─────────────────────────────────────────────────────────────────
# Load .env before any credential-dependent module is imported.
load_env()

# ── Logging ───────────────────────────────────────────────────────────────────
# Single handler writing to stdout; start-lab.sh redirects to a log file.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
    stream=sys.stdout,
)
log = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# IN-PROCESS STATE
# ══════════════════════════════════════════════════════════════════════════════

_ip_scores: defaultdict[str, int]  = defaultdict(int)
_ip_events: defaultdict[str, list] = defaultdict(list)
_alerted:   set[str]               = set()   # IPs that have received a WARNING
_blocked:   set[str]               = set()   # IPs that have been pf-blocked


# ══════════════════════════════════════════════════════════════════════════════
# SCORING
# ══════════════════════════════════════════════════════════════════════════════

def _score_event(event: dict) -> int:
    """Return the severity score for one Suricata alert event.

    Iterates ``ATTACK_SCORES`` in insertion order (highest severity first).
    Returns **1** for any unrecognised signature so every event still
    contributes to the cumulative IP score.
    """
    signature: str = event.get("alert", {}).get("signature", "")
    for prefix, score in ATTACK_SCORES.items():
        if prefix in signature:
            return score
    return 1


# ══════════════════════════════════════════════════════════════════════════════
# RESPONSE ACTIONS
# ══════════════════════════════════════════════════════════════════════════════

def _send_warning(src: str, total: int, recent_sigs: list[str]) -> None:
    """Send a single high-threat Telegram warning for *src*.

    Imported lazily so startup does not fail if Telegram is not configured.
    """
    from engine.telegram_alert import send_telegram

    log.warning("[ENGINE] High-threat warning  IP=%-20s  score=%d", src, total)
    send_telegram(
        f"🚨 HOMESOC — HIGH THREAT DETECTED\n"
        f"IP:     {src}\n"
        f"Score:  {total}\n"
        f"Events: {', '.join(recent_sigs)}"
    )


def _send_block(src: str, total: int, trigger_sig: str) -> None:
    """Block *src* via pf and send a single Telegram block notification.

    Imported lazily for the same reason as ``_send_warning``.
    """
    from engine.ip_blocker    import block_ip
    from engine.telegram_alert import send_telegram

    block_ip(src)
    log.warning("[ENGINE] Auto-blocked          IP=%-20s  score=%d", src, total)
    send_telegram(
        f"🔴 HOMESOC — IP AUTO-BLOCKED\n"
        f"IP:      {src}\n"
        f"Score:   {total}\n"
        f"Trigger: {trigger_sig[:80]}"
    )


# ══════════════════════════════════════════════════════════════════════════════
# EVENT PROCESSING
# ══════════════════════════════════════════════════════════════════════════════

def process(event: dict) -> None:
    """Process one parsed eve.json event.

    Only ``event_type == "alert"`` events are acted on; all other event
    types (``dns``, ``http``, ``flow`` …) are silently ignored — they are
    forwarded to Loki by Fluent Bit for dashboarding but do not contribute
    to the threat-scoring pipeline.
    """
    if event.get("event_type") != "alert":
        return

    src: str = event.get("src_ip", "unknown")
    sig: str = event.get("alert", {}).get("signature", "N/A")
    sev: int = _score_event(event)
    ts:  str = event.get("timestamp", "")

    _ip_scores[src] += sev
    _ip_events[src].append({"time": ts, "sig": sig, "score": sev})
    total: int = _ip_scores[src]

    log.info("[SCORE]  %-20s  +%3d → %4d  |  %s", src, sev, total, sig[:60])

    # ── Block tier ────────────────────────────────────────────────────────────
    # Evaluated first: an IP that jumps straight past both thresholds in one
    # event only triggers the block path, not a warning + block double-message.
    if total >= Thresholds.TELEGRAM_BLOCK and src not in _blocked:
        _blocked.add(src)
        _alerted.add(src)   # suppress the lower-tier warning for this IP
        _send_block(src, total, sig)
        return

    # ── Warning tier ──────────────────────────────────────────────────────────
    # ``_alerted.add(src)`` is called BEFORE the Telegram send so that even if
    # ``send_telegram`` raises an exception the guard is already set and the
    # message is never retried (avoiding a burst of duplicate notifications).
    if total >= Thresholds.TELEGRAM_WARN and src not in _alerted:
        _alerted.add(src)
        recent = [e["sig"][:50] for e in _ip_events[src][-3:]]
        _send_warning(src, total, recent)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN LOOP
# ══════════════════════════════════════════════════════════════════════════════

def _tail_forever(eve_path) -> None:
    """Open *eve_path* and tail new lines indefinitely.

    Seeks to the current end of file on open so historical events (written
    before this process started) are skipped — they have already been
    evaluated by the previous run.
    """
    with eve_path.open(encoding="utf-8") as fh:
        fh.seek(0, 2)   # jump to EOF
        log.info("Tailing %s … (waiting for Suricata alerts)", eve_path)

        while True:
            line = fh.readline()
            if line:
                try:
                    process(json.loads(line))
                except json.JSONDecodeError:
                    # Partial write at log-rotation boundary — safe to skip.
                    pass
            else:
                time.sleep(Timing.POLL_INTERVAL)


def main() -> None:
    log.info("HomeSOC Threat Engine  v%s  starting", __import__("engine").__version__)
    log.info("EVE log   : %s", Paths.EVE_JSON)
    log.info("Warn  @ ≥ %d pts  |  Block @ ≥ %d pts", Thresholds.TELEGRAM_WARN, Thresholds.TELEGRAM_BLOCK)

    if not Paths.EVE_JSON.exists():
        log.error("%s not found — start Suricata first (make start-suricata).", Paths.EVE_JSON)
        sys.exit(1)

    _tail_forever(Paths.EVE_JSON)


if __name__ == "__main__":
    main()
