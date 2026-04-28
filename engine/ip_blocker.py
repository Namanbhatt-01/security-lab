"""
engine.ip_blocker
=================
macOS Packet Filter (pf) firewall interface for HomeSOC.

Manages the ``blocklist`` named table in pf, which must be declared in
``/etc/pf.conf`` (or an included file) with::

    table <blocklist> persist
    block drop in quick from <blocklist> to any

All public functions **validate the IP address** with ``ipaddress`` before
passing it to a subprocess.  This is a hard security requirement: ``src_ip``
values come from ``eve.json`` which is written by Suricata — normally
trustworthy, but defensive coding is non-negotiable when a string goes into
a privileged subprocess call.

IPv6 addresses are also supported and are normalised to their canonical
compressed form (e.g. ``0:0:0:0:0:0:0:1`` → ``::1``) before being written
to the pf table.

CLI
---
::

    python3 -m engine.ip_blocker list
    python3 -m engine.ip_blocker block   <ip>
    python3 -m engine.ip_blocker unblock <ip>
    python3 -m engine.ip_blocker flush
"""

import ipaddress
import logging
import subprocess
import sys

log = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# PRIVATE HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _validate_ip(ip: str) -> str:
    """Return the canonical (compressed) IP string, or raise ``ValueError``.

    Accepts IPv4 and IPv6 literals.  Rejects hostnames, CIDR ranges, and
    any string that cannot be parsed as a single IP address.

    The normalised string is what gets written to the pf table so the table
    is always internally consistent regardless of the representation used by
    Suricata.

    Raises
    ------
    ValueError
        If *ip* is not a valid IP address literal.
    """
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise ValueError(f"Not a valid IP address: {ip!r}") from None


def _pfctl(*args: str) -> subprocess.CompletedProcess:
    """Run ``sudo pfctl`` with *args* and return the completed process.

    Uses a list-form command so no shell interpretation takes place — even if
    ``_validate_ip`` somehow allowed a malicious string through, it would be
    passed as a literal argument, not shell-interpreted.
    """
    return subprocess.run(
        ["sudo", "pfctl", *args],
        capture_output=True,
        text=True,
    )


# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════════════════════

def block_ip(ip: str) -> bool:
    """Add *ip* to the pf ``blocklist`` table.

    Parameters
    ----------
    ip:
        An IPv4 or IPv6 address string (e.g. ``"203.0.113.42"``).

    Returns
    -------
    bool
        ``True`` on success, ``False`` on validation failure or pfctl error.
    """
    try:
        clean = _validate_ip(ip)
    except ValueError as exc:
        log.error("[pf] Rejected — %s", exc)
        return False

    result = _pfctl("-t", "blocklist", "-T", "add", clean)
    if result.returncode == 0:
        log.info("[pf] ✅ BLOCKED: %s", clean)
        return True

    log.error("[pf] ❌ Error blocking %s: %s", clean, result.stderr.strip())
    return False


def unblock_ip(ip: str) -> bool:
    """Remove *ip* from the pf ``blocklist`` table.

    Parameters
    ----------
    ip:
        An IPv4 or IPv6 address string.

    Returns
    -------
    bool
        ``True`` on success, ``False`` on validation failure or pfctl error.
    """
    try:
        clean = _validate_ip(ip)
    except ValueError as exc:
        log.error("[pf] Rejected — %s", exc)
        return False

    result = _pfctl("-t", "blocklist", "-T", "delete", clean)
    if result.returncode == 0:
        log.info("[pf] ✅ UNBLOCKED: %s", clean)
        return True

    log.error("[pf] ❌ Error unblocking %s: %s", clean, result.stderr.strip())
    return False


def list_blocked() -> list[str]:
    """Return all IPs currently in the pf ``blocklist`` table.

    Returns an empty list if pf is not running, the table is empty, or the
    command fails for any reason — callers should not treat an empty list as
    an error.
    """
    result = _pfctl("-t", "blocklist", "-T", "show")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def flush_blocklist() -> bool:
    """Remove **all** IPs from the pf ``blocklist`` table.

    Intended for post-test cleanup.  Note that pf tables are not persisted
    across reboots by default, so a reboot also achieves a flush.

    Returns
    -------
    bool
        ``True`` on success, ``False`` on pfctl error.
    """
    result = _pfctl("-t", "blocklist", "-T", "flush")
    if result.returncode == 0:
        log.info("[pf] Blocklist flushed.")
        return True

    log.error("[pf] Flush failed: %s", result.stderr.strip())
    return False


# ══════════════════════════════════════════════════════════════════════════════
# CLI ENTRY-POINT
# ══════════════════════════════════════════════════════════════════════════════

_USAGE = "Usage: python3 -m engine.ip_blocker [list | block <ip> | unblock <ip> | flush]"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")

    if len(sys.argv) < 2:
        print(_USAGE)
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "list":
        ips = list_blocked()
        print(f"Blocked IPs ({len(ips)}): " + (", ".join(ips) if ips else "none"))

    elif cmd == "block" and len(sys.argv) == 3:
        sys.exit(0 if block_ip(sys.argv[2]) else 1)

    elif cmd == "unblock" and len(sys.argv) == 3:
        sys.exit(0 if unblock_ip(sys.argv[2]) else 1)

    elif cmd == "flush":
        sys.exit(0 if flush_blocklist() else 1)

    else:
        print(_USAGE)
        sys.exit(1)


if __name__ == "__main__":
    main()
