"""
engine.threat_intel_updater
============================
Live IoC (Indicator of Compromise) feed updater for HomeSOC.

Pulls malicious IP addresses from three public threat-intelligence sources,
converts them to Suricata alert rules, writes the rules file, then
hot-reloads Suricata — all with zero service downtime.

Sources
-------
AlienVault OTX (``OTX_API_KEY``)
    Community-curated threat pulses.  Free API key at
    https://otx.alienvault.com

AbuseIPDB (``ABUSEIPDB_API_KEY``)
    Crowd-sourced reports of abusive IPs.  Free API key at
    https://www.abuseipdb.com

Feodo Tracker (no key)
    Abuse.ch botnet C2 server list.  No registration needed.

Running
-------
::

    # On demand:
    python3 -m engine.threat_intel_updater

    # Via cron (every 6 hours) — add to crontab -e:
    0 */6 * * * python3 ~/security-lab/engine/threat_intel_updater.py >> /tmp/threat_intel.log 2>&1

    # Via Makefile:
    make update-intel

Design
------
* Each fetcher is independent — failure in one source does not block the others.
* IPs are deduplicated across all sources before rule generation so the
  Suricata rule file contains no redundant entries.
* Rules use ``type limit`` thresholds (one alert per source IP per 10 min)
  to prevent log-flooding from persistent scanners.
* Both inbound **and** outbound rules are generated so C2 beaconing from
  an internal compromised host is also detected.
"""

import ipaddress
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import requests

from engine.config   import Paths, ThreatIntel, Timing
from engine.env_loader import load_env

# ── Bootstrap ─────────────────────────────────────────────────────────────────
load_env()

log = logging.getLogger(__name__)

# ── Credentials ───────────────────────────────────────────────────────────────
_OTX_KEY:   str = os.getenv("OTX_API_KEY", "")
_ABUSE_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")

_COMMON_HEADERS = {"User-Agent": ThreatIntel.USER_AGENT}


# ══════════════════════════════════════════════════════════════════════════════
# FETCHERS
# ══════════════════════════════════════════════════════════════════════════════

def fetch_otx_ips() -> list[str]:
    """Pull malicious IPs from AlienVault OTX subscribed pulses.

    Skips gracefully if ``OTX_API_KEY`` is not configured or appears to be
    a placeholder value.

    Returns
    -------
    list[str]
        Deduplicated list of IPv4 / IPv6 strings (may be empty).
    """
    if not _OTX_KEY or "your_" in _OTX_KEY:
        log.info("[OTX] Skipped — OTX_API_KEY not configured.")
        return []

    try:
        resp = requests.get(
            "https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers={"X-OTX-API-KEY": _OTX_KEY, **_COMMON_HEADERS},
            params={"limit": ThreatIntel.OTX_PULSE_LIMIT},
            timeout=Timing.HTTP_TIMEOUT,
        )
        resp.raise_for_status()

        ips: list[str] = []
        for pulse in resp.json().get("results", []):
            for ioc in pulse.get("indicators", []):
                if ioc.get("type") in ("IPv4", "IPv6"):
                    ips.append(ioc["indicator"])

        unique = list(set(ips))
        log.info("[OTX]       ✅ %d unique malicious IPs", len(unique))
        return unique

    except Exception as exc:
        log.warning("[OTX]       ❌ Fetch failed: %s", exc)
        return []


def fetch_abuseipdb_ips() -> list[str]:
    """Pull the top-reported IPs from AbuseIPDB.

    Filters by ``ABUSEIPDB_MIN_CONFIDENCE`` to reduce false positives.
    Skips if ``ABUSEIPDB_API_KEY`` is absent or a placeholder.

    Returns
    -------
    list[str]
        List of IPv4 / IPv6 strings (may be empty).
    """
    if not _ABUSE_KEY or "your_" in _ABUSE_KEY:
        log.info("[AbuseIPDB] Skipped — ABUSEIPDB_API_KEY not configured.")
        return []

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": _ABUSE_KEY, "Accept": "application/json", **_COMMON_HEADERS},
            params={
                "confidenceMinimum": ThreatIntel.ABUSEIPDB_MIN_CONFIDENCE,
                "limit":             ThreatIntel.ABUSEIPDB_LIMIT,
            },
            timeout=Timing.HTTP_TIMEOUT,
        )
        resp.raise_for_status()

        ips = [entry["ipAddress"] for entry in resp.json().get("data", [])]
        log.info("[AbuseIPDB] ✅ %d blacklisted IPs", len(ips))
        return ips

    except Exception as exc:
        log.warning("[AbuseIPDB] ❌ Fetch failed: %s", exc)
        return []


def fetch_feodo_ips() -> list[str]:
    """Pull botnet C2 IPs from Feodo Tracker (no API key required).

    Parses the CSV blocklist; the IP is in column
    ``ThreatIntel.FEODO_IP_COLUMN`` (0-based, default 1).

    Returns
    -------
    list[str]
        List of IPv4 strings (may be empty).
    """
    try:
        resp = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
            headers=_COMMON_HEADERS,
            timeout=Timing.HTTP_TIMEOUT,
        )
        resp.raise_for_status()

        ips: list[str] = []
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            if len(parts) > ThreatIntel.FEODO_IP_COLUMN:
                raw = parts[ThreatIntel.FEODO_IP_COLUMN].strip().strip('"')
                # Validate with ipaddress — silently skips header rows (e.g. "dst_ip")
                # and any other non-IP strings that appear in the CSV.
                try:
                    ip = str(ipaddress.ip_address(raw))
                    ips.append(ip)
                except ValueError:
                    log.debug("[Feodo]     Skipped non-IP field: %r", raw)

        log.info("[Feodo]     ✅ %d botnet C2 IPs", len(ips))
        return ips

    except Exception as exc:
        log.warning("[Feodo]     ❌ Fetch failed: %s", exc)
        return []


# ══════════════════════════════════════════════════════════════════════════════
# RULE GENERATOR
# ══════════════════════════════════════════════════════════════════════════════

def _make_rule(ip: str, source: str, sid: int) -> str:
    """Return a Suricata rule string for *ip* tagged with *source*.

    Two rules are generated per IP:
    * **Inbound** — traffic from a known-bad IP entering ``$HOME_NET``.
    * **Outbound** — traffic from ``$HOME_NET`` reaching the known-bad IP
      (catches C2 beaconing from a compromised internal host).

    Both use ``type limit`` (one alert per 10 minutes per source) to prevent
    alert flooding from persistent scanners.
    """
    threshold = "threshold:type limit,track by_src,count 1,seconds 600"
    classtype  = "classtype:misc-attack"
    msg_inbound  = f'msg:"THREAT-INTEL [{source}] Inbound from {ip}"'
    msg_outbound = f'msg:"THREAT-INTEL [{source}] Outbound to {ip}"'

    inbound  = (
        f'alert ip {ip} any -> $HOME_NET any '
        f'({msg_inbound}; {threshold}; {classtype}; sid:{sid}; rev:1;)\n'
    )
    outbound = (
        f'alert ip $HOME_NET any -> {ip} any '
        f'({msg_outbound}; {threshold}; {classtype}; sid:{sid + 1}; rev:1;)\n'
    )
    return inbound + outbound


def _reload_suricata() -> None:
    """Signal Suricata to reload its rule set without restarting the process."""
    try:
        result = subprocess.run(
            ["sudo", "suricatasc", "-c", "reload-rules"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode == 0:
            log.info("[Suricata]  ✅ Rules hot-reloaded (zero downtime).")
        else:
            log.warning(
                "[Suricata]  ⚠️  Reload returned non-zero: %s",
                result.stderr.strip() or "(no stderr)",
            )
    except FileNotFoundError:
        log.warning(
            "[Suricata]  ⚠️  suricatasc not found — rules saved, will load on next start."
        )
    except Exception as exc:
        log.warning("[Suricata]  ⚠️  Reload error: %s", exc)


# ══════════════════════════════════════════════════════════════════════════════
# FILE WRITER
# ══════════════════════════════════════════════════════════════════════════════

def _write_rules_file(content: str) -> None:
    """Write *content* to ``Paths.THREAT_INTEL_RULES``.

    Strategy
    --------
    1. Try a direct ``write_text()`` — works when the file is owned by the
       current user (the normal case after first-time ``chown``, or when the
       file was created by this process).
    2. If ``PermissionError`` is raised (file owned by root because
       ``patch_suricata_config.py`` was run as sudo), fall back to writing
       via ``sudo tee`` so the update still succeeds without requiring the
       user to fix permissions first.

    After the first successful ``sudo tee`` write, ownership stays with root
    but the file remains world-readable, which is fine for Suricata.  The
    simpler long-term fix is:
        sudo chown $USER /opt/homebrew/etc/suricata/rules/threat-intel.rules
    """
    Paths.THREAT_INTEL_RULES.parent.mkdir(parents=True, exist_ok=True)

    try:
        Paths.THREAT_INTEL_RULES.write_text(content)
        log.debug("[Rules]     Wrote directly (no sudo needed).")
    except PermissionError:
        log.warning(
            "[Rules]     PermissionError on direct write — falling back to "
            "`sudo tee` (fix with: sudo chown $USER %s)",
            Paths.THREAT_INTEL_RULES,
        )
        result = subprocess.run(
            ["sudo", "tee", str(Paths.THREAT_INTEL_RULES)],
            input=content,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise PermissionError(
                f"sudo tee also failed: {result.stderr.strip()}"
            ) from None
        log.info("[Rules]     Wrote via sudo tee.")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN UPDATE ROUTINE
# ══════════════════════════════════════════════════════════════════════════════

SOURCES = [
    ("OTX",       fetch_otx_ips),
    ("AbuseIPDB", fetch_abuseipdb_ips),
    ("Feodo-C2",  fetch_feodo_ips),
]


def update_rules() -> int:
    """Fetch all IoC feeds, write the rules file, and hot-reload Suricata.

    Returns
    -------
    int
        Total number of **unique** IPs written as Suricata rules.
    """
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    log.info("─" * 60)
    log.info("HomeSOC Threat Intel Update  —  %s", timestamp)
    log.info("─" * 60)

    # ── Collect IPs from all sources ─────────────────────────────────────────
    all_ips: dict[str, str] = {}   # ip → source name (first-seen wins)
    for name, fetcher in SOURCES:
        for ip in fetcher():
            all_ips.setdefault(ip, name)   # deduplicate across sources

    log.info("Total unique IPs after deduplication: %d", len(all_ips))

    # ── Generate rules ────────────────────────────────────────────────────────
    header_lines = [
        "# HomeSOC Threat Intelligence Rules\n",
        f"# Auto-generated: {timestamp}\n",
        "# Sources: AlienVault OTX, AbuseIPDB, Feodo Tracker\n",
        "# DO NOT EDIT — overwritten every 6 hours by engine.threat_intel_updater\n",
        "# Each IP produces two rules: one inbound, one outbound (C2 beaconing).\n\n",
    ]

    rule_lines: list[str] = []
    sid = ThreatIntel.BASE_SID
    for ip, source in all_ips.items():
        rule_lines.append(_make_rule(ip, source, sid))
        sid += 2   # _make_rule writes two rules per IP

    # ── Write (with automatic sudo-tee fallback if file is root-owned) ─────────
    _write_rules_file("".join(header_lines + rule_lines))
    log.info("[Rules]     ✅ %d rules written → %s", len(rule_lines), Paths.THREAT_INTEL_RULES)

    # ── Hot-reload ────────────────────────────────────────────────────────────
    _reload_suricata()

    return len(all_ips)


# ══════════════════════════════════════════════════════════════════════════════
# CLI ENTRY-POINT
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stdout,
    )

    count = update_rules()
    log.info("Done. %d unique IPs active in Suricata rules.", count)
    log.info(
        "Next auto-update via cron: every 6 h  "
        "(0 */6 * * * python3 ~/security-lab/engine/threat_intel_updater.py)"
    )


if __name__ == "__main__":
    main()
