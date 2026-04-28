"""
engine.config
=============
Central configuration for the HomeSOC Threat Intelligence Engine.

**This is the only file you need to edit when tuning the lab.**

Every other module imports its constants from here — no magic numbers
scattered across the codebase.  Constants are grouped into clearly labelled
sections so you can jump straight to the section you need.

Sections
--------
  PATHS          — filesystem locations for logs and rule files
  THRESHOLDS     — alert / block score thresholds
  TIMING         — polling and retry intervals
  ATTACK_SCORES  — per-signature severity weights
  THREAT_INTEL   — external IoC feed parameters
"""

from pathlib import Path

# ── Project root (resolved relative to this file so it works wherever the
#    repo is cloned, not just under $HOME).
_ROOT = Path(__file__).parent.parent


# ══════════════════════════════════════════════════════════════════════════════
# PATHS
# ══════════════════════════════════════════════════════════════════════════════

class Paths:
    """Filesystem locations used across the engine.

    All paths are ``pathlib.Path`` objects so callers can use ``/`` to join
    sub-paths without string concatenation.
    """

    # Suricata JSON alert log — tailed by threat_engine in real time.
    EVE_JSON = Path("/opt/homebrew/var/log/suricata/eve.json")

    # Suricata plain-text alert log — useful for human tailing during demos.
    FAST_LOG = Path("/opt/homebrew/var/log/suricata/fast.log")
    # Note: Suricata 8.0.4 is installed. Daemon flag is -D (not --daemon).

    # Threat-intel Suricata rules — overwritten every 6 h by the updater.
    THREAT_INTEL_RULES = Path("/opt/homebrew/etc/suricata/rules/threat-intel.rules")

    # Custom HomeSOC signatures shipped with the repo.
    CUSTOM_RULES = _ROOT / "config" / "suricata" / "custom.rules"

    # Zeek log directory — must match config/fluent-bit/fluent-bit.conf.
    ZEEK_LOG_DIR = _ROOT / "logs" / "zeek"

    # Suricata main config — patched by scripts/patch_suricata_config.py.
    SURICATA_YAML = Path("/opt/homebrew/etc/suricata/suricata.yaml")


# ══════════════════════════════════════════════════════════════════════════════
# THRESHOLDS
# ══════════════════════════════════════════════════════════════════════════════

class Thresholds:
    """Score thresholds that control when the engine reacts.

    Tune these to reduce false-positive noise or increase sensitivity.

    Alert (TELEGRAM_WARN)
        Fires a single Telegram warning message for this IP.
        Subsequent events do NOT re-fire the warning (idempotent per IP).

    Block (TELEGRAM_BLOCK + pf firewall)
        Fires a Telegram block notification **and** adds the IP to the
        macOS pf `blocklist` table.  Also suppresses the lower-tier
        warning to avoid double-messaging.
    """

    TELEGRAM_WARN:  int = 15   # score ≥ this → one Telegram WARNING per IP
    TELEGRAM_BLOCK: int = 30   # score ≥ this → one Telegram BLOCK + pf rule


# ══════════════════════════════════════════════════════════════════════════════
# TIMING
# ══════════════════════════════════════════════════════════════════════════════

class Timing:
    """Sleep and timeout values (all in seconds unless stated)."""

    # How long the tail loop sleeps when eve.json has no new lines.
    # Lower = more responsive; higher = less CPU waste.
    POLL_INTERVAL: float = 0.3

    # HTTP timeout for all external threat-intel API calls.
    HTTP_TIMEOUT: int = 20

    # Telegram API request timeout.
    TELEGRAM_TIMEOUT: int = 8


# ══════════════════════════════════════════════════════════════════════════════
# ATTACK SCORES
# ══════════════════════════════════════════════════════════════════════════════

# Mapping: Suricata signature prefix  →  severity score added per matching event.
#
# Rules:
#   • More-specific prefixes must appear BEFORE broader ones (dict is
#     iterated in insertion order) so "CUSTOM SSH Brute Force" is matched
#     before the generic catch-all "ET SCAN".
#   • Any event whose signature matches none of these prefixes is assigned
#     a minimum score of 1 so it is still counted.
#   • Raise a score here if you are seeing too many false-negatives;
#     lower it if you are getting too much noise from a particular rule class.
ATTACK_SCORES: dict[str, int] = {
    # ── Highest severity ─────────────────────────────────────────────────────
    "THREAT-INTEL":             15,   # IoC match from live feed (OTX / AbuseIPDB / Feodo)
    "ET EXPLOIT":               15,   # Emerging Threats exploit attempt
    "ET MALWARE":               15,   # Known malware traffic pattern
    # ── High severity ────────────────────────────────────────────────────────
    "CUSTOM SSH Brute Force":   12,   # ≥ 5 SSH auth attempts in 60 s
    "CUSTOM ICMP Flood":        10,   # ≥ 50 ICMP packets in 5 s
    "CUSTOM FTP Brute Force":   10,   # ≥ 5 FTP auth attempts in 30 s
    "ET DOS":                    8,   # Emerging Threats denial-of-service
    # ── Medium severity ───────────────────────────────────────────────────────
    "CUSTOM HTTP Admin Probe":   7,   # /admin path probe
    "CUSTOM Nmap Port Scan":     5,   # SYN burst suggesting port scan
    # ── Low severity ─────────────────────────────────────────────────────────
    "ET SCAN":                   3,   # Generic scan activity
}


# ══════════════════════════════════════════════════════════════════════════════
# THREAT INTEL FEED PARAMETERS
# ══════════════════════════════════════════════════════════════════════════════

class ThreatIntel:
    """Parameters for the live IoC feed updater."""

    # Starting Suricata SID for auto-generated threat-intel rules.
    # Must not overlap with custom.rules (9000000+) or ET rules (< 3000000).
    BASE_SID: int = 8_000_000

    # Maximum IPs to pull from AbuseIPDB per update cycle.
    ABUSEIPDB_LIMIT: int = 200

    # Minimum AbuseIPDB confidence score (0–100) for inclusion.
    ABUSEIPDB_MIN_CONFIDENCE: int = 90

    # Maximum OTX pulses to pull per update cycle.
    OTX_PULSE_LIMIT: int = 20

    # Feodo Tracker CSV column index containing the IP address (0-based).
    FEODO_IP_COLUMN: int = 1

    # HTTP User-Agent sent with all outbound requests.
    USER_AGENT: str = "HomeSOC-ThreatIntel/1.0"
