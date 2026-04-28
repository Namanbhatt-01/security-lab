#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
# HomeSOC Lab — Master Startup Script
# ══════════════════════════════════════════════════════════════════════════════
#
# Usage:
#   bash scripts/start-lab.sh          # normal start
#   make start                         # via Makefile
#
# What this script does (in order):
#   1. Suricata IDS   — signature-based packet inspection
#   2. Zeek NSM       — protocol analysis & connection metadata
#   3. Fluent Bit     — log forwarding from Suricata + Zeek → Loki
#   4. Loki + Grafana — Docker-based log storage & dashboard
#   5. Threat Engine  — Python scoring / alerting / auto-blocking loop
#
# Prerequisites:
#   brew install suricata zeek fluent-bit nmap hydra
#   pip install -r engine/requirements.txt
#   cp .env.example .env && vim .env      # fill in API keys + Telegram creds
#   sudo python3 scripts/patch_suricata_config.py
#
# Logs:
#   Suricata  →  /opt/homebrew/var/log/suricata/
#   Zeek      →  ~/security-lab/logs/zeek/
#   Fluent Bit→  /tmp/flb.log
#   Engine    →  /tmp/threat_engine.log
# ══════════════════════════════════════════════════════════════════════════════

set -uo pipefail   # unset-variable + pipe-failure checks; -e removed so one slow
                   # docker start doesn't abort the remaining steps

# ── Configuration ─────────────────────────────────────────────────────────────
IFACE="en0"
LAB_DIR="$HOME/security-lab"
SURICATA_CONF="/opt/homebrew/etc/suricata/suricata.yaml"
SURICATA_LOG="/opt/homebrew/var/log/suricata"
ZEEK_LOG_DIR="$LAB_DIR/logs/zeek"      # canonical — must match config/fluent-bit/fluent-bit.conf
FLB_CONF="$LAB_DIR/config/fluent-bit/fluent-bit.conf"
MAC_IP=$(ipconfig getifaddr "$IFACE" 2>/dev/null || echo "127.0.0.1")

# ── Load environment variables ─────────────────────────────────────────────────
if [[ -f "$LAB_DIR/.env" ]]; then
    # shellcheck disable=SC2046  # intentional word-splitting for export
    export $(grep -v '^#' "$LAB_DIR/.env" | xargs) 2>/dev/null || true
fi

# ── Banner ────────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║              🛡️  HomeSOC Lab — Starting                  ║"
echo "╠══════════════════════════════════════════════════════════╣"
echo "║  Interface  : $IFACE                                     ║"
echo "║  Host IP    : $MAC_IP                                    ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ══════════════════════════════════════════════════════════════════════════════
# STEP 1 — Suricata IDS
# ══════════════════════════════════════════════════════════════════════════════
echo "→ [1/5] Suricata IDS"
mkdir -p "$SURICATA_LOG"

if pgrep -x suricata > /dev/null 2>&1; then
    echo "       ⚠️  Already running — skipping"
else
    sudo suricata \
        -c "$SURICATA_CONF" \
        -i "$IFACE" \
        -i "lo0" \
        -D \
        -l "$SURICATA_LOG"
    # Note: Suricata 8.x uses -D for daemon mode; --daemon was removed in 8.0
    sleep 2
    echo "       ✅ Running  |  logs → $SURICATA_LOG/eve.json"
fi

# ══════════════════════════════════════════════════════════════════════════════
# STEP 2 — Zeek NSM
# ══════════════════════════════════════════════════════════════════════════════
# -e <dir> tells Zeek to write all log files into the canonical directory that
# Fluent Bit is configured to tail (config/fluent-bit/fluent-bit.conf).
# Do NOT use `cd $HOME` workaround — that scatters logs into $HOME and
# makes them invisible to Fluent Bit.
echo "→ [2/5] Zeek NSM"
mkdir -p "$ZEEK_LOG_DIR"

if pgrep -x zeek > /dev/null 2>&1; then
    echo "       ⚠️  Already running — skipping"
else
    sudo /opt/homebrew/bin/zeek \
        -i  "$IFACE" \
        -e  "$ZEEK_LOG_DIR" \
        /opt/homebrew/share/zeek/site/local.zeek \
        > /tmp/zeek.log 2>&1 &
    echo "       ✅ Running (PID: $!)  |  logs → $ZEEK_LOG_DIR"
fi

# ══════════════════════════════════════════════════════════════════════════════
# STEP 3 — Fluent Bit log forwarder
# ══════════════════════════════════════════════════════════════════════════════
echo "→ [3/5] Fluent Bit"

if pgrep -x fluent-bit > /dev/null 2>&1; then
    echo "       ⚠️  Already running — skipping"
else
    /opt/homebrew/bin/fluent-bit \
        -c "$FLB_CONF" \
        > /tmp/flb.log 2>&1 &
    echo "       ✅ Running (PID: $!)  |  forwarding to Loki :3100"
fi

# ══════════════════════════════════════════════════════════════════════════════
# STEP 4 — Loki + Grafana (Docker / OrbStack)
# ══════════════════════════════════════════════════════════════════════════════
echo "→ [4/5] Loki + Grafana (Docker)"
cd "$LAB_DIR/docker"
docker compose up -d --quiet-pull 2>/dev/null
cd "$LAB_DIR"
echo "       ✅ Grafana  →  http://localhost:3000  (${GRAFANA_USER:-admin} / ${GRAFANA_PASSWORD:-seclab2025})"
echo "          Loki API →  http://localhost:3100"

# ══════════════════════════════════════════════════════════════════════════════
# STEP 5 — Python Threat Engine
# ══════════════════════════════════════════════════════════════════════════════
echo "→ [5/5] Threat Engine"

if pgrep -f "engine.threat_engine" > /dev/null 2>&1; then
    echo "       ⚠️  Already running — skipping"
else
    "$LAB_DIR/.venv/bin/python3" -m engine.threat_engine \
        > /tmp/threat_engine.log 2>&1 &
    echo "       ✅ Running (PID: $!)  |  log → /tmp/threat_engine.log"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  🎛️  Grafana        →  http://localhost:3000             ║"
echo "║  📊  Loki API       →  http://localhost:3100             ║"
echo "║  📱  Telegram       →  Active (check your phone)        ║"
echo "║  🧠  Threat Intel   →  Cron every 6 h (make update-intel)║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
echo "  Useful commands:"
echo "    tail -f $SURICATA_LOG/fast.log       # live Suricata alerts"
echo "    tail -f /tmp/threat_engine.log       # engine scoring"
echo "    bash scripts/simulate-attacks.sh     # run attack simulation"
echo "    make stop                            # shut everything down"
echo ""
