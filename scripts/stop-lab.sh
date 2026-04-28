#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
# HomeSOC Lab — Shutdown Script
# ══════════════════════════════════════════════════════════════════════════════
#
# Usage:
#   bash scripts/stop-lab.sh
#   make stop
#
# Stops all HomeSOC services in reverse startup order:
#   5. Threat Engine → 4. Loki + Grafana → 3. Fluent Bit → 2. Zeek → 1. Suricata
#
# Note on pf blocklist:
#   IPs added by the Threat Engine remain in the pf blocklist until reboot OR
#   until you explicitly flush them:
#     sudo pfctl -t blocklist -T flush
#   Run `python3 -m engine.ip_blocker flush` for a friendlier interface.
# ══════════════════════════════════════════════════════════════════════════════

set -uo pipefail   # unset-variable check + pipe failure; intentionally no -e
                   # so one failed pkill does not abort the rest of the cleanup

LAB_DIR="$HOME/security-lab"

echo ""
echo "🛑 Stopping HomeSOC Lab …"
echo ""

# ── 5. Threat Engine ──────────────────────────────────────────────────────────
if pkill -f "engine.threat_engine" 2>/dev/null; then
    echo "  ✅ Threat Engine stopped"
else
    echo "  ─  Threat Engine was not running"
fi

# ── 4. Loki + Grafana ─────────────────────────────────────────────────────────
if cd "$LAB_DIR/docker" && docker compose down 2>/dev/null; then
    echo "  ✅ Loki + Grafana stopped"
else
    echo "  ─  Docker stack was not running"
fi
cd "$LAB_DIR"

# ── 3. Fluent Bit ─────────────────────────────────────────────────────────────
if pkill -x fluent-bit 2>/dev/null; then
    echo "  ✅ Fluent Bit stopped"
else
    echo "  ─  Fluent Bit was not running"
fi

# ── 2. Zeek ───────────────────────────────────────────────────────────────────
if sudo pkill -x zeek 2>/dev/null; then
    echo "  ✅ Zeek stopped"
else
    echo "  ─  Zeek was not running"
fi

# ── 1. Suricata ───────────────────────────────────────────────────────────────
# Try graceful shutdown via suricatasc first; fall back to SIGTERM.
if sudo suricatasc -c shutdown 2>/dev/null; then
    echo "  ✅ Suricata stopped (graceful)"
elif sudo pkill -x suricata 2>/dev/null; then
    echo "  ✅ Suricata stopped (SIGTERM)"
else
    echo "  ─  Suricata was not running"
fi

echo ""
echo "✅ All HomeSOC services stopped."
echo ""
echo "  pf blocklist is still active until reboot."
echo "  To clear it now:  python3 -m engine.ip_blocker flush"
echo ""
