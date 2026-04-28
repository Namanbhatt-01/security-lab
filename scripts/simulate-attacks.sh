#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
# HomeSOC Lab — Attack Simulation Script
# ══════════════════════════════════════════════════════════════════════════════
#
# Usage:
#   bash scripts/simulate-attacks.sh [target_ip]
#   make attack                              # uses your en0 IP automatically
#
# Simulates 6 real-world attack vectors against the target IP:
#   1. ICMP Flood      (DoS)
#   2. TCP SYN Flood   (DoS)
#   3. Nmap Port Scan  (Recon)
#   4. SSH Brute Force (Credential attack — uses hydra)
#   5. HTTP Admin Probe           (Web recon)
#   6. HTTP Path Traversal        (Web attack — literal + URL-encoded)
#
# Prerequisites (install via Homebrew):
#   brew install nmap hydra
#   (nmap provides nping; hydra provides the SSH brute-force capability)
#
# Expected results:
#   • All 6 attack types generate Suricata alerts (check fast.log + Grafana)
#   • SSH Brute Force and ICMP Flood will trigger Telegram alerts
#   • Once cumulative score ≥ 30, the source IP is auto-blocked via pf
#
# Safety:
#   All attacks target your own machine (en0 IP).  Do not run against
#   infrastructure you do not own.
# ══════════════════════════════════════════════════════════════════════════════

set -uo pipefail

# ── Target ────────────────────────────────────────────────────────────────────
export PATH="/opt/homebrew/bin:$PATH"
TARGET="${1:-$(ipconfig getifaddr en0 2>/dev/null || echo "127.0.0.1")}"

# ── Banner ────────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║           🎯  HomeSOC Attack Simulation                  ║"
echo "╠══════════════════════════════════════════════════════════╣"
echo "║  Target  : $TARGET                                      ║"
echo "║  Grafana : http://localhost:3000                         ║"
echo "║  fast.log: tail -f /opt/homebrew/var/log/suricata/fast.log ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
echo "  Starting in 3 seconds … (Ctrl-C to abort)"
sleep 3

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 1 — ICMP Flood (DoS)
# ══════════════════════════════════════════════════════════════════════════════
# Sends 300 ICMP echo requests at 100 pps.
# Suricata rule: sid:9000001 — threshold ≥ 50 ICMP packets in 5 s
echo ""
echo "═══ [1/6] ICMP Flood (DoS) ════════════════════════════════"
echo "  nping --icmp 300 packets @ 100 pps → $TARGET"
sudo nping --icmp -c 300 --rate 100 "$TARGET" 2>/dev/null
echo "  ✅ Done"
sleep 3

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 2 — TCP SYN Flood (DoS)
# ══════════════════════════════════════════════════════════════════════════════
# Sends 500 SYN packets to port 80 at 200 pps.
# Suricata rule: sid:9000002 — threshold ≥ 15 SYN packets in 3 s
echo ""
echo "═══ [2/6] TCP SYN Flood (DoS) ═════════════════════════════"
echo "  nping --tcp SYN 500 packets @ 200 pps → $TARGET:80"
sudo nping --tcp -p 80 --flags SYN -c 500 --rate 200 "$TARGET" 2>/dev/null
echo "  ✅ Done"
sleep 3

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 3 — Nmap Stealth Port Scan (Recon)
# ══════════════════════════════════════════════════════════════════════════════
# Half-open SYN scan of top 1000 ports (aggressive timing T4).
# Results written to /tmp/nmap_scan.txt for review.
echo ""
echo "═══ [3/6] Nmap Stealth Port Scan (Recon) ══════════════════"
echo "  nmap -sS -T4 --top-ports 1000 $TARGET"
nmap -sS -T4 --top-ports 1000 "$TARGET" -oN /tmp/nmap_scan.txt 2>/dev/null
echo "  ✅ Done  |  results → /tmp/nmap_scan.txt"
sleep 3

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 4 — SSH Brute Force (Credential Attack)
# ══════════════════════════════════════════════════════════════════════════════
# Tries 14 common passwords for the 'admin' account.
# Suricata rule: sid:9000003 — threshold ≥ 5 SSH connections in 60 s
# Note: hydra must be installed (brew install hydra).
echo ""
echo "═══ [4/6] SSH Brute Force (Credential Attack) ══════════════"
echo "  hydra -l admin -P <wordlist> ssh://$TARGET"

cat > /tmp/ssh_wordlist.txt << 'WORDLIST'
password
123456
admin
root
qwerty
letmein
welcome
monkey
dragon
master
password123
admin123
test
guest
WORDLIST

if command -v hydra &>/dev/null; then
    hydra \
        -l admin \
        -P /tmp/ssh_wordlist.txt \
        "ssh://${TARGET}" \
        -t 4 -W 1 -f 2>/dev/null | tail -5 || true
    echo "  ✅ Done  |  login attempts logged by Suricata + Zeek ssh.log"
else
    echo "  ⚠️  hydra not installed — skipping (brew install hydra)"
fi
sleep 3

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 5 — HTTP Admin Path Probe (Web Recon)
# ══════════════════════════════════════════════════════════════════════════════
# Probes common admin and sensitive paths.
# Suricata rule: sid:9000005 — content "/admin" in http.uri
echo ""
echo "═══ [5/6] HTTP Admin Path Probe (Web Recon) ════════════════"
for path in /admin /admin/login /wp-admin /phpmyadmin /.env /config /api/v1/admin; do
    code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 2 "http://$TARGET$path" 2>/dev/null)
    printf "  HTTP %-3s → %s\n" "$code" "$path"
done
echo "  ✅ Done"
sleep 2

# ══════════════════════════════════════════════════════════════════════════════
# ATTACK 6 — HTTP Path Traversal (Web Attack)
# ══════════════════════════════════════════════════════════════════════════════
# Tests both literal and URL-encoded traversal sequences.
# Suricata rule: sid:9000006 (literal "../") + sid:9000007 (encoded "%2e%2e")
echo ""
echo "═══ [6/6] HTTP Path Traversal (Web Attack) ═════════════════"
for path in "/../etc/passwd" "/../../etc/shadow" "/%2e%2e%2fetc%2fpasswd" "/%252e%252e%252fetc%252fpasswd"; do
    code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 2 "http://$TARGET$path" 2>/dev/null)
    printf "  HTTP %-3s → %s\n" "$code" "$path"
done
echo "  ✅ Done"

# ══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ══════════════════════════════════════════════════════════════════════════════
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  ✅ Attack simulation complete!                          ║"
echo "╠══════════════════════════════════════════════════════════╣"
echo "║  Expected Suricata detections:                           ║"
echo "║    sid:9000001  ICMP Flood       → alert + Telegram     ║"
echo "║    sid:9000002  SYN Flood        → alert                ║"
echo "║    sid:9000002  Port Scan        → alert                ║"
echo "║    sid:9000003  SSH Brute Force  → alert + Telegram     ║"
echo "║    sid:9000005  HTTP Admin Probe → alert                ║"
echo "║    sid:9000006  Path Traversal   → alert                ║"
echo "║    sid:9000007  Encoded Traversal→ alert                ║"
echo "╠══════════════════════════════════════════════════════════╣"
echo "║  📊 Grafana  →  http://localhost:3000                   ║"
echo "║  📱 Telegram →  check your phone for alerts             ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
