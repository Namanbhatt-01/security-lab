# ══════════════════════════════════════════════════════════════════════════════
# HomeSOC — Zeek Local Policy
# ══════════════════════════════════════════════════════════════════════════════
#
# This file is loaded by Zeek at startup via:
#   zeek -i en0 -e $ZEEK_LOG_DIR /opt/homebrew/share/zeek/site/local.zeek
#
# The default local.zeek in /opt/homebrew/share/zeek/site/ already loads the
# standard framework scripts (conn, dns, http, ssl, files, etc.).
# This file extends it with HomeSOC-specific policy.
#
# Docs: https://docs.zeek.org/en/master/script-reference/
# ══════════════════════════════════════════════════════════════════════════════

# Load the standard Zeek site policy (conn, dns, http, ssl, files, notices …).
@load /opt/homebrew/share/zeek/site/local.zeek


# ── SSH connection logging ─────────────────────────────────────────────────────
# Enables detailed SSH metadata logging (auth attempts, client/server banners).
# Essential for correlating Suricata SSH brute-force alerts with Zeek context.
@load protocols/ssh


# ── FTP command logging ────────────────────────────────────────────────────────
@load protocols/ftp
