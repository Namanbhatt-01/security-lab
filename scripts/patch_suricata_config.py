#!/usr/bin/env python3
"""
scripts/patch_suricata_config.py
=================================
One-time setup script: patches ``/opt/homebrew/etc/suricata/suricata.yaml``
so Suricata is configured correctly for the HomeSOC lab on an M1 Mac.

Run this **once** after initial Homebrew installation of Suricata::

    sudo python3 scripts/patch_suricata_config.py

What it changes
---------------
1. **HOME_NET** — set to cover the en0 hotspot subnet + loopback.
2. **Interface** — set to ``en0`` for both af-packet and pcap capture modes.
3. **eve-log** — enabled (JSON structured alert output; tailed by threat_engine).
4. **fast.log** — enabled (plain-text alert log; useful for live terminal tailing).
5. **Rule paths** — appends the HomeSOC custom and threat-intel rule files.
6. **Intel stub** — creates an empty threat-intel.rules file so Suricata
   does not fail on startup before the first ``make update-intel`` run.

Validation
----------
After running this script, verify the patched config is valid::

    sudo suricata -c /opt/homebrew/etc/suricata/suricata.yaml -T
    # Expected output: "Configuration provided was successfully loaded."
"""

import re
import sys
from pathlib import Path

# ── Paths ─────────────────────────────────────────────────────────────────────
SURICATA_YAML  = Path("/opt/homebrew/etc/suricata/suricata.yaml")
CUSTOM_RULES   = Path.home() / "security-lab" / "config" / "suricata" / "custom.rules"
INTEL_RULES    = Path("/opt/homebrew/etc/suricata/rules/threat-intel.rules")

# ── Guard ─────────────────────────────────────────────────────────────────────
if not SURICATA_YAML.exists():
    print(f"[!] Suricata config not found: {SURICATA_YAML}")
    print("    Install via: brew install suricata")
    sys.exit(1)

content  = SURICATA_YAML.read_text()
original = content

print(f"\nPatching: {SURICATA_YAML}\n{'─' * 60}")

# ── 1. HOME_NET ───────────────────────────────────────────────────────────────
content = re.sub(
    r'HOME_NET:.*',
    'HOME_NET: "[10.224.34.0/24, 127.0.0.0/8, 192.168.0.0/16]"',
    content,
)
print("✅ HOME_NET        → 10.224.34.0/24 | 127.0.0.0/8 | 192.168.0.0/16")

# ── 2. af-packet interface ────────────────────────────────────────────────────
content = re.sub(
    r'(af-packet:\s*\n\s*-\s*interface:\s*)\S+',
    r'\g<1>en0',
    content,
)
print("✅ af-packet iface → en0")

# ── 3. pcap interface (fallback) ──────────────────────────────────────────────
content = re.sub(
    r'(pcap:\s*\n\s*-\s*interface:\s*)\S+',
    r'\g<1>en0',
    content,
)
print("✅ pcap iface      → en0")

# ── 4. eve-log ────────────────────────────────────────────────────────────────
content = re.sub(
    r'(- eve-log:\s*\n\s*)enabled:\s*\w+',
    r'\g<1>enabled: yes',
    content,
)
print("✅ eve-log         → enabled")

# ── 5. fast.log ───────────────────────────────────────────────────────────────
content = re.sub(
    r'(- fast:\s*\n\s*)enabled:\s*\w+',
    r'\g<1>enabled: yes',
    content,
)
print("✅ fast.log        → enabled")

# ── 6. Rule paths ─────────────────────────────────────────────────────────────
# Strategy:
#   a) Remove ANY old/stale custom.rules line (old path from before restructure
#      was: ~/security-lab/suricata/custom.rules — now it's config/suricata/).
#   b) Insert the canonical paths if they are not already present.
custom_str = str(CUSTOM_RULES)
intel_str  = str(INTEL_RULES)

OLD_CUSTOM = str(Path.home() / "security-lab" / "suricata" / "custom.rules")

# Remove the stale old path if present (idempotent — does nothing if absent).
if OLD_CUSTOM in content:
    content = re.sub(rf'^\s*-\s*{re.escape(OLD_CUSTOM)}\s*\n', '', content, flags=re.MULTILINE)
    print(f"🧹 Removed stale path: {OLD_CUSTOM}")

if custom_str not in content:
    if "rule-files:" in content:
        content = re.sub(
            r'(rule-files:\s*\n(?:\s*-.*\n)*)',
            lambda m: m.group(0).rstrip() + f"\n  - {custom_str}\n  - {intel_str}\n",
            content,
            count=1,
        )
        print(f"✅ custom.rules    → {custom_str}")
        print(f"✅ threat-intel    → {intel_str}")
    else:
        print("[!] Could not locate rule-files: section — add rule paths manually.")
else:
    # Canonical custom path present — ensure intel path is also there.
    if intel_str not in content:
        content = content.replace(
            custom_str,
            f"{custom_str}\n  - {intel_str}",
        )
        print(f"✅ threat-intel    → {intel_str} (added alongside existing custom.rules)")
    else:
        print("✅ Rule paths      → already configured correctly")

# ── 7. Write patched config ───────────────────────────────────────────────────
if content != original:
    SURICATA_YAML.write_text(content)
    print(f"\n✅ Patched: {SURICATA_YAML}")
else:
    print("\n⚠️  No changes written — config already looks correct.")

# ── 8. Create empty threat-intel stub ─────────────────────────────────────────
# Suricata will refuse to start if a rule-file path does not exist.
INTEL_RULES.parent.mkdir(parents=True, exist_ok=True)
if not INTEL_RULES.exists():
    INTEL_RULES.write_text(
        "# HomeSOC Threat Intelligence Rules\n"
        "# Auto-populated by: python3 -m engine.threat_intel_updater\n"
        "# Run `make update-intel` to populate this file.\n"
    )
    print(f"✅ Created stub:   {INTEL_RULES}")

print("\n─── Validation ─────────────────────────────────────────────────────────")
print("Run to verify the patched config is valid:")
print(f"  sudo suricata -c {SURICATA_YAML} -T")
print("  (expected: 'Configuration provided was successfully loaded.')\n")
