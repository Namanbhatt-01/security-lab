# ══════════════════════════════════════════════════════════════════════════════
# HomeSOC Lab — Makefile
# ══════════════════════════════════════════════════════════════════════════════
#
# This Makefile is the single entry point for all lab operations.
# Run `make help` to see all available targets.
#
# Usage:
#   make setup          # first-time setup (install deps, patch Suricata)
#   make start          # start all services
#   make stop           # stop all services
#   make attack         # run attack simulation against your own machine
#   make engine         # run threat engine in foreground (for development)
#   make update-intel   # pull live IoC feeds → Suricata rules
#   make test-telegram  # send a Telegram smoke-test message
#   make status         # check which services are running
#   make flush-blocks   # clear pf blocklist
#   make clean          # remove all runtime artefacts (logs, .db files)
# ══════════════════════════════════════════════════════════════════════════════

.PHONY: help setup start stop attack engine update-intel test-telegram status flush-blocks clean

LAB_DIR   := $(shell pwd)
VENV      := $(LAB_DIR)/.venv
PYTHON    := $(VENV)/bin/python3   # always use the venv — has requests installed
IFACE     := en0

# ── Default target ─────────────────────────────────────────────────────────────
help:
	@echo ""
	@echo "  HomeSOC Lab — Make Targets"
	@echo "  ─────────────────────────────────────────────────────────────"
	@echo "  make setup           First-time setup: install Homebrew deps"
	@echo "  make start           Start all services"
	@echo "  make stop            Stop all services"
	@echo "  make status          Show running HomeSOC processes"
	@echo "  make attack          Run attack simulation (self-target)"
	@echo "  make engine          Run threat engine in foreground (dev mode)"
	@echo "  make update-intel    Pull live IoC feeds → Suricata rules"
	@echo "  make test-telegram   Send a Telegram smoke-test message"
	@echo "  make flush-blocks    Clear the pf firewall blocklist"
	@echo "  make clean           Remove runtime artefacts (logs, .db files)"
	@echo "  ─────────────────────────────────────────────────────────────"
	@echo ""

# ── First-time setup ──────────────────────────────────────────────────────────
setup:
	@echo "→ Installing Homebrew packages …"
	brew install suricata zeek fluent-bit nmap hydra || true
	@echo "→ Creating Python virtual environment …"
	python3 -m venv $(VENV)
	@echo "→ Installing Python dependencies …"
	$(PYTHON) -m pip install -r engine/requirements.txt
	@echo "→ Patching Suricata config …"
	sudo $(PYTHON) scripts/patch_suricata_config.py
	@echo "→ Creating log directory …"
	mkdir -p logs/zeek
	@echo ""
	@echo "✅ Setup complete.  Next steps:"
	@echo "   1. cp .env.example .env  &&  vim .env   # add API keys"
	@echo "   2. make update-intel                    # pull threat intel"
	@echo "   3. make start                           # start the lab"
	@echo ""

# ── Lab lifecycle ─────────────────────────────────────────────────────────────
start:
	bash scripts/start-lab.sh

stop:
	bash scripts/stop-lab.sh

# ── Attack simulation ─────────────────────────────────────────────────────────
attack:
	bash scripts/simulate-attacks.sh

# ── Engine (foreground — useful during development) ───────────────────────────
engine:
	$(PYTHON) -m engine.threat_engine

# ── Threat intelligence ───────────────────────────────────────────────────────
update-intel:
	$(PYTHON) -m engine.threat_intel_updater

# ── Telegram smoke test ───────────────────────────────────────────────────────
test-telegram:
	$(PYTHON) -m engine.telegram_alert

# ── Service status ─────────────────────────────────────────────────────────────
status:
	@echo ""
	@echo "  HomeSOC Service Status"
	@echo "  ─────────────────────────────────────────────────────────────"
	@pgrep -x suricata    > /dev/null && echo "  ✅ Suricata      running" || echo "  ─  Suricata      stopped"
	@pgrep -x zeek        > /dev/null && echo "  ✅ Zeek          running" || echo "  ─  Zeek          stopped"
	@pgrep -x fluent-bit  > /dev/null && echo "  ✅ Fluent Bit    running" || echo "  ─  Fluent Bit    stopped"
	@docker ps --filter name=homesoc-loki    --format "  ✅ Loki          running" 2>/dev/null || echo "  ─  Loki          stopped"
	@docker ps --filter name=homesoc-grafana --format "  ✅ Grafana       running" 2>/dev/null || echo "  ─  Grafana       stopped"
	@pgrep -f "engine.threat_engine" > /dev/null && echo "  ✅ Threat Engine running" || echo "  ─  Threat Engine stopped"
	@echo "  ─────────────────────────────────────────────────────────────"
	@echo ""

# ── pf firewall ───────────────────────────────────────────────────────────────
flush-blocks:
	$(PYTHON) -m engine.ip_blocker flush

# ── Cleanup ───────────────────────────────────────────────────────────────────
clean:
	@echo "Removing runtime artefacts …"
	rm -f /tmp/flb_*.db /tmp/flb.log /tmp/zeek.log /tmp/threat_engine.log \
	       /tmp/threat_intel.log /tmp/nmap_scan.txt /tmp/ssh_wordlist.txt
	find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	@echo "✅ Done"
