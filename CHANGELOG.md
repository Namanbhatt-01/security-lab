# Changelog

All notable changes to HomeSOC are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [1.2.0] — 2026-04-28

### Fixed
- **Suricata blind to local attack simulations** — added `-i lo0` to `start-lab.sh` so Suricata inspects local macOS loopback traffic in addition to the physical `en0` interface.
- **Suricata 8.x daemon flag removal** — updated `start-lab.sh` to use `-D` instead of the deprecated `--daemon` flag.
- **Suricata multi-line rules parsing error** — flattened all rules in `custom.rules` to strictly single-line formats, resolving critical `Signature missing required value "sid"` errors.
- **Threat Intel rules parsing CSV headers** — added `ipaddress` validation to `threat_intel_updater.py` to silently drop non-IP strings (like `dst_ip` from the Feodo CSV header) preventing literal strings from breaking Suricata rules.
- **Loki crash loop on startup** — removed the invalid `grpc_server_reflection_enabled` field from `docker/loki/loki-config.yaml`.
- **System-wide pip install restrictions (PEP 668)** — updated the `Makefile` `setup` target to automatically provision a `.venv` virtual environment to prevent Homebrew Python installation conflicts.
- **`alerted` set never populated** — `alerted.add(src)` was missing after
  sending a Telegram warning, causing duplicate alerts on every subsequent
  event from the same IP.  Fixed in `engine/threat_engine.py`.
- **Zeek logs not reaching Loki** — `start-lab.sh` launched Zeek from `$HOME`
  (scattering logs into `~/`), but Fluent Bit watched `logs/zeek/`.  Fixed by
  using Zeek's `-e <dir>` flag to write all logs into the canonical directory.
- **No IP validation before pfctl** — `src_ip` from `eve.json` was passed
  directly to `pfctl` without validation.  Fixed with `ipaddress.ip_address()`
  in `engine/ip_blocker.py`.

### Added
- **`engine/config.py`** — single source of truth for all constants
  (thresholds, paths, timing, attack scores, threat-intel parameters).
- **`engine/env_loader.py`** — shared `.env` parser; no duplicate code across modules.
- **`engine/__init__.py`** — proper Python package with version string.
- **`Makefile`** — `make start`, `make stop`, `make attack`, `make status`,
  `make update-intel`, `make test-telegram`, `make flush-blocks`, `make clean`.
- **Grafana auto-provisioning** — `docker/grafana/provisioning/datasources/loki.yaml`
  so the Loki datasource is created automatically on first run.
- **Docker healthchecks** — both Loki and Grafana have `healthcheck` directives;
  Grafana waits for Loki to be healthy before starting.
- **URL-encoded path traversal rule** — `sid:9000007` catches `%2e%2e` sequences
  that the previous literal-only rule (`../`) missed.
- **Outbound threat-intel rules** — each IoC now generates both an inbound and
  an outbound Suricata rule, detecting C2 beaconing from compromised hosts.
- **IP deduplication** in `threat_intel_updater.py` — IPs appearing in multiple
  feeds produce a single Suricata rule, not duplicates.
- **Zeek ssl.log** forwarded to Loki via Fluent Bit.

### Changed
- Project restructured: `python-engine/` → `engine/`, `suricata/` → `config/suricata/`,
  `fluent-bit/` → `config/fluent-bit/`, Loki config moved to `docker/loki/`.
- All Python modules now use `stdlib logging` instead of bare `print()`.
- Grafana admin credentials now sourced from `.env` (`GRAFANA_USER` / `GRAFANA_PASSWORD`).
- `stop-lab.sh` stops services in reverse startup order with per-service status lines.
- `simulate-attacks.sh` adds `command -v hydra` guard (warns if not installed instead of crashing).

---

## [1.1.0] — 2026-04-24

### Added
- Python Threat Engine: real-time Suricata eve.json tailing, per-IP scoring,
  Telegram alerting, macOS pf auto-blocking.
- Threat Intel Updater: AlienVault OTX + AbuseIPDB + Feodo Tracker → Suricata rules.
- Fluent Bit → Loki pipeline for Suricata and Zeek logs.
- Grafana dashboard on Docker (Loki datasource).
- Attack simulation script: ICMP flood, SYN flood, Nmap scan, SSH brute force,
  HTTP admin probe, path traversal.

---

## [1.0.0] — 2026-04-23

### Added
- Initial HomeSOC lab: Suricata IDS + Zeek NSM on Apple Silicon M1.
- Custom Suricata rules (ICMP flood, SYN scan, SSH/FTP brute force, HTTP probes).
- Shell startup / shutdown scripts.
