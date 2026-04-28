# HomeSOC — Network Security Monitoring Lab 🛡️

> A full-stack, open-source Security Operations Centre (SOC) lab engineered
> entirely on an Apple Silicon M1 MacBook (8 GB RAM).
> Zero virtual machines. Zero cloud dependencies. Zero cost.
> Real attack traffic. Real threat intelligence. Real detections.

<p align="center">
  <img src="architecture.png" alt="HomeSOC Architecture Diagram" width="800">
</p>

**Built to demonstrate production-grade NSM skills without a rack of servers.**

---

## Table of Contents

1. [What This Lab Does](#1-what-this-lab-does)
2. [Why Each Tool Was Chosen](#2-why-each-tool-was-chosen)
3. [Architecture Deep-Dive](#3-architecture-deep-dive)
4. [The Python Threat Engine](#4-the-python-threat-engine)
5. [Live Threat Intelligence Pipeline](#5-live-threat-intelligence-pipeline)
6. [Detection Coverage](#6-detection-coverage)
7. [Project Structure](#7-project-structure)
8. [Prerequisites](#8-prerequisites)
9. [Setup Guide](#9-setup-guide)
10. [Make Reference](#10-make-reference)
11. [Running an Attack Simulation](#11-running-an-attack-simulation)
12. [Reading the Logs](#12-reading-the-logs)
13. [Resource Usage](#13-resource-usage)
14. [Research Papers](#14-research-papers)

---

## 1. What This Lab Does

HomeSOC is a fully operational Network Security Monitoring environment that:

- **Captures all network traffic** on `en0` (Wi-Fi / mobile hotspot) in real time.
- **Detects intrusion attempts** using Suricata signature-based IDS and custom rules.
- **Analyses protocol behaviour** using Zeek, generating structured logs for DNS, HTTP, TLS, SSH, FTP, and connection-level metadata.
- **Scores each source IP** by cumulative attack severity using a custom Python scoring engine.
- **Sends mobile push alerts** via Telegram the moment a threat crosses a configurable threshold.
- **Automatically blocks** malicious IPs at the OS firewall level (macOS `pf`) with no human intervention.
- **Updates threat intelligence** every 6 hours by pulling live IoC feeds from AlienVault OTX, AbuseIPDB, and Feodo Tracker, converting them to Suricata rules and hot-reloading the engine — zero downtime.
- **Visualises all security events** in a Grafana dashboard backed by Loki log storage.

Everything runs in a single-machine environment on hardware most security engineers already own.

---

## 2. Why Each Tool Was Chosen

| Tool | Why This Tool | Why Not an Alternative |
|------|--------------|------------------------|
| **Suricata 7.x** | ARM64 native via Homebrew; multi-threaded; supports `eve.json` structured output; hot-reloadable rules | Snort 3 is heavier; not ARM64-native via Homebrew |
| **Zeek 6.x** | Protocol-aware logging (DNS, HTTP, TLS, SSH); generates structured TSV logs per protocol; scriptable policy engine | Arkime requires Elasticsearch; far heavier for a solo machine |
| **Fluent Bit** | Extremely low RAM footprint (~5 MB); native ARM64; tracks log file positions across restarts via SQLite | Logstash uses ~300 MB RAM; overkill for this stack |
| **Loki** | Log aggregation that works like Prometheus — label-indexed, not full-text-indexed; much lower RAM than Elasticsearch | Elasticsearch uses > 2 GB RAM alone; incompatible with 8 GB budget |
| **Grafana** | First-class Loki datasource; ARM64 Docker image available; provisioning via YAML files | Kibana only works with Elasticsearch |
| **macOS pf** | Built into macOS; zero install; persists until reboot; manipulable from Python subprocess without additional libraries | `ipfw` is deprecated; `Little Snitch` is not scriptable |
| **Python 3.12 (stdlib only for alerting)** | `telegram_alert.py` uses only `urllib`, `ssl`, `json` — no pip dependency on the critical alert path means no dependency-update risk breaking detections | `python-telegram-bot` library adds transitive deps and async complexity |

---

## 3. Architecture Deep-Dive

```
┌────────────────────────────────────────────────────────────────────────────┐
│                         Network Traffic  (en0)                             │
└──────────────────────────────┬─────────────────────────────────────────────┘
                               │  raw packets
              ┌────────────────┴─────────────────┐
              │                                  │
              ▼                                  ▼
  ┌───────────────────────┐          ┌───────────────────────┐
  │    Suricata 7.x IDS   │          │      Zeek 6.x NSM     │
  │  ┌─────────────────┐  │          │  ┌─────────────────┐  │
  │  │ custom.rules    │  │          │  │ conn.log        │  │
  │  │ threat-intel    │  │          │  │ dns.log         │  │
  │  │ ET ruleset      │  │          │  │ http.log        │  │
  │  └────────┬────────┘  │          │  │ ssl.log         │  │
  │           │ eve.json  │          │  └────────┬────────┘  │
  └───────────┼───────────┘          └───────────┼───────────┘
              │                                  │
              │        ┌─────────────────────────┘
              │        │  Zeek log files
              ▼        ▼
  ┌────────────────────────────────────┐
  │           Fluent Bit               │   tail + parse + forward
  │  DB-tracked per-file offsets       │   survives restarts
  └──────────────────┬─────────────────┘
                     │ JSON streams
                     ▼
  ┌────────────────────────────────────┐
  │         Loki  :3100  (Docker)      │   label-indexed log storage
  └──────────────────┬─────────────────┘
                     │ LogQL queries
                     ▼
  ┌────────────────────────────────────┐
  │       Grafana  :3000  (Docker)     │   dashboard + alerting UI
  └────────────────────────────────────┘

  ──────── parallel real-time path ────────────────────────────────────────────

              │ eve.json (tail)
              ▼
  ┌────────────────────────────────────┐
  │    threat_engine.py  (Python)      │
  │                                    │
  │  per-IP score accumulator          │
  │  ┌───────────────────────────┐     │
  │  │ score ≥ 15 → Telegram ⚠️  │     │──► 📱 Telegram push alert
  │  │ score ≥ 30 → block + 🔴   │     │──► 🧱 pf firewall rule
  │  └───────────────────────────┘     │──► 📱 Telegram block alert
  └────────────────────────────────────┘

  ──────── scheduled every 6 hours ────────────────────────────────────────────

  ┌────────────────────────────────────┐
  │   threat_intel_updater.py          │
  │                                    │
  │  OTX  ──┐                          │
  │  ABUSE──┼─► deduplicate ──► rules  │──► Suricata hot-reload (0 downtime)
  │  Feodo──┘                          │
  └────────────────────────────────────┘
```

### Data flow in words

1. All packets on `en0` are captured simultaneously by both Suricata and Zeek.
2. **Suricata** matches packets against its rule set and writes matching events to `eve.json` (JSON, one object per line).
3. **Zeek** dissects protocols and writes per-protocol structured log files into `logs/zeek/`.
4. **Fluent Bit** tails all log files, tracks its read position in SQLite databases so it survives restarts without re-sending old data, and streams everything to Loki.
5. **Loki** indexes the log streams by label (`job`, `event_type`, `src_ip`) for efficient Grafana queries.
6. **In parallel**, `threat_engine.py` tails `eve.json` independently, scores each alert by IP, and triggers Telegram / pf responses when thresholds are crossed.
7. **Every 6 hours**, `threat_intel_updater.py` fetches fresh malicious IP lists, deduplicates them, generates Suricata rules covering both inbound traffic and outbound C2 beaconing, and hot-reloads Suricata with zero restart.

---

## 4. The Python Threat Engine

The engine (`engine/threat_engine.py`) is the brain of HomeSOC. It implements a **stateful, cumulative IP scoring model**:

### Scoring model

Every Suricata alert event carries a `signature` field. The engine matches the signature against a weighted table defined in `engine/config.py`:

| Signature prefix | Score per event | Rationale |
|------------------|----------------|-----------|
| `THREAT-INTEL` | +15 | Direct IoC hit — known-bad IP |
| `ET EXPLOIT` | +15 | Emerging Threats exploit attempt |
| `ET MALWARE` | +15 | Known malware traffic pattern |
| `CUSTOM SSH Brute Force` | +12 | High-signal; limited false positives |
| `CUSTOM ICMP Flood` | +10 | DoS indicator |
| `CUSTOM FTP Brute Force` | +10 | Credential attack |
| `ET DOS` | +8 | Denial-of-service activity |
| `CUSTOM HTTP Admin Probe` | +7 | Web recon |
| `CUSTOM Nmap Port Scan` | +5 | Reconnaissance |
| `ET SCAN` | +3 | Generic scan — noisy, low weight |
| *(anything else)* | +1 | Floors every event at a non-zero score |

Scores are **cumulative per IP address per engine run**. A single port scan (+5) doesn't trigger an alert, but a port scan followed by an SSH brute force attempt (+12) crosses the alert threshold in two events.

### Threshold model

```
  Score 0 ──────────────────────── 15 ──────────────────────── 30 ──────►
                                    │                            │
                                    ▼                            ▼
                              Telegram ⚠️                 Telegram 🔴
                              WARNING                      + pf BLOCK
                              (once per IP)                (once per IP)
```

Both thresholds fire **exactly once per IP** — the `_alerted` and `_blocked` sets track which IPs have already been actioned. An IP that jumps directly past score 30 only receives the block message, not a warning followed by a block.

### Why in-process state (not a database)

The engine seeks to the **end of `eve.json`** on startup (`f.seek(0, 2)`), so it only scores events that arrive after it starts. Historical events have already been evaluated. Persisting scores across restarts would risk double-counting events that were already handled before the last restart, resulting in IPs being blocked for activity that already concluded.

---

## 5. Live Threat Intelligence Pipeline

`engine/threat_intel_updater.py` runs every 6 hours (via cron or `make update-intel`) and:

1. **Pulls** malicious IP lists from three independent sources:
   - **AlienVault OTX** — community-curated threat pulses (requires free API key)
   - **AbuseIPDB** — crowd-sourced reports, filtered to ≥ 90% confidence (requires free API key)
   - **Feodo Tracker** — botnet C2 server list, no key required
2. **Deduplicates** IPs across all three sources (an IP in both OTX and AbuseIPDB produces one rule, not two).
3. **Generates two Suricata rules per IP**:
   - **Inbound** — traffic arriving from a known-bad IP
   - **Outbound** — traffic leaving your network to a known-bad IP (detects C2 beaconing from a compromised host)
4. **Writes** the rules file to `/opt/homebrew/etc/suricata/rules/threat-intel.rules`.
5. **Hot-reloads** Suricata via `suricatasc -c reload-rules` — Suricata picks up the new rules with zero packet-capture interruption.

A typical update cycle produces **200–500 unique rules** covering real, active malicious infrastructure.

---

## 6. Detection Coverage

### Custom Suricata Signatures (`config/suricata/custom.rules`)

| SID | Attack Type | Detection Logic |
|-----|-------------|-----------------|
| 9000001 | ICMP Flood (DoS) | ≥ 50 ICMP packets from one source in 5 seconds |
| 9000002 | Nmap Port Scan | ≥ 15 SYN packets from one source in 3 seconds |
| 9000003 | SSH Brute Force | ≥ 5 connections to port 22 in 60 seconds |
| 9000004 | FTP Brute Force | ≥ 5 connections to port 21 in 30 seconds |
| 9000005 | HTTP Admin Probe | Any request with `/admin` in URI |
| 9000006 | Path Traversal (literal) | `../` in HTTP URI |
| 9000007 | Path Traversal (URL-encoded) | `%2e%2e` in HTTP URI |
| 9000008 | `.env` File Probe | `/.env` in HTTP URI |
| 8000000+ | Threat Intel (IoC match) | Auto-generated from OTX / AbuseIPDB / Feodo |

### Zeek Protocol Logs (forwarded to Loki/Grafana)

| Log | What it captures | Key detections enabled |
|-----|-----------------|------------------------|
| `conn.log` | Per-connection 5-tuple, bytes, duration | Long-lived C2 sessions, high-volume exfil |
| `dns.log` | Every DNS query/response, TTL, answer | DNS tunnelling, DGA domains, C2 lookups |
| `http.log` | Method, URI, user-agent, status code | Web shell access, credential harvesting |
| `ssl.log` | TLS SNI, cipher suite, cert subject | Self-signed C2 certs, TLS downgrade |
| `weird.log` | Protocol anomalies Zeek cannot categorise | Malformed packets, protocol violations |

### End-to-end simulation results

| Attack | Detection tool | Time to alert | Telegram fired |
|--------|---------------|---------------|----------------|
| ICMP Flood | Suricata sid:9000001 | < 1 s | ✅ (score = 10) |
| TCP SYN Flood | Suricata sid:9000002 | < 5 s | ✅ |
| Nmap Stealth Scan | Suricata sid:9000002 | < 10 s | ✅ |
| SSH Brute Force | Suricata sid:9000003 + Zeek ssh.log | < 30 s | ✅ (score = 12) |
| HTTP Admin Probe | Suricata sid:9000005 | < 1 s | ✅ |
| Path Traversal | Suricata sid:9000006/7 | < 1 s | ✅ |
| C2 IP (IoC match) | Suricata THREAT-INTEL rule | < 1 s | ✅ (score = 15, instant block) |

---

## 7. Project Structure

```
security-lab/
│
├── Makefile                       ← single entry point: make help
├── README.md
├── CHANGELOG.md
├── .env.example                   ← copy to .env and fill in credentials
├── .gitignore
│
├── engine/                        ← Python threat intelligence engine
│   ├── __init__.py                ← package version (1.2.0)
│   ├── config.py                  ← ALL constants live here (thresholds, paths, scores)
│   ├── env_loader.py              ← shared .env parser, used by all modules
│   ├── threat_engine.py           ← main detection loop
│   ├── ip_blocker.py              ← macOS pf firewall wrapper (with IP validation)
│   ├── telegram_alert.py          ← Telegram Bot API (stdlib only, zero pip deps)
│   ├── threat_intel_updater.py    ← IoC feed fetcher + Suricata rule generator
│   └── requirements.txt           ← requests==2.31.0 (only for threat intel fetching)
│
├── config/                        ← static tool configurations
│   ├── suricata/
│   │   └── custom.rules           ← 8 HomeSOC signatures (sid: 9000001–9000008)
│   ├── fluent-bit/
│   │   └── fluent-bit.conf        ← 5 log inputs → Loki output
│   └── zeek/
│       └── local.zeek             ← Zeek policy (SSH + FTP protocol logging)
│
├── docker/                        ← containerised log storage + dashboarding
│   ├── docker-compose.yml         ← Loki + Grafana (healthchecks, env vars)
│   ├── loki/
│   │   └── loki-config.yaml       ← storage, ingester, retention config
│   └── grafana/
│       └── provisioning/
│           └── datasources/
│               └── loki.yaml      ← auto-provisions Loki datasource on first run
│
├── scripts/                       ← operational shell scripts
│   ├── start-lab.sh               ← 5-step startup sequence
│   ├── stop-lab.sh                ← reverse-order graceful shutdown
│   ├── simulate-attacks.sh        ← 6-vector attack simulation
│   └── patch_suricata_config.py   ← one-time Suricata config patcher
│
├── logs/
│   └── zeek/                      ← Zeek writes all logs here at runtime
│
└── paper/                         ← published research papers
    ├── IJSRET_V11_issue2_781.pdf
    └── vol9-iss11-pg4806-4817-202512_pdf.pdf
```

**Design principle:** every file opens with a docstring or block comment that answers three questions:
- What does this file do?
- Why is it designed this way?
- How do you use or tune it?

A reviewer can open any file cold and understand its purpose within 30 seconds.

---

## 8. Prerequisites

### Hardware
- Apple Silicon Mac (M1 / M2 / M3) with ≥ 8 GB RAM
- Active `en0` network interface (Wi-Fi or USB-C hotspot)

### Software — install via Homebrew

```bash
brew install suricata zeek fluent-bit nmap hydra
```

| Package | Purpose |
|---------|---------|
| `suricata` | IDS engine |
| `zeek` | NSM / protocol analyser |
| `fluent-bit` | Log forwarder |
| `nmap` | Provides `nping` for attack simulation |
| `hydra` | SSH brute-force simulation |

### Docker
- OrbStack (recommended for ARM64, lower overhead than Docker Desktop)
- or Docker Desktop

### Python
- Python 3.12+ (ships with macOS or via `brew install python@3.12`)

---

## 9. Setup Guide

### Step 1 — Clone

```bash
git clone https://github.com/Namanbhatt-01/security-lab
cd security-lab
```

### Step 2 — Install dependencies

```bash
make setup
```

This installs Homebrew packages, Python requirements, patches the Suricata config, and creates the `logs/zeek/` directory.

### Step 3 — Configure credentials

```bash
cp .env.example .env
```

Then open `.env` and fill in:

| Variable | How to get it |
|----------|--------------|
| `TELEGRAM_BOT_TOKEN` | Talk to @BotFather on Telegram → `/newbot` |
| `TELEGRAM_CHAT_ID` | Send a message to your bot, then call `https://api.telegram.org/bot<TOKEN>/getUpdates` |
| `OTX_API_KEY` | Free at [otx.alienvault.com](https://otx.alienvault.com) → Account → Settings |
| `ABUSEIPDB_API_KEY` | Free at [abuseipdb.com](https://www.abuseipdb.com) → API → Create Key |

`GRAFANA_USER` and `GRAFANA_PASSWORD` have defaults (`admin` / `seclab2025`) and can be left as-is for lab use.

### Step 4 — Pull threat intelligence

```bash
make update-intel
```

Fetches live IoC feeds and generates 200–500 Suricata rules. Run this before the first start.

### Step 5 — Start the lab

```bash
make start
```

Starts all 5 services in order: Suricata → Zeek → Fluent Bit → Loki + Grafana → Threat Engine.

### Step 6 — Verify

```bash
make status         # check all services are running
make test-telegram  # confirm Telegram alerts are working
open http://localhost:3000   # Grafana dashboard (admin / seclab2025)
```

### Step 7 — Run an attack

```bash
make attack
```

---

## 10. Make Reference

The `Makefile` is the single entry point for all lab operations. It abstracts away the specific shell flags, Python module paths, and directory changes needed for each command.

```
make help           → print this reference
```

| Target | What it runs | When to use it |
|--------|-------------|----------------|
| `make setup` | Installs Homebrew packages + Python deps + patches Suricata | Once, on first setup |
| `make start` | `bash scripts/start-lab.sh` — starts all 5 services | Daily start |
| `make stop` | `bash scripts/stop-lab.sh` — graceful reverse-order shutdown | When done |
| `make status` | `pgrep` checks for each process | Quick health check |
| `make attack` | `bash scripts/simulate-attacks.sh` | Testing detection coverage |
| `make engine` | `python3 -m engine.threat_engine` (foreground) | Debugging the engine live |
| `make update-intel` | `python3 -m engine.threat_intel_updater` | Manual IoC refresh |
| `make test-telegram` | `python3 -m engine.telegram_alert` | Verifying bot credentials |
| `make flush-blocks` | `python3 -m engine.ip_blocker flush` | Clearing pf after testing |
| `make clean` | Removes `/tmp/flb_*.db`, logs, `__pycache__` | Before committing / after testing |

---

## 11. Running an Attack Simulation

```bash
make attack
# or with a specific target IP:
bash scripts/simulate-attacks.sh 192.168.1.100
```

The simulation runs 6 attack vectors in sequence:

**Attack 1 — ICMP Flood**
Sends 300 ICMP packets at 100 pps using `nping`. Triggers Suricata `sid:9000001` (50 ICMP packets in 5 seconds). Score += 10.

**Attack 2 — TCP SYN Flood**
Sends 500 SYN packets to port 80 at 200 pps. Triggers `sid:9000002`. Score += 5 per burst.

**Attack 3 — Nmap Stealth Port Scan**
Half-open SYN scan of top 1000 ports. Triggers `sid:9000002`. Results written to `/tmp/nmap_scan.txt`.

**Attack 4 — SSH Brute Force**
Uses `hydra` to attempt 14 common passwords for the `admin` account. Triggers `sid:9000003` (≥ 5 attempts in 60 s) + Zeek `ssh.log` entries. Score += 12. **This attack alone crosses the alert threshold (15).**

**Attack 5 — HTTP Admin Path Probe**
Probes `/admin`, `/wp-admin`, `/phpmyadmin`, `/.env` etc. via `curl`. Triggers `sid:9000005`.

**Attack 6 — HTTP Path Traversal**
Tests both literal `../` and URL-encoded `%2e%2e%2f` traversal sequences. Triggers `sid:9000006` and `sid:9000007` respectively.

### What to watch

```bash
# Terminal 1 — live Suricata alerts (fast.log format)
tail -f /opt/homebrew/var/log/suricata/fast.log

# Terminal 2 — threat engine scoring
tail -f /tmp/threat_engine.log

# Terminal 3 — Fluent Bit forwarding status
tail -f /tmp/flb.log

# Browser — Grafana dashboard
open http://localhost:3000
```

---

## 12. Reading the Logs

### Suricata — `eve.json`

Each line is a JSON object. Alert events have `event_type: "alert"`:

```json
{
  "timestamp": "2026-04-28T01:23:45.678901+0530",
  "event_type": "alert",
  "src_ip": "10.224.34.42",
  "dest_ip": "10.224.34.1",
  "proto": "TCP",
  "alert": {
    "signature": "CUSTOM SSH Brute Force",
    "severity": 2,
    "category": "Attempted Administrator Privilege Gain"
  }
}
```

### Zeek — `conn.log`

Tab-separated. Key fields: `ts`, `id.orig_h` (src IP), `id.resp_h` (dst IP), `id.resp_p` (port), `proto`, `orig_bytes`, `resp_bytes`, `conn_state`.

### Grafana — LogQL query examples

```logql
# All Suricata alerts in the last hour
{job="security-lab"} |= "alert"

# All events from a specific IP
{job="security-lab", src_ip="203.0.113.42"}

# SSH brute force events only
{job="security-lab"} |= "SSH Brute"

# High-severity events (score 15+)
{job="security-lab"} |= "THREAT-INTEL" or |= "ET EXPLOIT" or |= "ET MALWARE"
```

---

## 13. Resource Usage

Measured on an Apple M1 MacBook Air (8 GB RAM) under normal lab conditions:

| Service | RAM | CPU (idle) | CPU (under attack) |
|---------|-----|-----------|-------------------|
| Suricata | ~400 MB | 2–3% | 10–15% |
| Zeek | ~200 MB | 1–2% | 5–8% |
| Fluent Bit | ~5 MB | < 1% | < 1% |
| Loki (Docker) | ~250 MB | < 1% | 1–2% |
| Grafana (Docker) | ~200 MB | < 1% | < 1% |
| Threat Engine | ~30 MB | < 1% | < 1% |
| **Total** | **~3.1 GB** | **~5%** | **~20%** |

Leaves approximately 4.9 GB for normal macOS and browser usage. The machine remains fully usable while the lab runs.

---
## 15. Medium Article
https://medium.com/@namanbhatt-01/building-a-network-security-monitoring-lab-on-apple-silicon-a-complete-technical-walkthrough-dd94f94cddd6

## 14. Research Papers

Academic publications associated with this lab:

- [IJSRET V11 Issue 2](paper/IJSRET_V11_issue2_781.pdf)
- [Vol. 9 Issue 11 (pg. 4806–4817)](paper/vol9-iss11-pg4806-4817-202512_pdf.pdf)

---

## License

MIT — use freely for education, research, and portfolio demonstration.

---

*HomeSOC v1.2.0 — Engineered for Apple Silicon · Zero cost · Full coverage*
