"""
engine
======
HomeSOC Threat Intelligence Engine — Python package.

Public surface
--------------
  threat_engine          Main tail-and-score loop (run as __main__)
  ip_blocker             macOS pf firewall wrapper
  telegram_alert         Telegram Bot alerting (stdlib only)
  threat_intel_updater   Live IoC feed → Suricata rules (run as __main__)

All runtime constants (thresholds, paths, score table) live in
``engine.config`` so every module has a single place to look.

Environment variables are loaded once by ``engine.env_loader.load_env()``
which every module calls at import time via a module-level side-effect in
each file — keeping startup automatic while still being explicit.

Version
-------
See __version__ below.  Bump on every meaningful change.
"""

__version__ = "1.2.0"
__author__  = "HomeSOC"
