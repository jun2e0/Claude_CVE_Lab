"""Shared paths and settings for the rt toolkit."""
from __future__ import annotations

import os
from pathlib import Path

# scripts/rt/config.py -> parents[2] == workspace root
WORKSPACE = Path(__file__).resolve().parents[2]

# Which ecosystem this run targets. Ecosystem-bound artifacts/results live under
# platforms/<PLATFORM>/; cross-cutting knowledge lives under core/knowledge/.
# Override with RT_PLATFORM=npm (etc.) to point the toolkit at another platform.
PLATFORM = os.environ.get("RT_PLATFORM", "wordpress")
PLATFORM_DIR = WORKSPACE / "platforms" / PLATFORM

# Per-platform (ecosystem-bound) locations
PLUGINS_DIR = PLATFORM_DIR / "plugins"
THEMES_DIR = PLATFORM_DIR / "themes"
KNOWLEDGE_DIR = PLATFORM_DIR / "knowledge"      # results KB (findings/failed/sinks/sources/versions)
REPORTS_DIR = PLATFORM_DIR / "reports"
TARGET_DIR = PLATFORM_DIR / "target"            # docker stack

# Cross-platform (shared) locations
SHARED_KB_DIR = WORKSPACE / "core" / "knowledge"  # techniques/payloads/patches (cross-cutting)
POC_DIR = WORKSPACE / "poc"                        # confirmed-vuln packages (common, platform-prefixed)

# Local Docker WordPress target (published port from platforms/wordpress/target/docker-compose.yml).
TARGET_URL = os.environ.get("RT_TARGET_URL", "http://localhost:8080")

# Polite User-Agent for wordpress.org API/downloads.
USER_AGENT = "RedTeam-Research/0.1 (+local security research; contact: local)"

# Delay (seconds) between sequential downloads to avoid hammering wp.org infra.
DOWNLOAD_DELAY = float(os.environ.get("RT_DOWNLOAD_DELAY", "2.0"))

# Semgrep Docker image used for engine 2.
SEMGREP_IMAGE = os.environ.get("RT_SEMGREP_IMAGE", "semgrep/semgrep:latest")
# Per-plugin semgrep timeout (s). Giant plugins get a partial engine-2 pass and
# fall back to engine-1 rather than blocking the whole bulk run.
SEMGREP_TIMEOUT = int(os.environ.get("RT_SEMGREP_TIMEOUT", "600"))

for _d in (PLUGINS_DIR, THEMES_DIR, KNOWLEDGE_DIR, REPORTS_DIR, POC_DIR, SHARED_KB_DIR):
    _d.mkdir(parents=True, exist_ok=True)
