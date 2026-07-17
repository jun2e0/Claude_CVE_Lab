"""Engine 2 (SECONDARY / cross-check): Semgrep via Docker.

Runs the official semgrep/semgrep image with our local WP taint rules
(docker/semgrep/rules). AST + taint based, so it catches flows the regex
scanner misses and, crucially, gives an INDEPENDENT second opinion used by the
cross-verifier to promote/demote candidates.

Local rules => works offline. Optionally add registry rulesets via
`extra_configs=["p/php"]` when internet is available.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from . import config
from .models import Finding

RULES_DIR = config.WORKSPACE / "docker" / "semgrep" / "rules"


def available() -> bool:
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", config.SEMGREP_IMAGE],
            capture_output=True, text=True, timeout=30,
        )
        return r.returncode == 0
    except Exception:
        return False


def _docker_path(p: Path) -> str:
    # Docker Desktop on Windows accepts absolute Windows paths for -v.
    return str(p.resolve())


def _read_line(path: Path, line_no: int) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
    except Exception:
        pass
    return ""


def scan_tree(
    root: Path,
    plugin: str,
    version: str,
    extra_configs: list[str] | None = None,
    timeout: int | None = None,
) -> tuple[list[Finding], str]:
    """Run semgrep on `root`. Returns (findings, error_string_or_empty)."""
    if timeout is None:
        timeout = config.SEMGREP_TIMEOUT
    if not RULES_DIR.exists():
        return [], f"semgrep rules dir missing: {RULES_DIR}"

    configs: list[str] = []
    for cfg in ["/rules", *(extra_configs or [])]:
        configs += ["--config", cfg]

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{_docker_path(root)}:/src:ro",
        "-v", f"{_docker_path(RULES_DIR)}:/rules:ro",
        config.SEMGREP_IMAGE,
        "semgrep", "scan",
        *configs,
        "--json", "--quiet",
        "--no-git-ignore",
        "--timeout", "30",
        "/src",
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return [], "semgrep timed out"
    except FileNotFoundError:
        return [], "docker not found"

    if not proc.stdout.strip():
        return [], f"semgrep produced no output (rc={proc.returncode}): {proc.stderr[:400]}"

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], f"semgrep JSON parse failed: {proc.stdout[:400]}"

    findings: list[Finding] = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {}) or {}
        vuln_class = meta.get("vuln_class", "unknown")
        rel = r.get("path", "").replace("\\", "/")
        # strip the container mount prefix
        for pre in ("/src/", "src/"):
            if rel.startswith(pre):
                rel = rel[len(pre):]
                break
        line = r.get("start", {}).get("line", 0)
        # semgrep OSS redacts extra.lines to "requires login"; read real code from disk.
        code = _read_line(root / rel, line)
        findings.append(
            Finding(
                plugin=plugin,
                version=version,
                file=rel,
                line=line,
                vuln_class=vuln_class,
                engine="semgrep",
                sink=r.get("check_id", "").split(".")[-1],
                source="",
                code=code,
                sanitized=False,  # semgrep taint already excludes sanitized flows
                guards=[],
                severity_hint=r.get("extra", {}).get("severity", ""),
                message=(r.get("extra", {}).get("message", "") or "").strip(),
                rule_id=r.get("check_id", ""),
            )
        )
    errs = data.get("errors", [])
    err_str = "" if not errs else f"{len(errs)} semgrep parse error(s)"
    return findings, err_str
