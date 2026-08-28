"""Markdown report generation (per-plugin + bulk summary)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from . import config
from .verifier import VerifiedFinding, POSITIVE_VERDICTS

VERDICT_EMOJI = {
    "confirmed": "🔴",
    "likely_true_positive": "🟠",
    "likely_true_positive_semgrep": "🟡",
    "likely_true_positive_dataflow": "🟢",
    "inconclusive_authgated": "🔵",
    "needs_review": "⚪",
    "authz_review": "🟣",
    "axis_review": "🔶",
    "sweep_review": "🧭",   # engine 8 (entry-point sweep: unguarded + sensitive)
    "likely_false_positive": "⚫",
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def plugin_report(
    slug: str,
    version: str,
    vfs: list[VerifiedFinding],
    context: dict,
    prior: list[dict] | None = None,
    kind: str = "plugin",
) -> Path:
    prior = prior or []
    positives = [v for v in vfs if v.verdict in POSITIVE_VERDICTS]
    fps = [v for v in vfs if v.verdict == "likely_false_positive"]

    lines: list[str] = []
    lines.append(f"# Vulnerability Scan Report — `{slug}` v{version}")
    lines.append("")
    lines.append(f"- Generated: {_now()}")
    lines.append(f"- Target type: {kind}")
    lines.append(f"- WordPress: {context.get('wordpress','?')}  |  PHP: {context.get('php','?')}"
                 f"  |  Image: {context.get('docker_image','?')}")
    lines.append(f"- Plugin SHA256: `{context.get('plugin_sha256','')}`")
    lines.append(f"- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), "
                 f"engine2=semgrep, engine4=authz")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Verdict | Count |")
    lines.append("|---|---|")
    for verdict in ["confirmed", "likely_true_positive", "likely_true_positive_semgrep",
                    "axis_review", "authz_review", "sweep_review",
                    "likely_true_positive_dataflow", "inconclusive_authgated",
                    "authz_review", "needs_review", "likely_false_positive"]:
        n = sum(1 for v in vfs if v.verdict == verdict)
        if n:
            lines.append(f"| {VERDICT_EMOJI.get(verdict, '▫️')} {verdict} | {n} |")
    lines.append("")
    if prior:
        lines.append(f"> Knowledge base has {len(prior)} prior record(s) for this plugin "
                     f"(consulted to avoid repeat false positives).")
        lines.append("")

    def _emit(title: str, group: list[VerifiedFinding]):
        if not group:
            return
        lines.append(f"## {title}")
        lines.append("")
        for v in group:
            lines.append(f"### {VERDICT_EMOJI.get(v.verdict, '▫️')} {v.vuln_class.upper()} — `{v.file}:{v.line}` "
                         f"({v.confidence} confidence)")
            lines.append("")
            lines.append(f"- **Verdict:** {v.verdict}")
            lines.append(f"- **Sink:** `{v.sink}`  |  **Severity hint:** {v.severity_hint}"
                         f"  |  **Engines:** {', '.join(v.engines)}"
                         f"  |  **Guards:** {', '.join(v.guards) or 'none'}")
            if v.rule_id:
                # rule_id is no longer semgrep-only: engine 7 puts `axes/<axis>` here, and calling
                # that a semgrep rule would make the report state something untrue.
                kind = "Axis" if v.rule_id.startswith("axes/") else "Semgrep rule"
                lines.append(f"- **{kind}:** `{v.rule_id}`")
            lines.append(f"- **Rationale (cross-verification):** {v.rationale}")
            if v.dynamic:
                lines.append(f"- **Dynamic PoC:** `{v.dynamic}`")
            lines.append("")
            lines.append("**Suggested fix (diff):**")
            lines.append("")
            lines.append("```diff")
            lines.append(v.diff.rstrip())
            lines.append("```")
            lines.append("")

    _emit("Findings (candidates / confirmed)", positives)
    _emit("Cross-verified false positives", fps)

    lines.append("---")
    lines.append("")
    lines.append("```")
    lines.append("======================================")
    lines.append("Round Summary")
    lines.append("")
    lines.append(f"Target:          {slug}")
    lines.append(f"Version:         {version}")
    top = positives[0] if positives else None
    lines.append(f"Finding:         {(top.vuln_class + ' via ' + top.sink) if top else 'none'}")
    lines.append(f"Status:          {top.verdict if top else 'clean'}")
    lines.append(f"Candidates:      {len(positives)}  FalsePositives(x-verified): {len(fps)}")
    lines.append(f"Root Cause:      {(top.code if top else '-')[:80]}")
    lines.append(f"Knowledge:       findings/ + failed/ shards updated")
    lines.append(f"Next Step:       {'dynamic PoC on top candidate' if top else 'no candidates; move on'}")
    lines.append("======================================")
    lines.append("```")
    lines.append("")

    out = config.REPORTS_DIR / f"{slug}_{version}.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def bulk_summary(results: list[dict]) -> Path:
    """results: list of {slug, version, positives, fps, tier, surface_score, error}."""
    from . import triage
    lines = ["# Bulk Scan Summary", "", f"- Generated: {_now()}",
             f"- Plugins scanned: {len(results)}", ""]
    # engine-1 manual-review plan (present only if the caller ran triage.assign_tiers)
    if any("tier" in r for r in results):
        lines += triage.review_plan_md(results)
        lines += ["---", ""]
    lines += ["| Plugin | Version | Tier | Surface | Candidates | FalsePos | Top verdict | Error |",
              "|---|---|---|---|---|---|---|---|"]
    for r in sorted(results, key=lambda x: (x.get("tier", 3),
                                            -x.get("surface_score", 0.0),
                                            -x.get("positives", 0))):
        # Themes flow through the same pipeline (mVDP scope selects them); flag them so a
        # round report shows the target was a theme, not a silently-dropped plugin 404.
        name = r['slug'] + (" (theme)" if r.get("kind") == "theme" else "")
        lines.append(
            f"| {name} | {r.get('version','')} | {r.get('tier','-')} "
            f"| {r.get('surface_score','-')} | {r.get('positives',0)} "
            f"| {r.get('fps',0)} | {r.get('top','-')} | {r.get('error','') or ''} |"
        )
    out = config.REPORTS_DIR / f"_bulk_summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return out
