"""End-to-end scan pipeline: fetch(latest) -> scan(e1+e2) -> cross-verify ->
learn/persist -> report. Shared by scan_plugin.py and bulk_scan.py.
"""
from __future__ import annotations

from pathlib import Path

from . import (config, wporg, scanner, dataflow, semgrep_engine, verifier, kb,
               report, envinfo, authz, precision, triage, axes, sweep)


def scan_plugin(
    slug: str,
    use_semgrep: bool = True,
    force_fetch: bool = False,
    verbose: bool = True,
    use_dataflow: bool = True,
    use_axes: bool = True,
) -> dict:
    """Run the full pipeline for one plugin slug. Returns a result summary dict."""
    # 1. fetch latest (always confirms latest version via wp.org API)
    fetch = wporg.download_plugin(slug, force=force_fetch)
    root: Path = fetch.path
    version = fetch.version
    kind = fetch.kind
    if verbose:
        tag = "cached-latest" if fetch.already_latest else "downloaded"
        ktag = " [theme]" if kind == "theme" else ""
        print(f"  [{tag}]{ktag} {slug} v{version}")

    # 2. learn from KB (prior cases + known false positives)
    prior = kb.prior_for_plugin(slug)
    known_fps = kb.known_false_positives()
    if verbose and prior:
        print(f"  [kb] {len(prior)} prior record(s); {len(known_fps)} known FP fingerprint(s) globally")

    # 3. engine 1 (main) + engine 1b (dataflow) + engine 2 (cross-check)
    custom = scanner.scan_tree(root, slug, version)
    df: list = []
    if use_dataflow:
        try:
            df = dataflow.scan_tree(root, slug, version)
        except Exception as e:  # noqa: BLE001 - never let engine1b crash a bulk run
            if verbose:
                print(f"  [warn] dataflow engine error: {e}")
    semgrep: list = []
    sg_err = ""
    if use_semgrep and semgrep_engine.available():
        semgrep, sg_err = semgrep_engine.scan_tree(root, slug, version)
    elif use_semgrep and verbose:
        print("  [warn] semgrep image not available; running engine1/1b only")
    if verbose:
        print(f"  [scan] engine1(custom)={len(custom)} candidates, "
              f"engine1b(dataflow)={len(df)}, "
              f"engine2(semgrep)={len(semgrep)}{(' err='+sg_err) if sg_err else ''}")

    # 3b. engine 4 (access-control auditor) — catches missing-authorization bugs
    #     (broken access control / unauth disclosure / password bypass) that
    #     taint engines are blind to.
    authz_findings = authz.scan_tree(root, slug, version)
    if verbose:
        print(f"  [scan] engine4(authz)={len(authz_findings)} access-control candidate(s)")

    # 3c. engine 7 (VDP-class axes) — eight purpose-built axes for the accepted-type shapes the
    #     generic engines rank poorly: sqli cases (2)/(4) and unquoted context, xss traced
    #     backwards from the render surface, upload denylists only, poi on the writer side, plus
    #     nonce-provenance x write-power. Only rows the axis itself starred become candidates.
    axis_findings: list = []
    if use_axes:
        axis_findings = axes.scan_tree(root, slug, version)
    if verbose and use_axes:
        by_axis: dict[str, int] = {}
        for f in axis_findings:
            by_axis[f.rule_id] = by_axis.get(f.rule_id, 0) + 1
        detail = ", ".join(f"{k.split('/')[-1]}={v}" for k, v in sorted(by_axis.items())) or "none"
        print(f"  [scan] engine7(axes)={len(axis_findings)} starred row(s) ({detail})")

    # 3d. engine 8 (entry-point sweep) — runs on EVERY target, not just the ones with candidates.
    #     DIAGNOSIS_PROTOCOL prescribed `guard_sweep --sensitive` in four places as the mandatory
    #     fallback for zero-candidate targets, and it was wired into nothing: it was a command
    #     someone had to remember. The round gate then marked those targets OK, because "no unread
    #     candidates" is trivially true when there are no candidates - ten of twenty targets passed
    #     that way in the 2026-08-04b round. Same failure as the round-4/5 axes, same fix.
    sweep_stats: dict = {}
    try:
        sweep_stats = sweep.sweep_tree(root, sensitive=True)
    except Exception as e:  # noqa: BLE001 - a sweep must never break a bulk run
        sweep_stats = {"error": str(e), "entry_points": 0, "open": [], "sensitive": []}
    if verbose:
        n_sens_open = len([s for s in sweep_stats.get("sensitive", []) if not s[3]])
        print(f"  [scan] engine8(sweep)={sweep_stats.get('entry_points', 0)} entry point(s), "
              f"{len(sweep_stats.get('open', []))} NO-GUARD, {n_sens_open} unguarded+sensitive")

    # 4. cross-verify (taint engines: custom + dataflow + semgrep) + fold in engine-4/7/8
    vfs = verifier.cross_verify(custom, semgrep, df)
    vfs.extend(verifier.authz_to_verified(authz_findings))
    vfs.extend(verifier.axes_to_verified(axis_findings))
    vfs.extend(verifier.sweep_to_verified(sweep_stats, slug, version))

    # 4a. precision layer: auto-suppress recurring FP classes (vendor libs,
    #     hardcoded-host SSRF, dead code, fully-wrapped sanitizers) and tag
    #     access-control boundaries, so the automated pass emits fewer, better-
    #     triaged candidates. Conservative — recall covered by semgrep + manual.
    pcounts = precision.refine(vfs, root)
    if verbose and (sum(v for k, v in pcounts.items() if k != "authz_tagged")):
        print(f"  [precision] suppressed "
              f"vendor={pcounts['vendor']} hardcoded_ssrf={pcounts['hardcoded_ssrf']} "
              f"dead={pcounts['dead_code']} sanitized={pcounts['sanitized']} "
              f"literal_read={pcounts['literal_read']} "
              f"ownership_gated={pcounts['ownership_gated']} "
              f"(authz-tagged {pcounts['authz_tagged']})")

    # 4b. learning: respect prior FP determinations (manual/dynamic/sanitized) so
    # a re-scan does not resurrect a known false positive as a fresh candidate.
    suppressed = 0
    for vf in vfs:
        if vf.fingerprint() in known_fps and vf.verdict in verifier.POSITIVE_VERDICTS:
            vf.verdict = "likely_false_positive"
            vf.confidence = "low"
            vf.rationale = "Previously determined false positive in KB; suppressed on re-scan. " + vf.rationale
            suppressed += 1
    if verbose and suppressed:
        print(f"  [kb] suppressed {suppressed} candidate(s) already known as false positives")

    # 5. persist success AND failure to KB
    ctx = envinfo.capture(plugin_sha256=fetch.sha256)
    counts = kb.record_all(vfs, ctx)
    # engine-8 coverage evidence, stored per TARGET so the gate can tell "swept, nothing there"
    # from "never swept". Without this a zero-candidate target is indistinguishable from an
    # unexamined one, which is exactly how ten of twenty targets closed green last round.
    kb.record_sweep(slug, version, sweep_stats, kind=kind)

    # 6. report
    rep = report.plugin_report(slug, version, vfs, ctx, prior, kind=kind)

    positives = [v for v in vfs if v.verdict in verifier.POSITIVE_VERDICTS]
    fps = [v for v in vfs if v.verdict == "likely_false_positive"]
    top = positives[0].verdict if positives else "clean"
    # engine-1 triage: attack-surface score so the caller can bucket manual review
    surface_score, surface_sig = triage.surface(vfs)
    if verbose:
        print(f"  [kb] {counts} -> report: {rep.relative_to(config.WORKSPACE)}")
        print(f"  [triage] surface={surface_score} ({triage._sig_str(surface_sig)})")
    return {
        "slug": slug, "version": version, "sha256": fetch.sha256, "kind": kind,
        "positives": len(positives), "fps": len(fps), "top": top,
        "surface_score": surface_score, "surface": surface_sig,
        "report": str(rep), "vfs": vfs, "error": "",
    }


def print_diff_findings(result: dict, limit: int | None = None) -> None:
    """Print findings in diff format to the terminal."""
    vfs = result.get("vfs", [])
    pos = [v for v in vfs if v.verdict in verifier.POSITIVE_VERDICTS]
    shown = pos if limit is None else pos[:limit]
    if not pos:
        print(f"\n  {result['slug']}: no candidates (clean or all cross-verified as FP).")
        return
    print(f"\n=== {result['slug']} v{result['version']} — {len(pos)} candidate(s) ===")
    for v in shown:
        print(f"\n[{v.verdict}] {v.confidence} — {v.vuln_class}/{v.sink} @ {v.file}:{v.line}")
        print(f"  guards={v.guards or 'none'} engines={v.engines}")
        for dline in v.diff.rstrip().splitlines():
            print("  " + dline)
    if limit and len(pos) > limit:
        print(f"\n  ... {len(pos)-limit} more (see report).")
