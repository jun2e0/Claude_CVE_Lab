"""Report rendering must handle EVERY positive verdict, including engine-8 `sweep_review`.

This exists because of a real, recurring incident. engine 8 (entry-point sweep) was added
2026-07-30 and emits the `sweep_review` verdict for unguarded+sensitive entrypoints. But
report.VERDICT_EMOJI was never given a `sweep_review` key, so report.plugin_report() raised
`KeyError: 'sweep_review'` for ANY target that had such a finding. In bulk_scan that surfaced as a
bare `[FAIL] 'sweep_review'` and the target was dumped into the "no candidates" bucket — a
high-surface target reading as green. It bit us across multiple rounds (2026-08-05, 2026-08-06,
and again on webinar-ignition 2026-08-28, which had 4 unguarded+sensitive nopriv handlers).

The guard: every POSITIVE_VERDICT must render, and plugin_report must not crash on one.

Run:  python scripts/tests/test_report_verdicts.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import report
from rt.report import VERDICT_EMOJI
from rt.verifier import VerifiedFinding, POSITIVE_VERDICTS

CASES = []


def case(name):
    def deco(fn):
        CASES.append((name, fn))
        return fn
    return deco


@case("every POSITIVE_VERDICT has a VERDICT_EMOJI entry (else report crashes on it)")
def _every_positive_has_emoji():
    missing = [v for v in POSITIVE_VERDICTS if v not in VERDICT_EMOJI]
    assert not missing, f"POSITIVE_VERDICTS with no emoji: {missing}"
    return True


def _mk(verdict: str) -> VerifiedFinding:
    return VerifiedFinding(
        plugin="rt_selftest", version="0.0.0", file="inc/x.php", line=1,
        vuln_class="broken_access_control", sink="entrypoint", code="",
        engines=["sweep"], agreement=False, guards=["guard:NONE"],
        verdict=verdict, confidence="medium", rationale="selftest",
        severity_hint="medium", diff="",
    )


@case("NEGATIVE-regression: plugin_report renders a sweep_review finding without raising")
def _sweep_review_renders():
    out = None
    try:
        out = report.plugin_report(
            "rt_selftest", "0.0.0", [_mk("sweep_review")],
            {"wordpress": "x", "php": "x", "docker_image": "x", "plugin_sha256": ""},
        )
        text = out.read_text(encoding="utf-8")
        return "sweep_review" in text
    finally:
        if out is not None:
            Path(out).unlink(missing_ok=True)


@case("plugin_report renders ALL positive verdicts together without raising")
def _all_positive_render():
    out = None
    try:
        out = report.plugin_report(
            "rt_selftest", "0.0.1", [_mk(v) for v in sorted(POSITIVE_VERDICTS)],
            {"plugin_sha256": ""},
        )
        return out.exists()
    finally:
        if out is not None:
            Path(out).unlink(missing_ok=True)


def main() -> int:
    fails = 0
    for name, fn in CASES:
        try:
            ok = bool(fn())
        except Exception as e:  # noqa: BLE001
            ok, name = False, f"{name}  [raised {e!r}]"
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
        fails += 0 if ok else 1
    print(f"\n{len(CASES) - fails}/{len(CASES)} cases pass")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
