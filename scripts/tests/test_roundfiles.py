"""Round-artifact naming: the seed must be in the name, and a differing file must not be clobbered.

This exists because of a real incident, not a hypothetical one. On 2026-08-04 a collaborator's
auto-sync replaced scripts/_slugs_20260804.txt with THEIR 20 targets. A measurement run then used
the wrong plugin set and reported 1 axis candidate where the real answer was 30. Nothing errored -
the run just answered a different question. A date is not a unique key for a round; the seed is.

Run:  python scripts/tests/test_roundfiles.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import roundfiles

CASES = []


def case(name):
    def deco(fn):
        CASES.append((name, fn))
        return fn
    return deco


@case("the seed appears in the name, so two researchers cannot collide by date alone")
def _seed_in_name():
    with_seed = roundfiles.round_name("slugs", 731018)
    without = roundfiles.round_name("slugs")
    assert "s731018" in with_seed, with_seed
    assert with_seed != without
    return True


@case("re-writing IDENTICAL content is allowed (a re-run of the same round)")
def _idempotent():
    p = roundfiles.write_round_file("rf_selftest", "a\nb\n", seed=90001)
    try:
        roundfiles.write_round_file("rf_selftest", "a\nb\n", seed=90001)
        return True
    finally:
        p.unlink(missing_ok=True)


@case("NEGATIVE: writing DIFFERENT content over an existing round file must raise, not overwrite")
def _refuses_clobber():
    p = roundfiles.write_round_file("rf_selftest", "mine-a\nmine-b\n", seed=90002)
    try:
        try:
            roundfiles.write_round_file("rf_selftest", "theirs-x\ntheirs-y\n", seed=90002)
        except roundfiles.RoundFileCollision:
            # and the file on disk must still be ours
            return p.read_text(encoding="utf-8").startswith("mine-a")
        return False
    finally:
        p.unlink(missing_ok=True)


@case("force=True is the explicit escape hatch, and it really does replace")
def _force_replaces():
    p = roundfiles.write_round_file("rf_selftest", "old\n", seed=90003)
    try:
        roundfiles.write_round_file("rf_selftest", "new\n", seed=90003, force=True)
        return p.read_text(encoding="utf-8") == "new\n"
    finally:
        p.unlink(missing_ok=True)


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
