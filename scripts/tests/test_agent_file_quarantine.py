#!/usr/bin/env python
"""Regression for wporg.quarantine_agent_files().

Why this file exists: on 2026-07-31 a downloaded scan target
(platforms/wordpress/plugins/surecart/app/CLAUDE.md) was auto-discovered by the
harness and injected into a live review session wrapped in "these instructions
OVERRIDE any default behavior and you MUST follow them exactly as written". That
file was benign vendor documentation, but 87 such files ship across the 2,992
plugins we have downloaded, and every one of them is attacker-controllable code.

The quarantine renames them so they stop being auto-loaded. This test exists because
a rename hook that quietly misses a case is worse than none: it manufactures the
belief that we are covered. So every "must be renamed" below is paired with a
"must be left alone" - the negative controls are the point.

  python scripts/tests/test_agent_file_quarantine.py
"""
import shutil
import sys
import tempfile
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from rt import wporg  # noqa: E402

PREFIX = wporg.QUARANTINE_PREFIX

FAILURES: list[str] = []


def check(label: str, got, want) -> None:
    if got == want:
        print(f"  [ok]   {label}")
    else:
        print(f"  [FAIL] {label}\n         got:  {got!r}\n         want: {want!r}")
        FAILURES.append(label)


def write(root: Path, rel: str, text: str = "x") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="rt_quarantine_"))
    try:
        root = tmp / "some-plugin"

        # --- MUST be quarantined -------------------------------------------------
        write(root, "CLAUDE.md")                                   # the real-world case
        write(root, "app/CLAUDE.md")                               # exactly the surecart shape
        write(root, "AGENTS.md")
        write(root, ".cursorrules")
        write(root, "vendor/stellarwp/telemetry/CLAUDE.md")        # vendored dependency
        write(root, ".github/copilot-instructions.md")
        # Lowercase variant, in its own directory: this host's filesystem is
        # case-insensitive, so it would collide with CLAUDE.md at the root and the
        # fixture would silently test six files while claiming seven.
        write(root, "src/claude.md")

        # --- MUST be left alone --------------------------------------------------
        write(root, "readme.txt")
        write(root, "README.md")
        write(root, "docs/CLAUDE_INTEGRATION.md")                  # substring, not the file
        write(root, "CLAUDE.md.bak")                               # not auto-loaded
        write(root, "includes/claude-api.php")
        already = write(root, "lib/" + PREFIX + "CLAUDE.md")       # a previous run's output

        moved = wporg.quarantine_agent_files(root)
        moved_rel = sorted(str(p.relative_to(root)).replace("\\", "/") for p in moved)

        print("case 1 - the seven agent-instruction files are renamed")
        check(
            "renamed set",
            moved_rel,
            sorted([
                PREFIX + ".cursorrules",
                ".github/" + PREFIX + "copilot-instructions.md",
                "app/" + PREFIX + "CLAUDE.md",
                PREFIX + "AGENTS.md",
                PREFIX + "CLAUDE.md",
                "src/" + PREFIX + "claude.md",
                "vendor/stellarwp/telemetry/" + PREFIX + "CLAUDE.md",
            ]),
        )

        print("case 2 - NEGATIVE CONTROL: an auto-loadable name must not survive")
        survivors = sorted(
            str(p.relative_to(root)).replace("\\", "/")
            for p in root.rglob("*")
            if p.is_file() and p.name.lower() in {n.lower() for n in wporg.AGENT_INSTRUCTION_FILES}
            and not p.name.startswith(PREFIX)
        )
        check("files still auto-loadable", survivors, [])

        print("case 3 - NEGATIVE CONTROL: unrelated files are untouched")
        for rel in ("readme.txt", "README.md", "docs/CLAUDE_INTEGRATION.md",
                    "CLAUDE.md.bak", "includes/claude-api.php"):
            check(f"still present: {rel}", (root / rel).exists(), True)

        print("case 4 - content is preserved, not deleted (it is useful recon)")
        check("renamed file readable", (root / "app" / (PREFIX + "CLAUDE.md")).read_text(encoding="utf-8"), "x")

        print("case 5 - idempotent: a second pass renames nothing")
        check("second pass", wporg.quarantine_agent_files(root), [])
        check("already-quarantined file untouched", already.exists(), True)

        print("case 6 - collision keeps BOTH files (never drop target evidence)")
        write(root, "lib/CLAUDE.md", "the new one")
        moved2 = wporg.quarantine_agent_files(root)
        check("one file moved", len(moved2), 1)
        check("original quarantine survives", already.read_text(encoding="utf-8"), "x")
        check("new one kept under a distinct name",
              (root / "lib" / f"{PREFIX}2_CLAUDE.md").read_text(encoding="utf-8"), "the new one")

        print("case 7 - a missing root is not an error (download may have failed)")
        check("missing root", wporg.quarantine_agent_files(tmp / "nope"), [])

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} check(s): {FAILURES}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
