#!/usr/bin/env bash
# Produce a LOCAL-ONLY, GitHub-disconnected copy of this workspace.
#
#   bash scripts/make_local_bundle.sh [TARGET_DIR] [--force]
#
# Default TARGET_DIR: a sibling folder "<repo>_local".
# The bundle contains only git-TRACKED content (KB included; downloaded plugins/themes
# excluded — the toolkit re-fetches them), PLUS the working-tree local-only assets.
# It gets a FRESH local git repo with NO remote, and its Stop hook is rewritten to the
# local-commit-only variant. Nothing in the bundle can reach GitHub.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEFAULT_DST="$(cd "$SRC/.." && pwd)/$(basename "$SRC")_local"
DST="${1:-$DEFAULT_DST}"
FORCE=0
for a in "$@"; do [ "$a" = "--force" ] && FORCE=1; done
case "${1:-}" in --force) DST="$DEFAULT_DST";; esac

echo "Source : $SRC"
echo "Target : $DST"

if [ -e "$DST" ] && [ -n "$(ls -A "$DST" 2>/dev/null)" ]; then
  if [ "$FORCE" = "1" ]; then
    echo "Target exists and is non-empty — --force given, removing it."
    rm -rf "$DST"
  else
    echo "ERROR: target exists and is non-empty. Pass --force to overwrite, or choose another path." >&2
    exit 1
  fi
fi
mkdir -p "$DST"

echo "[1/6] Exporting tracked content (git archive HEAD) ..."
git -C "$SRC" archive --format=tar HEAD | tar -x -C "$DST"

echo "[2/6] Copying working-tree local-only assets (in case not yet committed) ..."
for rel in requirements.txt SETUP_LOCAL.md scripts/make_local_bundle.sh .claude/hooks/auto-sync-local.sh; do
  if [ -f "$SRC/$rel" ]; then
    mkdir -p "$DST/$(dirname "$rel")"
    cp "$SRC/$rel" "$DST/$rel"
    echo "      copied: $rel"
  fi
done

echo "[3/6] Rewriting every Stop hook to local-commit-only (no push/pull/remote) ..."
write_local_hook() {
  cat > "$1" <<'HOOK'
#!/usr/bin/env bash
# Auto-sync (LOCAL-ONLY variant): commit all changes after each Claude turn.
# NEVER pushes, NEVER pulls, NEVER contacts a remote — this bundle has no GitHub link.
set +e
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
git add -A
if git diff --cached --quiet; then exit 0; fi
git commit -q -m "local-sync: $(date +%Y-%m-%dT%H:%M:%S)" >/dev/null 2>&1
exit 0
HOOK
}
FOUND=0
while IFS= read -r f; do
  write_local_hook "$f"; FOUND=1
  echo "      rewrote: ${f#$DST/}"
done < <(find "$DST" -type f -name 'auto-sync.sh')
if [ "$FOUND" = "0" ]; then
  mkdir -p "$DST/.claude/hooks"; write_local_hook "$DST/.claude/hooks/auto-sync.sh"
  echo "      created: .claude/hooks/auto-sync.sh"
fi

echo "[4/6] Initializing a fresh local git repo (NO remote) ..."
rm -rf "$DST/.git"
git -C "$DST" init -q
git -C "$DST" add -A
git -C "$DST" -c user.name="local" -c user.email="local@localhost" \
  commit -q -m "local bundle: initial offline snapshot" || true

echo "[5/6] Verifying isolation ..."
REMOTES="$(git -C "$DST" remote -v || true)"
if [ -n "$REMOTES" ]; then
  echo "ERROR: bundle unexpectedly has a git remote:" >&2; echo "$REMOTES" >&2; exit 1
fi
echo "      git remote: (none)  OK"
grep -q 'git push' "$DST/.claude/hooks/auto-sync.sh" && { echo "ERROR: hook still pushes" >&2; exit 1; }
echo "      Stop hook: local-commit-only  OK"

echo "[6/6] Done."
echo "----------------------------------------------------------------"
echo "Local-only bundle ready at:"
echo "  $DST"
echo "Files: $(git -C "$DST" ls-files | wc -l) tracked | Remote: none | Push hook: removed"
echo "Next:  open this folder in Claude Code, then follow SETUP_LOCAL.md"
echo "----------------------------------------------------------------"
