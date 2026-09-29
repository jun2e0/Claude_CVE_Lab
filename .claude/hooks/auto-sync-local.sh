#!/usr/bin/env bash
# Auto-sync (LOCAL-ONLY variant): commit all changes after each Claude turn.
# NEVER pushes, NEVER pulls, NEVER contacts a remote — this bundle has no GitHub link.
# Keeps local commits for crash-safety only. `git add -A` respects .gitignore, so
# poc/, snapshots/, *secret*, *credentials*, .env, wp-config.php are never committed.
set +e
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
git add -A
if git diff --cached --quiet; then exit 0; fi
git commit -q \
  -m "local-sync: $(date +%Y-%m-%dT%H:%M:%S)" \
  -m "Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>" >/dev/null 2>&1
exit 0
