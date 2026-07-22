#!/usr/bin/env bash
# Auto-sync (shared): commit + push all changes after each Claude turn.
# SAFE: `git add -A` respects .gitignore, so poc/, snapshots/, *secret*, *credentials*,
# .env, wp-config.php are NEVER committed. Never blocks the turn.
set +e
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
git add -A
if git diff --cached --quiet; then exit 0; fi
git commit -q \
  -m "auto-sync: $(date +%Y-%m-%dT%H:%M:%S)" \
  -m "Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>" >/dev/null 2>&1
if ! git push -q origin HEAD >/dev/null 2>&1; then
  if git pull --rebase --autostash >/dev/null 2>&1; then
    git push -q origin HEAD >/dev/null 2>&1
  else
    git rebase --abort >/dev/null 2>&1
  fi
fi
exit 0