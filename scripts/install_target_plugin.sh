#!/usr/bin/env bash
# Install the exact locally-scanned plugin copy into the running target WP and
# activate it, so engine-3 dynamic verification hits the SAME version we scanned.
# Also sets a deterministic admin password for the research session.
#
# Usage: install_target_plugin.sh <slug> [<slug> ...]
set -euo pipefail
export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WS="$SCRIPT_DIR/.."
PLATFORM="${RT_PLATFORM:-wordpress}"
PLUGINS_DIR="$WS/platforms/$PLATFORM/plugins"   # post-restructure layout (was $WS/plugins)
ADMIN_PASS="${WP_ADMIN_PASS:-research_admin_pw}"

cd "$WS/platforms/wordpress/target"

echo "Setting admin password (local research session)..."
docker compose exec -T wpcli wp user update admin --user_pass="$ADMIN_PASS" --skip-email >/dev/null 2>&1 || true

for slug in "$@"; do
  if [[ ! -d "$PLUGINS_DIR/$slug" ]]; then
    echo "  [skip] $slug — not in $PLUGINS_DIR (run: python scripts/scan_plugin.py $slug)"
    continue
  fi
  echo "  [install] $slug"
  # plugins/ is bind-mounted into the WP container at plugins-research/ (ro);
  # copy in-container to the active plugins dir — avoids host<->container path issues.
  docker exec rt_wordpress_wp cp -r \
    "/var/www/html/wp-content/plugins-research/$slug" \
    "/var/www/html/wp-content/plugins/$slug"
  docker exec -u root rt_wordpress_wp chown -R www-data:www-data \
    "/var/www/html/wp-content/plugins/$slug"
  docker compose exec -T wpcli wp plugin activate "$slug" 2>&1 | grep -i "activated\|success" || true
done

echo "Active plugins:"
docker compose exec -T wpcli wp plugin list --status=active --field=name 2>/dev/null | grep -v "^$" || true
