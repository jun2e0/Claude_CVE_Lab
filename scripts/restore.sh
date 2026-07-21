#!/usr/bin/env bash
# Restores the target stack's db/wp volumes from a snapshot (destructive to current state).
# Usage: restore.sh <snapshot-name>
set -euo pipefail
export MSYS_NO_PATHCONV=1

NAME="${1:?Usage: restore.sh <snapshot-name>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SNAP_DIR="$SCRIPT_DIR/../snapshots/$NAME"

if [[ ! -f "$SNAP_DIR/db_data.tar.gz" || ! -f "$SNAP_DIR/wp_data.tar.gz" ]]; then
  echo "Snapshot not found: $SNAP_DIR" >&2
  exit 1
fi

echo "This will overwrite the CURRENT db/wp volumes with snapshot '$NAME'."
read -r -p "Continue? [y/N] " ans
[[ "$ans" == "y" || "$ans" == "Y" ]] || { echo "Aborted."; exit 1; }

cd "$SCRIPT_DIR/../platforms/wordpress/target"
docker compose stop wordpress db wpcli

docker run --rm \
  --volumes-from rt_wordpress_db \
  -v "$SNAP_DIR:/backup" \
  alpine sh -c "rm -rf /var/lib/mysql/* && tar xzf /backup/db_data.tar.gz -C /"

docker run --rm \
  --volumes-from rt_wordpress_wp \
  -v "$SNAP_DIR:/backup" \
  alpine sh -c "rm -rf /var/www/html/* && tar xzf /backup/wp_data.tar.gz -C /"

docker compose start db wordpress wpcli
echo "Restore complete from snapshot '$NAME'."
