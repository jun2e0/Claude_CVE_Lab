#!/usr/bin/env bash
# Backs up the target stack's db/wp volumes before a test run.
# Usage: snapshot.sh <snapshot-name>
set -euo pipefail
export MSYS_NO_PATHCONV=1

NAME="${1:?Usage: snapshot.sh <snapshot-name>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SNAP_DIR="$SCRIPT_DIR/../snapshots/$NAME"
mkdir -p "$SNAP_DIR"

echo "Snapshotting rt_wordpress_db (/var/lib/mysql) into $SNAP_DIR/db_data.tar.gz ..."
docker run --rm \
  --volumes-from rt_wordpress_db \
  -v "$SNAP_DIR:/backup" \
  alpine tar czf /backup/db_data.tar.gz -C / var/lib/mysql

echo "Snapshotting rt_wordpress_wp (/var/www/html) into $SNAP_DIR/wp_data.tar.gz ..."
docker run --rm \
  --volumes-from rt_wordpress_wp \
  -v "$SNAP_DIR:/backup" \
  alpine tar czf /backup/wp_data.tar.gz -C / var/www/html

echo "Snapshot saved: $SNAP_DIR"
