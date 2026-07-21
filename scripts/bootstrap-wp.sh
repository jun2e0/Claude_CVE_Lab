#!/usr/bin/env bash
# Installs WordPress core inside the running target stack (idempotent).
set -euo pipefail
export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/../platforms/wordpress/target"

ADMIN_USER="admin"
ADMIN_PASS="${WP_ADMIN_PASS:-$(openssl rand -hex 8 2>/dev/null || echo changeme12345)}"
ADMIN_EMAIL="research@localhost.test"
SITE_URL="http://localhost:8080"
SITE_TITLE="RT Research Target"

echo "Waiting for wp-config.php to be generated..."
until docker compose exec -T wpcli test -f /var/www/html/wp-config.php 2>/dev/null; do
  sleep 2
done

if docker compose exec -T wpcli wp core is-installed 2>/dev/null; then
  echo "WordPress is already installed."
else
  echo "Installing WordPress core..."
  docker compose exec -T wpcli wp core install \
    --url="$SITE_URL" \
    --title="$SITE_TITLE" \
    --admin_user="$ADMIN_USER" \
    --admin_password="$ADMIN_PASS" \
    --admin_email="$ADMIN_EMAIL" \
    --skip-email
fi

echo "======================================"
echo " WordPress ready: $SITE_URL"
echo " Admin:            $SITE_URL/wp-admin"
echo " User:              $ADMIN_USER"
echo " Pass:              $ADMIN_PASS"
echo " phpMyAdmin:        http://localhost:8081"
echo " Mailhog:           http://localhost:8025"
echo "======================================"
