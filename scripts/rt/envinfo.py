"""Best-effort capture of the reproducibility context (CLAUDE.md requirement)."""
from __future__ import annotations

import platform
import subprocess


def _docker_exec(container: str, *cmd: str) -> str:
    try:
        r = subprocess.run(
            ["docker", "exec", container, *cmd],
            capture_output=True, text=True, timeout=20,
        )
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def capture(plugin_sha256: str = "") -> dict:
    """Query the local target container for WP/PHP versions; degrade gracefully."""
    php = ""
    out = _docker_exec("rt_wordpress_wp", "php", "-r", "echo PHP_VERSION;")
    if out:
        php = out
    wp = _docker_exec(
        "rt_wordpress_wp", "php", "-r",
        "require '/var/www/html/wp-includes/version.php'; echo $wp_version;",
    )
    image = _docker_exec("rt_wordpress_wp", "sh", "-c", "echo wordpress:latest")
    return {
        "wordpress": wp,
        "php": php,
        "docker_image": image or "wordpress:latest",
        "plugin_sha256": plugin_sha256,
        "os": f"{platform.system()} {platform.release()}",
    }
