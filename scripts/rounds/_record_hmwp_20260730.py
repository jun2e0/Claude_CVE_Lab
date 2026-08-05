"""Record the hide-my-wp 7.0.08 unauthenticated read-SSRF (engine3 dynamic confirm).

Both KB candidates are the SAME defect - the two branches (GET/POST) of the reverse
URL-mapping proxy in HMWP_Models_Files::showFile(). Both were exercised dynamically,
so both records get the evidence; the writeup/PoC treats them as one finding.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

EVIDENCE = (
    "Unauthenticated remote SSRF with full response reflection, confirmed on local Docker "
    "(WP 7.0.1 + hide-my-wp 7.0.08, mode=lite, custom wp-json path 'api', stock REST flags "
    "hmwp_hide_rest_api=1 / hmwp_disable_rest_api=0).\n"
    "HMWP_Models_Files::getCurrentURL() builds the URL from $_SERVER['HTTP_HOST'] "
    "(models/Files.php:150-166); getOriginalUrl() reverse-maps the hidden path back to the real "
    "one but KEEPS that attacker-supplied host (models/Files.php:209-257); showFile() then sees "
    "the mapped path contain '/wp-json/' and proxies the request with wp_remote_get / "
    "wp_remote_post (NOT the wp_safe_remote_* variants) at models/Files.php:484-486, echoing the "
    "response headers and body back to the caller (models/Files.php:491-500).\n"
    "PoC (no cookies, no nonce, from OUTSIDE the container): "
    "curl -H 'Host: internal-secret' http://localhost:8080/api/ -> HTTP 200 with the body of the "
    "internal-only service: {\"internal_api\":\"admin-only\",\"db_password\":\"RT-LAB-DEMO-SECRET-9f21\"...}. "
    "Negative control: the same host cannot resolve/reach 'internal-secret' directly "
    "(no published port). Internal nginx access log proves the request came from the WP container "
    "(172.18.0.6, \"GET /wp-json/ HTTP/1.1\" 200 120).\n"
    "Attacker control measured: destination host AND port via the Host header "
    "(Host: db:3306 and Host: internal-secret:9999 both dispatched); path suffix and query string "
    "via REQUEST_URI (prefix is pinned to '/wp-json/'); all request headers forwarded via "
    "getallheaders(); POST body forwarded (internal nginx logged the POST -> 405). "
    "sslverify=>false on both calls."
)

ESCALATION = (
    "Escalation pass (protocol section I), each result MEASURED not inferred:\n"
    "+ POST branch reachable with attacker-controlled body -> the SSRF can write to internal "
    "HTTP APIs, not only read (internal nginx logged the POST).\n"
    "+ Internal response headers are re-emitted to the caller (observed reflected 'etag'); "
    "PHP header() blocks CRLF so no response splitting.\n"
    "+ Port control confirmed (Host: db:3306, Host: internal-secret:9999 dispatched), so this is "
    "also an unauthenticated internal port/host scanner with reflected responses.\n"
    "- NOT a bypass of the plugin's own REST protections: with hmwp_hide_rest_api=1 the direct "
    "/wp-json/wp/v2/users call still returns 200, so the loopback (Host: 127.0.0.1) reads nothing "
    "the front door refuses. With hmwp_disable_rest_api=1 BOTH the direct call and the SSRF "
    "branch return 404 - that option kills the vulnerability too.\n"
    "- NO path traversal past the pinned '/wp-json/' prefix: '/api/%2e%2e%2f' and '/api/../' are "
    "rejected/normalised by the front web server before PHP sees them (Apache 404 / 301), so "
    "targets that need an arbitrary path (cloud metadata under /latest/, /computeMetadata/) are "
    "out of reach. The realistic high-value target is an INTERNAL WordPress REST API, which lives "
    "under exactly this prefix.\n"
    "- No non-HTTP schemes: set_url_scheme('http://'.$host) pins http/https, so gopher/file/redis "
    "protocol smuggling is unavailable.\n"
    "Impact did not escalate past 'unauthenticated read of internal-only HTTP resources under a "
    "/wp-json/ path (+ blind POST)'."
)

DYN = {
    "verdict": "confirmed",
    "engine": "engine3-dynamic",
    "evidence": EVIDENCE,
    "impact": (
        "Unauthenticated SSRF where the response body is returned to the attacker (read-SSRF): "
        "reads internal-only HTTP resources reachable from the web server under a /wp-json/... "
        "path, enumerates internal hosts/ports with reflected responses, and can POST an "
        "attacker-controlled body to internal APIs."
    ),
    "root_cause": (
        "models/Files.php: getCurrentURL() trusts $_SERVER['HTTP_HOST']; getOriginalUrl() "
        "reconstructs the URL keeping that host; showFile() proxies it with wp_remote_get/"
        "wp_remote_post (no wp_safe_remote_*, no host allowlist against home_url()) and echoes the "
        "response. Reachable unauthenticated from template_redirect (maybeShowNotFound on any 404) "
        "once a path mapping exists whose target contains 'wp-json/'."
    ),
    "escalation_attempted": ESCALATION,
    "cvss": (
        "Claimed floor 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (internal host/port "
        "enumeration with reflected responses - always true once the config precondition holds). "
        "Demonstrated shape 7.5 (C:H) when an internal-only endpoint under /wp-json/ holds "
        "sensitive data, which is what the lab PoC actually read. Not claiming I:L for the blind "
        "POST because no internal write was demonstrated end to end."
    ),
    "preconditions": (
        "hide-my-wp mode != 'default' (Lite/Ninja) AND a custom wp-json path set in API Settings "
        "(free-version field, promoted feature) AND 'Disable REST API' left at its default off. "
        "The attacker must also be able to get their Host header through to WordPress, which is "
        "the normal case when the site is the default vhost."
    ),
    "method": "engine3-dynamic + escalation/chain pass",
}

for fid in ("c05c55e6d24c59be", "fe9a559a00947e31"):
    print(fid, "->", kb.apply_dynamic(fid, DYN))
