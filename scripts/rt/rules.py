"""Taint rules: sources, sinks (per vuln class), sanitizers, guards, patches.

These drive engine 1 (rt/scanner.py). Patterns are intentionally broad — the
scanner produces *candidates*, and cross-verification (engine 2 + dynamic)
separates true positives from false positives. Precision comes from the
sanitizer/guard checks and from agreement with Semgrep, not from the raw match.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Taint sources: attacker-controllable input.
# ---------------------------------------------------------------------------
SOURCE_PATTERNS = [
    r"\$_GET\b",
    r"\$_POST\b",
    r"\$_REQUEST\b",
    r"\$_COOKIE\b",
    r"\$_FILES\b",
    r"\$_SERVER\s*\[\s*['\"](?:HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)",
    r"php://input",
    r"->get_param\s*\(",          # WP_REST_Request
    r"->get_query_params\s*\(",
    r"->get_body_params\s*\(",
    r"->get_json_params\s*\(",
    r"->get_body\s*\(",
    r"file_get_contents\s*\(\s*['\"]php://input",
    r"getenv\s*\(",
]
SOURCE_RE = re.compile("|".join(SOURCE_PATTERNS))

# A receiver that looks like a WordPress/DB handle (var name contains "db"),
# used to scope SQL sinks so non-SQL ->query() calls aren't matched.
_DB = r"(?:\$\w*db\w*|\$this->\w*db\w*|\$GLOBALS\s*\[\s*['\"]wpdb['\"]\s*\])"

# ---------------------------------------------------------------------------
# Sinks per vulnerability class. Each entry: (name, regex).
# ---------------------------------------------------------------------------
SINKS: dict[str, list[tuple[str, str]]] = {
    "xss": [
        # (?<![\w$]) prevents matching variable names like $echo / my_print
        ("echo", r"(?<![\w$])echo\b"),
        ("print", r"(?<![\w$])print\b(?!_r)"),
        ("printf", r"(?<![\w$])v?printf\s*\("),
        ("print_r", r"(?<![\w$])print_r\s*\("),
        ("short_echo", r"<\?=\s"),
        ("die/exit", r"(?<![\w$])(?:die|exit)\s*\("),
    ],
    # Receiver must look like a DB handle ($wpdb, $db, $this->wpdb, ...), so
    # non-SQL ->query() calls (e.g. XML-RPC $xml->query) are not flagged.
    "sqli": [
        ("wpdb->query", _DB + r"\s*->\s*query\s*\("),
        ("wpdb->get_results", _DB + r"\s*->\s*get_results\s*\("),
        ("wpdb->get_row", _DB + r"\s*->\s*get_row\s*\("),
        ("wpdb->get_col", _DB + r"\s*->\s*get_col\s*\("),
        ("wpdb->get_var", _DB + r"\s*->\s*get_var\s*\("),
        ("wpdb->prepare", _DB + r"\s*->\s*prepare\s*\("),
        ("mysqli_query", r"\bmysqli?_query\s*\("),
    ],
    "lfi": [
        ("include/require", r"\b(?:include|include_once|require|require_once)\b"),
        ("readfile", r"\breadfile\s*\("),
        ("fopen", r"\bfopen\s*\("),
        ("file_get_contents", r"\bfile_get_contents\s*\("),
        ("file", r"\bfile\s*\("),
        ("show_source", r"\b(?:show_source|highlight_file)\s*\("),
    ],
    "path_traversal": [
        ("unlink", r"\bunlink\s*\("),
        ("file_put_contents", r"\bfile_put_contents\s*\("),
        ("fwrite", r"\bfwrite\s*\("),
        ("rename", r"\brename\s*\("),
        ("copy", r"\bcopy\s*\("),
        ("scandir", r"\bscandir\s*\("),
    ],
    "rce": [
        ("system", r"\bsystem\s*\("),
        ("exec", r"\bexec\s*\("),
        ("shell_exec", r"\bshell_exec\s*\("),
        ("passthru", r"\bpassthru\s*\("),
        ("popen", r"\bpopen\s*\("),
        ("proc_open", r"\bproc_open\s*\("),
        ("eval", r"\beval\s*\("),
        ("assert", r"\bassert\s*\("),
        ("create_function", r"\bcreate_function\s*\("),
        ("call_user_func", r"\bcall_user_func(?:_array)?\s*\("),
        # variable overwrite: extract($_POST) can clobber locals used as guards
        ("extract", r"\bextract\s*\("),
        ("preg_replace_e", r"\bpreg_replace\s*\(\s*['\"].*/e['\"]"),
    ],
    "deserialize": [
        ("unserialize", r"\bunserialize\s*\("),
        ("maybe_unserialize", r"\bmaybe_unserialize\s*\("),
    ],
    "ssrf": [
        ("wp_remote", r"\bwp_remote_(?:get|post|request|head)\s*\("),
        ("curl_exec", r"\bcurl_exec\s*\("),
        ("fsockopen", r"\bfsockopen\s*\("),
        # 2026-07-27: curl SSRF was structurally INVISIBLE before these two.
        # Taint enters at `curl_setopt($ch, CURLOPT_URL, $tainted)`, but the old
        # sink was `curl_exec($ch)` — a line that references neither a source nor
        # a tainted var, so scanner.py could never flag it. Scoped to CURLOPT_URL
        # so a tainted POSTFIELDS/HTTPHEADER (not SSRF) does not match.
        ("curl_setopt_url", r"\bcurl_setopt(?:_array)?\s*\([^;]*CURLOPT_URL"),
        ("curl_init", r"\bcurl_init\s*\(\s*\$"),
    ],
    # 2026-07-27: move_uploaded_file/wp_handle_upload alone miss most WP plugin
    # upload paths — plugins overwhelmingly go through the media/sideload helpers.
    "file_upload": [
        ("move_uploaded_file", r"\bmove_uploaded_file\s*\("),
        ("wp_handle_upload", r"\bwp_handle_upload\s*\("),
        ("wp_handle_sideload", r"\bwp_handle_sideload\s*\("),
        ("media_handle_upload", r"\bmedia_handle_upload\s*\("),
        ("media_handle_sideload", r"\bmedia_handle_sideload\s*\("),
        ("wp_upload_bits", r"\bwp_upload_bits\s*\("),
        ("wp_insert_attachment", r"\bwp_insert_attachment\s*\("),
        # head of the remote-file->local-file chain. Classed as upload, NOT ssrf:
        # download_url() goes through wp_safe_remote_get() (reject_unsafe_urls),
        # and wp_http_validate_url() blocks private/loopback hosts and any port
        # outside 80/443/8080 — so it is a poor SSRF primitive but a fine way to
        # land an attacker-chosen file next to wp_handle_sideload().
        ("download_url", r"\bdownload_url\s*\("),
    ],
    "open_redirect": [
        ("wp_redirect", r"\bwp_redirect\s*\("),
        ("header_location", r"\bheader\s*\(\s*['\"]?Location"),
    ],
    "header_injection": [
        ("header", r"\bheader\s*\("),
        ("setcookie", r"\bsetcookie\s*\("),
    ],
}

# ---------------------------------------------------------------------------
# Sanitizers relevant per class. If one wraps/guards the tainted value, the
# candidate is likely a FALSE POSITIVE for that class.
# ---------------------------------------------------------------------------
_ESC_OUT = r"esc_html|esc_attr|esc_url|esc_url_raw|esc_js|esc_textarea|wp_kses|wp_kses_post|sanitize_[a-z_]+|absint|intval|floatval|\(\s*int\s*\)|\(\s*float\s*\)|\(\s*bool\s*\)|htmlspecialchars|htmlentities|rawurlencode|urlencode|urlencode_deep|json_encode"
_SQL_SAFE = r"->prepare\s*\(|esc_sql|absint|intval|\(\s*int\s*\)|prepare\s*\(|wpdb->prepare"
_PATH_SAFE = r"sanitize_file_name|basename|realpath|wp_normalize_path|validate_file|sanitize_text_field"
_URL_SAFE = r"esc_url_raw|esc_url|wp_http_validate_url|wp_validate_redirect|wp_safe_redirect|filter_var|sanitize_url"
_INT_SAFE = r"absint|intval|floatval|\(\s*int\s*\)"

SANITIZERS: dict[str, str] = {
    "xss": _ESC_OUT,
    "sqli": _SQL_SAFE,
    "lfi": _PATH_SAFE,
    "path_traversal": _PATH_SAFE,
    "rce": r"escapeshellarg|escapeshellcmd|" + _INT_SAFE,
    "deserialize": r"allowed_classes",  # unserialize(...,['allowed_classes'=>false])
    "ssrf": _URL_SAFE,
    "file_upload": r"wp_check_filetype_and_ext|wp_check_filetype|sanitize_file_name",
    "open_redirect": _URL_SAFE,
    "header_injection": r"sanitize_[a-z_]+|esc_url_raw|absint|intval|str_replace\s*\(\s*array\s*\(\s*[\"']\\r",
}
SANITIZER_RE = {k: re.compile(v) for k, v in SANITIZERS.items()}

# ---------------------------------------------------------------------------
# Auth / CSRF / capability guards. Presence near a sink means the code path is
# access-controlled (reduces unauth severity; often shifts to CSRF/privesc).
# ---------------------------------------------------------------------------
GUARD_PATTERNS = {
    "nonce": r"wp_verify_nonce|check_admin_referer|check_ajax_referer|wp_nonce_field",
    "capability": r"current_user_can|user_can|map_meta_cap|is_super_admin",
    "auth": r"is_user_logged_in|auth_redirect|is_admin\s*\(\s*\)",
}
GUARD_RE = {k: re.compile(v) for k, v in GUARD_PATTERNS.items()}

# ---------------------------------------------------------------------------
# Patch suggestion templates per class: expr -> safer expr (for diff output).
# `EXPR` is replaced with the tainted expression captured from the sink line.
# ---------------------------------------------------------------------------
PATCH_HINT: dict[str, str] = {
    "xss": "esc_html( EXPR )   /* or esc_attr / wp_kses_post depending on context */",
    "sqli": "$wpdb->prepare( \"... WHERE col = %s\", EXPR )   /* never interpolate raw */",
    "lfi": "use an allowlist; validate_file(EXPR) and restrict to a known base dir",
    "path_traversal": "sanitize_file_name( basename( EXPR ) ) + base-dir containment check",
    "rce": "avoid shelling out on input; if unavoidable escapeshellarg( EXPR ) + allowlist",
    "deserialize": "json_decode(EXPR) OR unserialize(EXPR, ['allowed_classes' => false])",
    "ssrf": "wp_http_validate_url( EXPR ) + host allowlist before the request",
    "file_upload": "wp_check_filetype_and_ext() + enforce allowed MIME/extension",
    "open_redirect": "wp_safe_redirect( wp_validate_redirect( EXPR, home_url() ) )",
    "header_injection": "strip CR/LF and sanitize before header( EXPR )",
    "broken_access_control": "add an authorization guard: current_user_can(...) / check_ajax_referer(...) / post_password_required() before the sensitive operation",
}

# CVSS-ish base severity hint per class (rough, for triage only).
SEVERITY_HINT: dict[str, str] = {
    "rce": "critical",
    "sqli": "high",
    "deserialize": "high",
    "file_upload": "high",
    "lfi": "high",
    "path_traversal": "medium",
    "ssrf": "medium",
    "xss": "medium",
    "open_redirect": "low",
    "header_injection": "medium",
    "broken_access_control": "high",
}

VULN_CLASSES = list(SINKS.keys())
