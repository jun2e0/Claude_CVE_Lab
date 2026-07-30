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
    # VDP-accepted classes (2026-07-30). `.get()` is used at both call sites, so a missing entry
    # is not an error - but then NOTHING can clear the candidate, which buries real ones in noise.
    # What actually makes each of these safe:
    "privilege_escalation": r"in_array|array_key_exists|current_user_can|user_can|map_meta_cap",
    "auth_bypass": r"hash_equals|wp_check_password|wp_verify_nonce|check_ajax_referer",
    "options_write": r"in_array|array_key_exists|current_user_can|register_setting|sanitize_key",
    "file_delete": _PATH_SAFE,
    "content_delete": r"current_user_can|user_can|->post_author|get_current_user_id",
    "plugin_install": r"current_user_can|validate_file|in_array|array_key_exists",
    "xxe": r"libxml_disable_entity_loader|LIBXML_NONET|LIBXML_NOENT\s*\^|json_decode",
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
# ---------------------------------------------------------------------------
# VDP-accepted classes the sink table above could not see (added 2026-07-30 from
# the canonical Patchstack + Wordfence scope lists the user supplied).
#
# Why these are separate classes rather than more `broken_access_control`: authz.py already
# matches update_option / wp_delete_post / add_role / wp_set_auth_cookie inside an unguarded
# entry point, but it collapses all of them into ONE class, so triage cannot tell
# "grants administrator" from "dismisses a notice" - both scored 3.0. These carry the
# accepted-type name (and its severity) so the review order reflects what a VDP will take.
#
# The three Wordfence "High Threat" classes (accepted from >= 25 installs, i.e. worth
# submitting even for tiny plugins) are: options_write, auth_bypass, privilege_escalation.
# ---------------------------------------------------------------------------
_VDP_SINKS: dict[str, list[tuple[str, str]]] = {
    # "Privilege escalation - must lead to contributor access or higher"  (PS)
    # "Privilege Escalation to Admin / to Non-Admin"                      (WF)
    "privilege_escalation": [
        ("set_role", r"->\s*set_role\s*\("),
        ("add_role", r"(?<![\w$])add_role\s*\("),
        ("add_cap", r"->\s*add_cap\s*\(|(?<![\w$])add_cap\s*\("),
        ("set_user_role", r"(?<![\w$])set_user_role\s*\("),
        ("wp_capabilities_meta", r"update_user_meta\s*\([^;]*wp_capabilities|update_metadata\s*\([^;]*capabilities"),
        ("grant_super_admin", r"(?<![\w$])grant_super_admin\s*\("),
        # wp_insert_user()/wp_update_user() carrying a 'role' key is the classic privesc shape
        ("wp_insert_user_role", r"wp_(?:insert|update)_user\s*\("),
    ],
    # "Authentication Bypass to Admin / to Non-Admin"                     (WF)
    "auth_bypass": [
        ("wp_set_auth_cookie", r"(?<![\w$])wp_set_auth_cookie\s*\("),
        ("wp_set_current_user", r"(?<![\w$])wp_set_current_user\s*\("),
        ("wp_signon", r"(?<![\w$])wp_signon\s*\("),
        ("wp_set_password", r"(?<![\w$])wp_set_password\s*\("),
        # loose comparison of a secret/token/hash is the type-juggling bypass shape
        # (CVE-2025-3102 in suretriggers was exactly this)
        # ONLY loose == / != . A strict === / !== is the correct comparison, so matching it
        # would be pure noise (measured: 2 of 3 first hits were `$key === $tab_active`).
        # hash_equals() is better still, but == is the bug shape (CVE-2025-3102 in suretriggers).
        ("loose_secret_compare",
         r"\$\w*(?:token|secret|passwd|password|hash|otp|signature)\w*\s*(?<![=!])[=!]=(?!=)"),
        ("strcmp_secret", r"(?<![\w$])strcmp\s*\([^;]*(?:token|secret|key|hash|password)"),
    ],
    # "Arbitrary settings change - must involve WordPress options or settings with
    #  significant impact"                                               (PS)
    # "Arbitrary Options Update"                                         (WF, High Threat)
    "options_write": [
        ("update_option", r"(?<![\w$])update_option\s*\("),
        ("update_site_option", r"(?<![\w$])update_(?:site|network)_option\s*\("),
        ("delete_option", r"(?<![\w$])delete_option\s*\("),
        ("add_option", r"(?<![\w$])add_option\s*\("),
    ],
    # "Arbitrary file ... deletion - full control over path and extension" (PS)
    # "Arbitrary File Deletion" / "Arbitrary PHP File Deletion"            (WF, High Threat)
    "file_delete": [
        ("unlink", r"(?<![\w$])unlink\s*\("),
        ("wp_delete_file", r"(?<![\w$])wp_delete_file\s*\("),
        ("filesystem_delete", r"\$wp_filesystem\s*->\s*delete\s*\(|->\s*rmdir\s*\("),
        ("rmdir", r"(?<![\w$])rmdir\s*\("),
        ("wp_delete_attachment", r"(?<![\w$])wp_delete_attachment\s*\("),
    ],
    # "Arbitrary Content Deletion"                                        (WF)
    "content_delete": [
        ("wp_delete_post", r"(?<![\w$])wp_(?:delete|trash)_post\s*\("),
        ("wp_delete_user", r"(?<![\w$])wp_delete_user\s*\("),
        ("wp_delete_comment", r"(?<![\w$])wp_delete_comment\s*\("),
        ("wp_delete_term", r"(?<![\w$])wp_delete_term\s*\("),
        ("wpdb_delete", _DB + r"\s*->\s*delete\s*\("),
    ],
    # Not named in either list on its own, but it is the head of the chain to
    # "Remote Code Execution" (install/activate attacker-chosen code).
    "plugin_install": [
        ("activate_plugin", r"(?<![\w$])activate_plugins?\s*\("),
        ("install_plugin", r"(?<![\w$])(?:Plugin|Theme)_Upgrader\b|->\s*install\s*\(\s*\$"),
        ("switch_theme", r"(?<![\w$])switch_theme\s*\("),
    ],
    # XXE is accepted under "Information Disclosure" / file read at both venues.
    "xxe": [
        ("simplexml_load", r"(?<![\w$])simplexml_load_(?:string|file)\s*\("),
        ("DOMDocument_load", r"->\s*load(?:XML|HTML)?\s*\(|new\s+DOMDocument"),
        ("xml_parse", r"(?<![\w$])xml_parse\s*\(|xml_parser_create"),
        ("SimpleXMLElement", r"new\s+SimpleXMLElement\s*\("),
    ],
}
SINKS.update(_VDP_SINKS)

PATCH_HINT: dict[str, str] = {
    "privilege_escalation": "never take the role/capability from the request: allowlist it "
                            "(and reject 'administrator'), then current_user_can('promote_users')",
    "auth_bypass": "compare secrets with hash_equals() (never == / !=), and never call "
                   "wp_set_auth_cookie() on a path the request itself can choose the user for",
    "options_write": "pin the option NAME to a literal allowlist and gate the write with "
                     "current_user_can('manage_options') + check_admin_referer()",
    "file_delete": "resolve with realpath() and require the result to stay inside a known "
                   "base dir; allowlist the extension; gate with a capability check",
    "content_delete": "verify ownership (post_author / current_user_can('delete_post', $id)) "
                      "before deleting, and add a nonce",
    "plugin_install": "require current_user_can('install_plugins'|'activate_plugins') and a "
                      "nonce; never take the plugin/theme slug from an unauthenticated request",
    "xxe": "libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and "
           "reject DOCTYPE declarations",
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
    # VDP-accepted classes added 2026-07-30. The first three are Wordfence "High Threat"
    # (accepted from >= 25 installs), which is why they sit at critical/high.
    "auth_bypass": "critical",
    "privilege_escalation": "critical",
    "options_write": "high",
    "file_delete": "high",
    "content_delete": "medium",
    "plugin_install": "critical",
    "xxe": "high",
}

VULN_CLASSES = list(SINKS.keys())
