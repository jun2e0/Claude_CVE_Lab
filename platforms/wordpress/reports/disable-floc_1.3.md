# Manual Source Review (engine1) — disable-floc 1.3 ("Disable Topics API")

Full single-file read (`disable-floc.php`, 88 lines).

## Attack surface
| Hook | Callback | Privilege | Input | Sink |
|---|---|---|---|---|
| wp_headers (filter) | Plugin::add_http_header | n/a (server response build) | $headers array only | modifies Permissions-Policy header |
| wpsc_known_headers (filter) | Plugin::add_wpsc_known_header | n/a | $headers array only | appends header name |

No hooks with side effects on request data. No wp_ajax_*, admin_post_, shortcode, REST route, settings page, or option write.

## Findings
- **None.** Both callbacks operate purely on the WP-supplied `$headers` array. No `$_GET/$_POST/$_REQUEST/$_SERVER` input consumed; header key/value are hardcoded constants (`HEADER_KEY`/`HEADER_VAL`). No SQL, echo, update_option, include, file op, unserialize, or wp_remote. `explode`/`array_map('trim')`/`stripos`/`strcasecmp` are non-injectable string ops on internal data.

## Verdict
CLEAN — full read, no reachable sink; the plugin only appends a static `Permissions-Policy: browsing-topics=()` header via filters, consuming no user input. No LIKELY-REAL finding; nothing worth dynamic confirmation.
