# Manual Source Review (engine1) — hello-world 2.2.0

Full single-file read (`hello-world.php`, 204 lines) + `lyrics/*.txt` (static data).

## Attack surface
| Hook | Callback | Privilege | Input | Sink |
|---|---|---|---|---|
| plugins_loaded | hello_world_load_plugin_textdomain | n/a | none | load_plugin_textdomain (safe) |
| admin_notices | hello_world_admin_notice | admin screen | option value | printf w/ esc_html (safe) |
| admin_head | hello_world_css | admin screen | none | static `<style>` |
| admin_menu | hello_world_menu | adds options page, cap `read` | — | — |
| (options page cb) | hello_world_options | cap `read` + nonce | $_POST | update_user_option |

No wp_ajax_*, admin_post_, shortcode, or REST route.

## Findings
- **Option write (hello_world_options, L105-118)** — FALSE-POSITIVE.
  - Guard: `check_admin_referer('hello_world_options', ...)` nonce required. Page reachable at cap `read` (any logged-in user), but the write is `update_user_option( get_current_user_id(), ... )` — a **per-user** setting for the actor's own account, not a global `update_option`. No cross-user/privilege impact.
  - Input `$_POST['hello_world_lyrics']` → `basename( sanitize_file_name( wp_unslash(...) ) )` → validated against `hello_world_get_available_lyrics()` whitelist before store. No traversal.
- **File read / LFI (hello_world_get_chosen_lyrics_file_content, L183-203)** — FALSE-POSITIVE.
  - `file_get_contents` target is `$available_lyrics[$lyrics_file]` — key must exist in the glob-built whitelist (`lyrics/*.txt` + `uploads/hello-world-lyrics/*.txt`) AND pass `file_exists`. Stored value only ever set via the validated write above. Regex fallback (L188) only strips a legacy full path; arbitrary keys miss the whitelist map → false. No path traversal, no arbitrary file read.
- **XSS (admin_notice, L49-58)** — FALSE-POSITIVE. Lyric echoed through `esc_html()`; select options through `esc_attr`/`esc_html`. Content originates from bundled/uploads `.txt`, not request input.

## Verdict
CLEAN — full read, no reachable sink. Only writer is nonce-gated and confined to the actor's own per-user option with a whitelist-validated value; only reader is whitelist+existence bound. No LIKELY-REAL unauth/low-priv finding; nothing worth dynamic confirmation.
