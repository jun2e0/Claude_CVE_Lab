# Deep manual security review — lastudio-element-kit 1.6.2

> Internal research notes. Follow-up to the confirmed SSRF
> (`reports/lastudio-element-kit_1.6.2_SSRF.md`). Went beyond the automated pipeline
> candidates to review the full attack surface by hand.

## Attack surface enumerated

- **Custom AJAX router** `modules/ajax/manager.php` — registered on `wp_ajax_nopriv_lakit_ajax`
  (unauthenticated) and `wp_ajax_lakit_ajax`. The global nonce check is **commented out**;
  a nonce is verified **only when the action is registered `protected = true`**. So any action
  registered with `protected = false` is reachable unauthenticated with no nonce.
- **Elementor AJAX** actions (via `elementor/ajax/register_actions`) — gated by Elementor's own
  editor permission model.
- **Direct `wp_ajax_` actions** (mega-menu) — checked individually.
- **REST API** `rest-api/endpoints/*` — base class default `permission_callback() { return true; }`.

## Findings

### Confirmed (reported separately)
- **SSRF** — `modules/screenshots/module.php` (Contributor+). See the dedicated report.

### Secondary — low severity / design
1. **Open redirect (low, uncertain)** — `class-integration.php:730`, in the `login` AJAX handler:
   `wp_redirect( esc_url( $_POST['redirect_to'] ) ); exit;`. `esc_url()` does not restrict the
   host, so an external `redirect_to` is allowed. Mitigating factors: the `login` action is
   `protected = true` (nonce required), it fires only after a successful `wp_signon()`, and it is
   normally invoked via XHR (where a 302 is not auto-followed). Real but marginal, and open
   redirects are explicitly out of scope at Patchstack. Fix: `wp_safe_redirect( wp_validate_redirect( $_POST['redirect_to'], home_url() ) )`.

2. **Fragile default-open authorization (design weakness)** — two "fail-open" defaults:
   - the custom AJAX router verifies a nonce only for `protected` actions (global check commented out);
   - the REST base `permission_callback()` returns `true`.
   Currently the publicly-exposed handlers are gated by other means (published-status checks on
   template/widget rendering; `manage_options` where it matters), so there is no concrete high-impact
   bug here today — but any future action/endpoint added without explicitly setting `protected`/
   overriding `permission_callback` would be silently public. Worth hardening (default-deny).

## Reviewed and found NOT vulnerable

| Area | Result |
|---|---|
| Unauth AJAX/REST `elementor_template` / `elementor_widget` | Gated by `get_post_status(...) === 'publish'` + allowed post types; `widget_args['filter']` is `absint()`'d. Renders only published content → intended. |
| REST `plugin-settings` | `permission_callback()` = `current_user_can('manage_options')` ✅ |
| REST `get-menu-items` (public) | Returns public nav-menu structure only; no sensitive data / no remote fetch. |
| mega-menu `get/save_nav_item_settings`, `edit_redirect` | `current_user_can('manage_options')` ✅ |
| SQL (`woofilters`, `swatches`, `query-control`) | `$wpdb->prepare()`, `WP_User_Query`, or WooCommerce-core-derived `WP_Tax_Query`/`WP_Meta_Query` SQL — not injectable. |
| `newsletter_subscribe` SSRF (unauth) | Request host is fixed by the admin MailChimp API-key datacenter; only `list_id` (path, `esc_url`'d) is user-influenced; requires MailChimp configured. Non-issue. |
| RCE / object injection / file write | No `eval`/`system`/`unserialize`/`file_put_contents`/`move_uploaded_file`/`unlink` in the plugin's own code. `call_user_func` uses only hardcoded internal method names (`sprintf('_%s_...', $this->_context)`), not user input. |
| `svg-manager` `wp_remote_get($attachment_file)` | `$attachment_file` is a local path from `get_attached_file()`, not attacker-controlled. |

## Bottom line
The screenshots SSRF remains the one high-value finding. The rest of the plugin is reasonably
gated; the only additional concrete issue is a marginal open redirect, plus a fail-open
authorization design worth hardening. No second high-impact vulnerability (RCE/SQLi/unauth SSRF/
object injection) was found.
