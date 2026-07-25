# Round 48 — standard pool (recently-updated / random) + engine2 · 0 confirmed

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 48`
  → 30/352 slugs (WooCommerce shipping/RFQ/compare add-ons, an OAuth server, an M365 SSO plugin,
  a cache/performance suite, a legacy download manager)
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 62 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 0 Confirmed · 59 manual-reviewed FP · 3 kept as annotated Candidates · 6 auto-FP spot-checked

## Outcome (first)

**No submittable vulnerability this round.** Three real defects were found and are recorded as annotated
Candidates rather than advisories, because each fails a reachability or impact test that was *measured*, not
assumed. Nothing was inflated to produce a finding.

| # | Plugin | Defect | Why it is not submittable |
|---|---|---|---|
| 1 | `parcelpanel` 4.5.8 | `$_GET['commentTable']` interpolated raw into `FROM {$commentTable}` — `$wpdb->prepare()` parameterises only `comment_ID` | The two functions holding it are **never registered**; no `add_action('wp_ajax_…')` and no dynamic registration exists |
| 2 | `th-product-compare` 1.4.1 | `reset()` → `delete_option()` with **no** `check_ajax_referer` (its sibling `save()` has one) | CSRF needing **Editor+** and user interaction; wipes one non-sensitive widget option |
| 3 | `clearfy` 2.4.3 | `wp_redirect()` (not `wp_safe_redirect`) on a URL built from `$_SERVER['HTTP_HOST']` | A browser sets `Host` from the URL it was given; no proxy/cache path was demonstrated. Open redirect is out of Patchstack scope outright |

## 1 — ParcelPanel: a real SQL injection that is dead code

`includes/ParcelPanel.php:1234`

```php
$commentTable = !empty($_GET['commentTable']) ? $_GET['commentTable'] : "wp_comments";
...
$shipments = (array)$wpdb->get_results($wpdb->prepare(
    "SELECT * FROM {$commentTable} WHERE comment_ID = %d", $comment_ID   // :1241
));
```

`prepare()` protects `comment_ID` and nothing else — the table name is concatenated unescaped, and the whole
block sits inside `@codingStandardsIgnoreStart`. The sibling `wp_ajax_pp_test_add_comment()` (`:1292`) writes
comments straight from `$_GET`. Both are leftover debug endpoints.

**It is not exploitable, and the reason is worth stating precisely rather than hand-waving:** a plugin-wide grep
finds only the two function *definitions* — no `add_action('wp_ajax_pp_comment_old_order', …)` anywhere — and no
dynamic registration loop (checked for `add_action` with a variable or concatenated hook name; none exists).
WordPress does not register handlers by naming convention, so the endpoints do not exist at runtime. Recorded
rather than dropped, because **one future `add_action()` line converts this into an authenticated SQLi.**

## 2 — th-product-compare: inconsistent nonce coverage

`admin/back/init.php`. `save()` (`:64`) checks `check_user_permission()` **and**
`check_ajax_referer('tpcp_plugin_nonce')`. `reset()` (`:154`) checks only the former, so an Editor or
Administrator lured to an attacker page has `delete_option('th_compare_option')` executed (CWE-352). The
inconsistency inside one class is what marks it as an omission rather than a decision.

Separately, `check_user_permission()` matches **role names** (`array_intersect(array('editor','administrator'),
$user->roles)`) instead of a capability. That is fragile — it ignores custom roles that legitimately hold
`manage_options` — but it fails **closed**, so it is not a privilege bypass.

## 3 — Clearfy: Host header into an unvalidated redirect

`includes/classes/class.configurate-performance.php:361-367` builds
`(is_ssl()?'https':'http') . '://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']`, strips the feed
permastruct, and hands the result to `wp_redirect()`. Because it is not `wp_safe_redirect()`, WP's allowed-hosts
check never runs. Reaching it needs a proxy/CDN that forwards a caller-controlled `Host`, or a cache that stores
the poisoned 301 — and this plugin does not cache that path. Recorded as a real missing-validation defect with
no demonstrated attack path.

## Chased and disproved

- **`woo-delivery` 1.3.87 — the most promising lead of the round, and it failed at the sink.**
  `public/class-coderockz-woo-delivery-public.php:835-837` stores
  `$_POST['coderockz_woo_delivery_delivery_selection_box']` into the `delivery_type` order meta **with no
  sanitisation** — reachable by a *guest* at checkout — while every neighbouring field is `sanitize_text_field()`
  or `date()`-normalised. That is exactly the shape of an unauthenticated stored XSS into the admin order screen.
  Traced every consumer plugin-wide: `delivery_type` appears only in `meta_query` comparisons and in one
  `($key == $delivery_type)` test that emits the literal `selected` (`admin/…:1058`). **It is never echoed.**
  Unsanitised storage with no output path — a hygiene defect, not XSS. The 9 admin-screen candidates all print
  `date($format, strtotime($meta))`, and `date()` cannot emit anything but a formatted date.
- **`wp-downloadmanager` 1.69.2** — the 12 SQLi/upload hits split cleanly: the admin ones are behind
  `manage_downloads`, granted **only** to `administrator` at activation (`:1610-1614`), with no option or filter
  widening it. The public listing was checked on its own terms and holds: `dl_cat`/`dl_page` are `(int)`,
  `dl_search` is `addslashes()`'d into a quoted `LIKE`, and the `ORDER BY`/`LIMIT` tokens come from an admin
  option. The unauthenticated `download_file()` (`template_redirect`, `:162`) casts `dl_id` and `addslashes()`es
  `dl_name`.
  *Code smell worth noting, not a bug:* `download_search_highlight()` (`:424-428`) puts the user's search term
  into a `preg_replace` **pattern**. On PHP 7+ `/e` is gone, and the code appends a trailing `\w*/i` so any
  closing-delimiter injection produces an invalid modifier string rather than a usable pattern.
- **`wpo365-login` 43.4** — `cors_proxy` looks like a textbook SSRF and is default-deny: the URL must
  prefix-match `graph_allowed_endpoints`, an option that is **empty** until an administrator configures Graph
  apps, plus `is_user_logged_in()` + the `wpo365_fx_nonce`. The forwarded bearer is the caller's own.
- **`parcelpanel` REST** — every route carries a real `permission_callback` (`manage_woocommerce` or an API-key
  match, or an HMAC-SHA1 signature). Both use `===`/`strcmp` rather than `hash_equals`; timing-unsafe in
  principle, not attackable over a network against an HMAC or a random key.
- **`woo-rfq-for-woocommerce` 2.4.14** — `gplswoo_ajax_add_to_favs` (nopriv) parses out `$_wpnonce` and then
  **never verifies it**, a genuine missing check, but there is no boundary to cross: a logged-out caller writes
  to their own guest session and the logged-in branch records a favourite for `get_current_user_id()` — never a
  chosen user. The insert is properly `prepare()`d.
- **`stockpack` 3.5.2** — all seven actions are `wp_ajax_` only with per-handler `check_ajax_referer`;
  `download()` additionally requires `upload_files`.
- **`dhl-for-woocommerce` 4.0.1** — `download_label_ajax()` requires `absint` + a per-order nonce +
  `edit_shop_orders`; the `call_user_func_array` targets are the plugin's own schema callbacks.
- **`wpc-product-options` 4.0.2** — the `readfile()` serves a file from the visitor's *own* cart session and is
  containment-checked by `validate_file_path()` against the uploads directory.
- Also cleared: `simple-tags`, `miniorange-oauth-20-server`, `geeky-bot`, `jsm-show-post-meta`,
  `podcast-player`, `wt-woocommerce-related-products`, and the 15 T3 plugins.

## Note on this round's yield

Zero confirmed is a normal outcome for a 30-plugin random draw, not a tooling failure: engine2 ran, 62
candidates were produced, and every one has a written verdict. Three of them are genuine code defects that a
less careful pass would have written up as advisories — the SQLi that is never registered, the CSRF that needs
Editor, and the open redirect that needs a proxy. Reporting those as findings would have been the dishonest
option.
