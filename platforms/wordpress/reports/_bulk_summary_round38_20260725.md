# Round 38 — 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py` high-risk categories, 1,000 ≤ installs ≤ 1,000,000, unscanned → **30 slugs**
  (dropping to the 1k lower bound opened up the less-audited small plugins): uddoktapay-gateway, magic-login,
  wp-edit-password-protected, easy-media-gallery, blocks-for-shopengine, quillforms, ultimate-woocommerce-auction,
  woo-bulk-price-update, watchful, phpinfo-wp, import-facebook-events, order-export-for-woocommerce, … (30 total)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 28 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 25 manual FP + **2 retained real findings** (3 records)

## Outcome (first) — the higher-yield 1k band paid off

Two genuine findings (vs. one low-sev in R36 and zero in R37):

1. 🔴 **`blocks-for-shopengine` ≤ 2.4.3 — Contributor stored XSS in the wp-admin block editor** (+ arbitrary
   post-meta IDOR). **HIGH severity** (executes in an Editor/Admin's wp-admin session → account takeover /
   privilege escalation). Not yet dynamically confirmed.
2. 🟡 **`easy-media-gallery` ≤ 1.3.170 — `easymedia_sort` missing nonce + capability** → any authenticated
   **Subscriber** can set `menu_order` on arbitrary posts (unauthorized content-reordering BAC). **Low-moderate.**
   Not yet dynamically confirmed.

## Finding 1 — blocks-for-shopengine Contributor stored XSS (HIGH)

`gutenova/BlockManager.php`

- **Unauth-registered handler:** `store_css` is on **both** `wp_ajax_nopriv_gutenova_store_css` and
  `wp_ajax_gutenova_store_css` (`:21-22`).
- **Gate = block-editor nonce:** `store_css` (`:249`) checks `wp_verify_nonce($_POST['wp_nonce'], 'editor_nonce')`.
  That nonce is minted at `:229` (`window.gutenova.editorNonce = wp_create_nonce('editor_nonce')`) inside
  `enqueue_editor_assets()`, hooked **only** on `enqueue_block_editor_assets` → any **Contributor+** (`edit_posts`)
  who opens the block editor can read it (a Subscriber cannot). The `nopriv` registration is thus reachable from
  Contributor, not pure-unauth.
- **Arbitrary write + unescaped output:** `store_css` does
  `update_post_meta($post_id, 'gutenova_font_link', $font_link)` with **`$post_id` attacker-chosen (IDOR)** and
  `$font_link = sanitize_text_field($_POST['font_link'])`. `sanitize_text_field` strips `<>` but **keeps
  double-quotes**. At `:224`, `enqueue_editor_assets` emits
  `window.gutenova.font_link = "<meta value>";` — raw into a double-quoted JS string, **no `esc_js`/JSON**.
- **Exploit:** `font_link = ";alert(document.cookie);//` → `window.gutenova.font_link = "";alert(document.cookie);//";`
  executes when any user opens that post in the block editor. A Contributor submits a post for review (or targets
  any `post_id` via the IDOR); an Editor/Admin opens it → attacker JS runs in **wp-admin** → account takeover.
- **Secondary:** `gutenova_css` is output raw inside `<style>` on the frontend via the `the_content` filter
  (`render_css`) → Contributor **CSS-injection** to arbitrary posts. CSS-only (no `<script>` breakout, since
  `sanitize_text_field` strips `<>`).
- KB: `f9fe427ca0ff4899` / `4e010a7dab67168b` (`manual_verdict=likely_true_positive`, severity=high).

## Finding 2 — easy-media-gallery missing-authz menu_order write (LOW-MODERATE)

`easy-media-gallery.php:95` registers `wp_ajax_easymedia_sort → easmedia_save_easymedia_sorted_order()`. The handler
has **no `check_ajax_referer` and no `current_user_can`** — it runs
`$order = explode(',', $_POST['order']); foreach ($order as $id) $wpdb->update($wpdb->posts, ['menu_order'=>$c++], ['ID'=>$id]);`.
Any logged-in **Subscriber** can set `menu_order` on arbitrary post IDs (site-wide content reordering). No SQLi
(`wpdb->update` prepares the WHERE). KB: `89de1e5587bdb32c` (severity=low).

## Strong leads that were clean (why)

- **`magic-login`** (passwordless auth — top account-takeover candidate) — `authenticate_user_token`
  (`LoginManager.php:794`) compares `hash_equals($stored, hash_hmac('sha256', $token, wp_salt()))` with expiry +
  usage-count, and redirects via `wp_validate_redirect`. Secure — no bypass.
- **`wp-edit-password-protected`** — `toggle_constant` does write `wp-config.php`, but `$constant` is **allowlisted**
  (`ALLOWED_CONSTANTS`) and `$value` coerced to a `true`/`false` **literal** (no code injection), and it's called only
  from `cpu-monitor` REST routes with `permission_callback = $admin_perm`. No RCE, admin-gated.
- **`order-export-for-woocommerce`** — the `wp_redirect` builds `https://` + the **same** `HTTP_HOST`/`REQUEST_URI`
  (force-SSL self-redirect), not an attacker-controlled target.
- **`easy-media-gallery` `emg_get_data_slider_ajax`** (`nopriv`) — reads only gallery caption meta
  (`easmedia_metabox_title`/`sub_title`) and `json_encode`s it (public display data, no SQLi, no XSS).

## Note (new pattern → memory)

**New TP shape: `nopriv`/low-priv AJAX gated by a *block-editor* nonce + `sanitize_text_field`'d value echoed into a
JS-string context = stored XSS.** Two compounding facts engines miss: (1) an `editor_nonce` minted only in
`enqueue_block_editor_assets` gates the handler to **Contributor+**, not admin (so "has a nonce" ≠ "admin-only") —
and (2) `sanitize_text_field` **keeps quotes/semicolons**, so a value it "sanitizes" is still XSS when concatenated
raw into `window.x = "<value>"` (JS string) or an HTML attribute — only `<style>`/HTML-tag contexts are saved by its
`<>` stripping. Always check the **output context** of a `sanitize_text_field`'d value, and always trace **where a
gating nonce is minted** (block-editor `enqueue_block_editor_assets` = `edit_posts` = Contributor). Also reinforced:
`wp_ajax_` (no nopriv) still means **Subscriber**-reachable, so a handler with no `current_user_can` is a BAC even
without `nopriv` (easy-media `easymedia_sort`).

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 38: **5,703 findings · 341 confirmed · 7,356 false positives.** The 1k–1M band (with the 1k floor)
confirmed the hypothesis that the **less-audited small-plugin tier yields more** — two real findings in one round,
including a high-severity Contributor→admin stored XSS (blocks-for-shopengine). Both are candidates for local dynamic
confirmation + submit-file packaging (WPScan/Patchstack), pending the researcher's decision.
