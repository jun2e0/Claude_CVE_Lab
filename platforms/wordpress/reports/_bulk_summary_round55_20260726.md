# Round 55 — standard pool (recently-updated / random) + engine2 · 1 confirmed

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 55`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 53 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — **1 Confirmed** · 53 manual-reviewed FP · 0 kept · 8 auto-FP spot-checked

## Outcome (first)

| Plugin | Defect | CVSS 3.1 | Venue |
|---|---|---|---|
| `profit-products-tables-for-woocommerce` 2.1.2 | **Subscriber+ can retitle any post/page/product** — six AJAX actions with no nonce and no capability check | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` **6.5** | **WPScan** (`NO AUTHORISATION`, Subscriber) |

PoC package in `poc/wp_profit-products-tables-for-woocommerce_2.1.2_subscriber-arbitrary-post-retitle/`
(gitignored); `poc.py` was run standalone to completion.

## The finding

`WOOT_Attachments::init()` (`ext/woot-attachments/index.php:208-213`) registers six AJAX actions.
`grep -n "current_user_can\|check_ajax_referer\|wp_verify_nonce"` over that file returns **nothing**.
The single capability call in `init()` guards only the admin UI:

```php
if (WOOT_HELPER::can_manage_data()) {
    $this->add_table_profile();            // guarded
}
add_action('wp_ajax_woot_update_attachment', array($this, 'update'));   // NOT guarded
```

`update()`'s `title` branch (`:647`):

```php
case 'title':
    wp_update_post([ 'ID' => intval($_REQUEST['post_id']),
                     'post_title' => strip_tags($_REQUEST['value']) ]);
```

**Dynamically confirmed.** A plain Subscriber (`rtsub2`, no `edit_posts`) sent
`action=woot_update_attachment&field=title&post_id=122&value=…` with **no nonce** against a page
authored by user 1. `wp post get 122 --field=post_title` went from `ADMIN OWNED PAGE R55` to
`PWNED-BY-SUBSCRIBER-R55`. Judged by persisted state — the response body is `{"value":0}`, which reads
like a failure and is not (protocol E-2).

**Bounded honestly:** `strip_tags()` is applied, so this is content tampering, **not** stored XSS.
The other `update()` branches and the sibling handlers (`update_association`, `delete`, `get_table`)
are unguarded too but only touch the plugin's own option/meta. No confidentiality or availability
impact, hence `C:N`/`A:N`. Venue is WPScan because Patchstack's accepted list has no
"arbitrary content modification" category and none of the neighbouring ones fits without inflating it.

## Chased and disproved

- **`woo-paypal-gateway`** (surface 25.0) — read the IPN handler closely, because IPN endpoints are
  unauthenticated by design and this one calls `call_user_func`. Both concerns are handled:
  `check_response()` only reaches `valid_response()` after `validate_ipn()` posts the payload back to
  `ipnpb.paypal.com` for confirmation, and the `call_user_func` is bounded by
  `method_exists($this, 'payment_status_'.$status)` with a fixed prefix. All SSRF hits target PayPal's
  own hosts.
- **`vibe-ai`** (WPVibe MCP server) — REST routes gate on `can_edit_posts()`, i.e. the *general*
  `edit_posts` capability, which looked like a per-post IDOR. It is not: `save_page()` calls
  `check_post_caps()`, which does `current_user_can('edit_post', $post_id)` and separately requires
  `publish_posts` to publish, plus it replicates Beaver Builder's kses gate for users without
  `unfiltered_html`.
- **`post-grid`** (unauth=3) — same shape as R52's confirmed RAEL finding, but the `WP_Query`
  arguments come from the **stored grid configuration** (`get_post_meta($grid_id, …)`), so
  `post_status` is not caller-controlled. *Noted, not filed:* `fetch_block_hub_by_id` calls
  `wp_remote_get(..., ['sslverify' => false])`, leaving the licence/layout channel MITM-able.
- **`ovation-elements`** (11 hits) — every one is `maybe_unserialize(get_post_meta($post_id, '_ova_elems_*'))`
  in a slider edit template; the blob is written by the plugin's own admin editor, not by request input.
- **`document-emberdder`** — `de_track_download` is `nopriv`-registered but calls
  `check_ajax_referer` and only bumps a counter / inserts a `$wpdb->prepare()`d row.
- Also cleared: `betterdocs`, `cornerstone`, `tableberg`, `rs-template-builder`, `pixelgrade-assistant`,
  `ip2location-redirection`, `embed-google-photos`, `blogger-importer-extended`, `gtm-server-side`,
  and the remaining T3 plugins.

## Engine pattern artifact (extends G-3)

One more member of the "sink-shaped identifier" family:
**`betterdocs/includes/REST/WooProductFAQ.php:134/146`** is flagged as `include/require` because the
REST route takes a **parameter literally named `include`**, assigned to `$args['post__in']`. Same
family as R52's `$args['include']`, R53's `$include` variable and `$echo` variable.

## Note on process

The one confirmed finding this round came from **engine4 flagging it and engine1 confirming it** — the
`authz` verdict said "guards: none", and reading the file showed that was literally true. That is the
intended division of labour, and it is worth contrasting with R53/R54, where my own automated guard
sweeps produced false alarms because they did not know the plugin's custom guard wrapper.

## Hygiene

Test Subscriber deleted, victim page deleted, plugin deactivated and removed, all plugins deactivated.
