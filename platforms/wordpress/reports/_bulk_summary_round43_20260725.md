# Round 43 — expanded-category 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** expanded high-risk categories, 1,000 ≤ installs ≤ 1,000,000, unscanned → 30 slugs
  (medical: kivicare-clinic-management-system; booking: hydra-booking, webba-booking-lite, tourfic; donation:
  leyka, wp-crowdfunding, knit-pay; directory/classifieds: simple-link-directory, advanced-classifieds-and-directory-pro,
  memberfindme; jobs: apply-online, job-manager-career; page-gen: multiple-pages-generator-by-porthas; …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 197 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 196 manual FP + **1 retained high-priority lead**

## Outcome (first)

- **1 genuine high-value lead retained (pending dynamic reachability confirmation):**
  **`multiple-pages-generator-by-porthas` 4.1.8 — potential UNAUTH SQL injection** in the `[mpg_spintax]` shortcode
  (`SpintaxController.php:66`) via the **urldecoded request URI**. **Distinct from the known MPG SQLi CVEs**
  (CVE-2023-2607 / CVE-2023-2608 are admin `orderby/order` in ≤ 3.3.17); this is a **frontend request-URI sink in the
  current version**. **Not yet confirmed** — reachability depends on MPG's virtual-page routing serving the shortcode
  template for an attacker-chosen URL containing `%22`.
- The other 196 candidates resolved to false-positive / by-design / admin-gated on manual review.

## The retained lead — MPG unauth SQLi (needs verification)

`controllers/SpintaxController.php:66`
```php
$requested_url  = MPG_Helper::mpg_get_request_uri();   // helpers/Helper.php:209 -> urldecode($wp->request)
$spintax_string = $wpdb->get_results(
    'SELECT `spintax_string`,`id` FROM '.$table.' WHERE `url` = "'.$requested_url.'" and `block_id` = "'.$block_id.'"'
);  // NO prepare / NO escaping
```
- `mpg_get_request_uri()` **urldecodes** `$wp->request`, so a `%22` in the requested path becomes a real `"` that
  closes the string literal → classic SQLi. `$block_id` is `sanitize_title` (safe).
- The query **fires whenever the `[mpg_spintax project_id="N"]` shortcode renders**, regardless of whether a row
  matches — so it is an **unauthenticated** SQLi *if* an attacker-chosen URL carrying `%22` is routed to a page/
  template that contains the shortcode (MPG serves its project template across a URL space via
  `template_redirect → mpg_view_multipages_standard`).
- **CVE-dedup:** the two known MPG SQLi CVEs are admin-side `orderby/order` in ≤ 3.3.17 — **not** this frontend sink.
  MPG is a vuln-heavy plugin (Wordfence lists 11 CVEs; a review flagged "43/49 entry points lacking auth checks").
- **Next step:** dynamic verification — stand up an MPG project (dataset + template containing `[mpg_spintax]`),
  request a generated URL with `%22 … -- ` and observe error/time-based injection; and a final CVE re-check for this
  exact sink before any packaging. KB: `65fdeec3d9c36f95` (`manual_verdict=likely_true_positive`, severity=high).

## The strong leads that were clean

- **`kivicare`** (medical) — `CommonSettings.php:58` interpolates `$request_data['id']` but it is **`(int)`-cast** on
  the line above (+ `esc_sql` on the value). No SQLi.
- **`apply-online`** — `output_attachment` echoes `file_get_contents($path)` but `$path` is
  `aol_crypt($_REQUEST['aol_attachment'],'d')` — AES-256-CBC decrypted with a key derived from **`wp_salt()`**, so an
  attacker cannot forge an encrypted path (no arbitrary LFI); also `read_application`/`save_application` gated.
- **`hydra-booking`** — `tfhb_meeting_paypal_payment_confirmation` (`nopriv`) does **real server-side PayPal
  verification** (OAuth token with the merchant secret → `GET /v2/checkout/orders/{id}`), compares against the DB
  `meeting_price` (not the client total), with `hash_equals` on the attendee hash. No payment bypass.
- **`simple-link-directory`** — the `nopriv` `qcopd_upvote` is nonce-gated with `$post_id=absint` + `$wpdb->prepare('…
  post_id=%d', $post_id)` (the old unprepared line is commented out).

## Note (patterns)

Reinforces: **`(int)`-cast on the line above** a string-interpolated query = FP (kivicare); a `file_get_contents`
whose path is **`wp_salt()`-encrypted** cannot be forged (apply-online) = FP; a payment-confirmation handler that
**re-fetches the order from the gateway API** and compares the **DB** price is not a bypass (hydra-booking); and the
key new lead shows the inverse — an **unprepared** query fed a **urldecoded request URI** is a real SQLi sink whose
only open question is routing reachability. Trace `urldecode($_SERVER/$wp->request)` into any interpolated query.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 43: **5,704 findings · 343 confirmed · 8,585 false positives.** A large, target-rich round (197
candidates across medical / booking / donation / directory plugins) that surfaced the session's first genuine SQLi
lead — **MPG 4.1.8 unauth SQLi (SpintaxController)** — pending dynamic reachability confirmation. The confirmed win
remains **blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38).
