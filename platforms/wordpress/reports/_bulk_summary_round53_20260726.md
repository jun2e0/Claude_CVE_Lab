# Round 53 — standard pool (recently-updated / random) + engine2 · 0 confirmed, 1 kept

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 53`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 110 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 0 Confirmed · 109 manual-reviewed FP · **1 kept as an annotated Candidate** · 15 auto-FP spot-checked

## Outcome (first)

**No submittable vulnerability this round.** The one lead worth keeping —
`global-payments-woocommerce` — is a genuine missing-authentication defect that I could only
**partially** verify, because finishing the proof would have required contacting Heartland/Global
Payments' production systems. I stopped at that line deliberately and recorded exactly where.

## The kept lead: global-payments-woocommerce 1.21.1 — unauthenticated gift-card oracle

`HeartlandGiftGatewayBlock.php:57-64` (and the classic-checkout twin at `HeartlandGateway.php:203-210`)
register **four** gift-card actions for logged-out callers. `ajax_apply_gift_card()` carries this comment:

```php
// Note: Nonce verification is not used here as the frontend JS does not send one
// Security is maintained through WordPress AJAX authentication and input sanitization
```

That justification is **false for a `nopriv` action** — there is no authentication on
`wp_ajax_nopriv_`. `$_POST['gift_card_number']` and `$_POST['gift_card_pin']` flow into
`giftCardBalance()`, whose replies distinguish missing PIN / *"incorrect or not yet activated"* /
*"zero balance"* / success-with-balance. That is an unauthenticated, un-rate-limited oracle for gift
card number+PIN validity and balance.

**Proven locally** — with no cookie and no nonce:

| request | response |
|---|---|
| `action=use_gift_card` | `{"error":true,"message":"PINs are required. Please enter a PIN and click apply again."}` |
| `action=get_applied_gift_cards` | `{"success":true,"cards":[]}` |
| control: unregistered action | `0` |
| before enabling the gateway | `0` (confirms the config gate) |

**Deliberately NOT done.** Supplying a real card number + PIN calls
`$this->gift_card->balanceInquiry()->execute()`, which uses the GlobalPayments PHP SDK's **own cURL
transport** — not WP HTTP, so the `pre_http_request` interception trick that worked in R52 cannot
intercept it — and would reach Heartland's production systems. Out of scope. **The oracle behaviour is
therefore inferred from code, not observed**, and the KB record and any submission say so plainly.
Kept as an annotated Candidate rather than promoted to Confirmed.

## Method failure worth recording: my own guard sweep lied to me

`link-whisper` (surface **106.5**, the round's T1) has 79 AJAX actions and ~51 SQLi/LFI/XSS candidates.
My automated F-1 sweep reported **10 handlers with neither a capability check nor a nonce**, including
`wpil_wizard_save_oai_key` — which writes an OpenAI API key. That looked like the round's finding.

It was wrong, and the fault was mine: the regex did not know about the plugin's **custom guard wrapper**
`Wpil_Base::verify_nonce()`. Reading the bodies showed every one of those 10 calls it, and that wrapper
binds the nonce to `$user->ID . $action` and is minted only in wizard templates on capability-gated
admin screens. **This is the same failure shape as R51's vikbooking sweep** — a guard sweep is a
hypothesis, and it is worthless until it has been taught the plugin's own guard helpers. Recorded in
`DIAGNOSIS_PROTOCOL.md`.

## Chased and disproved

- **`product-addons`** — a REST route with `permission_callback => '__return_true'` that accepts file
  uploads, with a nonce that is public on product pages. Effectively unauthenticated upload, so I tried
  hard to break it: fixed safe extension allowlist enforced twice, a DOM SVG sanitizer that strips
  script/`foreignObject`/`animate*`/`set`, removes every `on*`, blocks `javascript:`/`data:`, confines
  `<use>` to `#fragments` — **and writes the cleaned DOM back** — plus a generated `.htaccess` forcing
  `Content-Disposition: attachment`, plus rate limiting. I specifically tested the namespace-prefixed
  `<x:script>` evasion against PHP's `getElementsByTagName` and **it is caught** (PHP matches on local
  name; verified by running it, not by assuming).
- **`drag-and-drop-multiple-file-upload-for-woocommerce`** — `nopriv` upload *and* a `nopriv` endpoint
  that hands out the nonce, so the gate is effectively open; but the upload is layered
  (`sanitize_file_name` → `is_uploaded_file` → configurable extension allowlist → `wp_check_filetype_and_ext`
  against WP's default mimes → 60/min throttle). Even an admin who adds `php` to the plugin's own
  allowlist cannot land executable code, because the WP mime check still rejects it.
- **`json-api-user`** — surface 0.0, so I read it by hand precisely because a REST user-creation plugin
  is where automation is blind. `role` **is** in `$allowed_params`, but line 168 overwrites
  `$user['role']` with `get_option('default_role')` after the loop. The escalation path is closed.
- **`shareadraft`** — I suspected `can_view()` ignored expiry (it compares only id+key). Tracing upstream
  disproved it: `clear_expired()` runs on `init` for every request and drops lapsed shares first.
  Corrected before reporting. *Recorded but not filed:* share keys are `uniqid('baba'.$id.'_')` —
  microtime in hex, not random (CWE-330); practical only with knowledge of the share time, so honestly low.
- **`toocheke-companion`** (surface 17.5) — the unauth prefs endpoint is gated by a per-subscriber
  `bin2hex(random_bytes(32))` token, not by its public nonce. *Noted:* its image-protection hash derives
  a secret from `site_url().home_url().DB_NAME` truncated to 10 md5 chars — weak, but it guards URL
  obfuscation only, so forging it grants nothing already unreachable.
- **`gspeech`** — `streamer.php` does `define('ABSPATH',1)` and *then* checks `defined('ABSPATH')`, so its
  own direct-access guard is self-defeating and `$_GET['l']`/`$_GET['token']` are unsanitised. Still not
  SSRF: they land in the **query string** of a hard-coded `translate.google.com` URL and
  `CURLOPT_FOLLOWLOCATION` is unset. A real code defect, not a submittable one.
- **`morkva-ua-shipping`** — the "LFI" `require_once` is allowlisted via
  `in_array($key, array_keys(MRKV_UA_SHIPPING_LIST), true)`, and every handler checks both a nonce and
  `current_user_can('edit_shop_orders')`.
- Also cleared: `squirrly-seo` (HMAC-signed identity endpoint; literal cache filenames),
  `checkoutwc-lite`, `brands-for-woocommerce` (BeRocket framework), `woo-product-table`,
  `order-delivery-date-for-woocommerce`, `power-captcha-recaptcha`, `ontrapages`, `jw-player-7-for-wp`,
  and the remaining T3 plugins.

## Engine pattern artifacts (extends R52's G-3 list)

Two more "sink-shaped text" hits, both the same family as R52's `$args['include']`:

- **`checkoutwc-lite/includes/Adapters/CartItemFactory.php:26`** — the include/require hit is the local
  variable **`$include`** (`$include = $exists && $non_zero && $visible`).
- **`squirrly-seo/controllers/Api.php:127`** — the XSS "echo" hit is a local variable named **`$echo`**,
  `wp_json_encode`d into a `WP_REST_Response`.

## Hygiene

Heartland gateway option deleted, `global-payments-woocommerce` and WooCommerce deactivated, temp PHP
helpers removed from the container, all plugins deactivated.
