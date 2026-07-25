# Round 50 — standard pool (recently-updated / random) + engine2 · 1 confirmed (High)

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 50`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 148 candidates (the largest round so far)
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 1 Confirmed · 145 manual-reviewed FP · 1 same-defect sibling · 1 kept as an annotated Candidate ·
  8 auto-FP spot-checked
- **First round using the new quick CVE mode** (protocol F-3-Q) — and it earned its keep on the first try.

## Outcome (first)

| # | Plugin | Defect | Access | CVSS | Venue |
|---|---|---|---|---|---|
| 1 | `wp-helper-lite` 4.7.5 | Per-order nonces minted from `order-received` **without checking WooCommerce's order key**; four `nopriv` handlers treat those nonces as authorization | **Unauthenticated** | **8.2** `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N` | **WPScan only** — see venue note |

Packaged in `poc/` (4 files). **CVE verdict: `probably_new`, not `new`** — see below, this one is not clean.

## 1 — WP Helper Lite: anyone can cancel any pending order

`functions/class.wps-frontend-setup-function.php`

```php
// whp_thankyou_enqueue()  :2072-2090
$order_id = absint( get_query_var('order-received') );
if ( ! wc_get_order($order_id) ) return;        // ← the ONLY check. No order-key comparison.
'cancel_nonce'   => wp_create_nonce('whp_cancel_expired_'   . $order_id),
'transfer_nonce' => wp_create_nonce('whp_confirm_transfer_' . $order_id),
```

WooCommerce guards the thank-you page with an order key; this code never looks at it. The order ID is
the only thing separating one customer's order from another's — **and the endpoint that mints the
matching nonce accepts any order ID.** So the nonce is not a secret, and the four `nopriv` handlers
registered at `:2033-2040` treat it as authorization with no `current_user_can()` and no ownership
check.

| action | handler | effect |
|---|---|---|
| `whp_cancel_order_expired` | `:2414` → `:2143` | `pending` → **`cancelled`** on any order ✅ confirmed |
| `whp_confirm_transfer` | `:2150` | `pending` → **`on-hold`** + attacker-chosen `_whp_transfer_sender/bank/last4` + order note + staff notification ✅ confirmed |
| `whp_support_request` | `:2424` | attacker-written order note on any order |
| `whp_upload_receipt` | `:2207` | image upload — **well built** (finfo sniffing, 5 MB cap, `wp_handle_upload`); reachable, but not the impactful part |
| `wpaap_frontend_ai_verify` | `wpaap-ajax-handler.php:1101` (nopriv at `:645`) | runs the shop's **paid AI Vision** check on the attacker's receipt, stamps `_whp_ai_verify_result` — **added 2026-07-26, see below** |

### Scope correction — does it touch payment? (user-flagged)

The user asked whether this touches payment. It does, more than my first pass reported: I had listed
`wpaap-ajax-handler.php:1107` as "a fifth consumer of the same token" **without reading it**. It is a
fifth *unauthenticated* endpoint (`nopriv` at `:645`) whose ownership check (`:1117`) only applies to
logged-in callers.

Chained unauthenticated, the attacker fabricates the transfer record → attaches a receipt image →
makes **the shop's own AI** adjudicate it and write the verdict onto the order. `valid` orders then feed
the operator's ready-to-confirm queue (`wpaap_vf_list` `:1231`, `wpaap_vf_stats` `:1311`). Every
corroborating signal the operator sees is attacker-supplied.

**It is still not a payment bypass, and is not written up as one.** The only path to `processing` is
`wpaap_ajax_aipay_order_action_handler` (`:674`) — `check_ajax_referer('wpaap_generate_nonce')` **and**
`current_user_can('manage_options')`, no `nopriv` registration. A human confirms, and reaching `valid`
is image forgery against a prompt that receives the real order total and the shop's receiving account.

Secondary impact worth its own line: each call spends one paid AI Vision request on the shop's key, and
the rate limit is **per order**, so iterating order IDs burns credits uncapped.

**CVSS unchanged (8.2)** — integrity already covered order-record manipulation and this does not cross
into payment completion. **Venue unchanged (WPScan)** — the Patchstack exclusion is about the object
class, and a narrative stopping one human click short must not be used to argue past it.

Reproduced with a session that **never held a cookie** (verified empty before and after): order 106
went `pending` → `on-hold` carrying `_whp_transfer_sender='RT ATTACKER'`, and a second untouched
pending order 107 went `pending` → `cancelled`.

**Reproduction trap worth keeping.** The JSON response lies. My first cancellation attempt returned
`{"success":true,"message":"Cancelled"}` while the order stayed `on-hold` — `whp_cron_cancel_order()`
only acts on `pending`, and my own `confirm_transfer` had already moved it. I re-tested on a clean
pending order rather than believing the response (protocol E-2). This is written into the PoC and the
submission pack so a reviewer doesn't repeat it.

**Honest bounds:** `C:L` (the same unauthenticated page also discloses that order's total, the shop
bank account and the transfer reference), `I:H` (arbitrary order destruction + falsified payment
state), `A:N`.

## CVE due diligence — quick mode worked, and the answer is honestly incomplete

`cve_check.py --quick` flagged a **duplicate suspect** immediately:
[CVE-2025-24737](https://nvd.nist.gov/vuln/detail/CVE-2025-24737) — CWE-862, unauthenticated,
"≤ **4.6.1**" — same class, same access level, same plugin. Per F-3-Q that is exactly the trigger to
drop to the full source check, so I did.

**The decisive versions are gone.** wordpress.org no longer serves 4.5 / 4.6 / 4.6.1 (available: 3.2,
4.0.1, 4.3, 4.4, 4.7–4.7.5). I read **4.4**, the closest obtainable version inside that CVE's range: it
is a different codebase (`mbwp_*`, `woocommmerce-toolkit/`) and this thank-you module **does not exist**
there — no `whp_confirm_transfer`, no `whp_cancel_order_expired`, no `order-received` handling. Its
nopriv surface (`saveTempo`, `removeDataTempo`, `getSettingInfo`, `showHtmlPanel`, `mbwp_send_mail`) is
exactly the shape a generic "Accessing Functionality Not Properly Constrained by ACLs" advisory
describes.

**What I could not verify:** the module could have appeared in 4.5/4.6 and CVE-2025-24737 could be about
it. NVD's text names no function. **Recorded as `probably_new`, not `new`**, with the gap written into
the KB record and the top of `submit.md`: a human must read the Patchstack advisory page for
CVE-2025-24737 before submitting, and file as an *incomplete fix* if it turns out to cover this module.

This is the quick mode behaving as designed — it errs toward "a human should look", and the deep check
is spent only where it's earned.

## Kept as an annotated Candidate

**`wpdm-premium-packages` 7.0.5** — `includes/libs/hooks.php:74` registers
`wp_ajax_nopriv_update_guest_billing` with **no nonce and no capability check**; its only protection is
that the order is addressed by an *encrypted* id. Verified rather than assumed: the key is a per-site
random in `__wpdm_enc_key` with AES-128-CBC/libsodium, `decrypt()` returns `''` on failure, and
`OrderRepository::update()` short-circuits on `empty($orderId)` before a prepared
`$wpdb->update(..., ['order_id' => …])`. A guest holding their own oid can only rewrite their own
billing record. Residual gap: no nonce means no CSRF protection at all, and any leak of an oid becomes
a direct write.

*(Bookkeeping correction: my batch-closure rule initially attached that note to the wrong file/line —
the scanner produced no record for `hooks.php:74` at all — which left a false cross-reference on nine
`cart-functions.php` records. Corrected in place; the analysis is now carried inline on those records.)*

## Chased and disproved

- **`linguise` 2.2.58 — the closest call of the round.** `/linguise/v1/sync` is registered with
  `permission_callback => '__return_true'`, the return value of `verifyRemoteToken()` is **discarded by
  the caller**, and the default `token` is `''` (`linguise.php:178`) — so on an unconfigured site,
  `{"token":""}` would pass the `$token !== $options['token']` comparison and reach
  `update_option('linguise_options', …)`. It does not, because `verifyRemoteToken()` POSTs the caller's
  JWT to Linguise's API and on any non-200 calls `HttpResponse::errorJSON(…, 403)`, which ends in
  `Helper::stop()` — the request **terminates** rather than falling through.
- **`wpdm-premium-packages`** — every admin AJAX action routes through `__::isAuthentic()`
  (`download-manager/src/__/__.php:741-771`), which enforces nonce **and** `current_user_can()` and
  `wp_die()`s on failure. F-1 sweep found no caller bypassing it.
- **`accessibility-checker`** — the nopriv highlighter makes an explicit per-caller authorization
  decision: `read_post` for authenticated users, and anonymous users are **denied by default** (opt-in
  filter defaults to false, and even then only publicly-viewable posts).
- **`activitypub`** — the `__return_true` routes are the protocol's public federation surface; the
  proxy and event-stream routes require OAuth scopes plus owner verification.
- **`gdpr-framework`** — carries in-tree remediation notes referencing its own `SECURITY-AUDIT.md`,
  including replacing a spoofable Referer gate with a real nonce and explicitly separating CSRF
  protection from identity verification before mutating consent rows — the same distinction as our G-2.
- **`booking`** — the AJAX dispatcher registers `nopriv` only for actions its own table tags as
  client-facing; admin-tagged actions get `wp_ajax_` only.
- **`location-weather`** (capability helper + nonce on every admin handler; the one nopriv action just
  re-renders a public shortcode), **`wpo365-msgraphmailer`** (same default-deny Graph allow-list as
  R48), **`yith-woocommerce-waiting-list`** (YITH `plugin-fw`, same conclusion as R46/R49),
  **`wpjam-basic`**, **`gm-woocommerce-quote-popup`**, **`addonify-compare-products`**,
  **`ai-copilot-content-generator`**, **`better-block-editor`**, plus the 15 T3 plugins.

## Venue correction (user-flagged, 2026-07-26)

**Patchstack paid bounty is out of scope for this finding.** Their IDOR criteria explicitly exclude
*"interactions with attachments, tickets, events, **orders**, or appointments"*, and this is order-state
manipulation. My first draft of `submit.md` said Patchstack was worth attempting — that was wrong, and
worse, **the rule was already written in our own `POC_FORMAT.md:87`**
("첨부/티켓/이벤트/주문/예약은 mVDP만"); I simply did not re-read it before writing the venue note.

Each other accepted category was checked and none honestly fits — *Broken Access Control* needs a
**sensitive** object (keys/secrets/hashes/backups), *Settings Change* needs WP **options**, *DoS* needs a
full site crash, and the order is not deleted so *Arbitrary Content Deletion* does not apply. Forcing one
would violate the standing "don't inflate to fit, change the venue instead" rule, and a reviewer would
reclassify it to IDOR-on-orders and reject it anyway.

**→ WPScan** (`IDOR` / `NO AUTHORISATION`, Unauthenticated) is the venue; it issues CVEs.
**→ Patchstack mVDP** only if Mat Bao Corporation is registered (`patchstack.com/database/vdp`).
`POC_FORMAT.md` now carries this failure inline so the next round cannot repeat it.

## Hygiene

Lab orders deleted, thank-you module setting reverted, all plugins deactivated.
