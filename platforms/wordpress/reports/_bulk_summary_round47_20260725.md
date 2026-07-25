# Round 47 — standard pool (recently-updated / random) + engine2 · 2 confirmed

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random`
  — the standing standard pool now documented in `CLAUDE.md` / `DIAGNOSIS_PROTOCOL.md` step 1
  (`--browse popular` / `top-rated` are **not** peer options)
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 247 candidates across 30 plugins
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 2 Confirmed · 241 manual-reviewed FP · 4 kept as annotated Candidates · 24 auto-FP spot-checked

## Outcome (first)

**Two confirmed missing-authorization defects, both with a recorded engine-6 verdict of `new`.**

| # | Plugin | Defect | Access | CVSS | Venue |
|---|---|---|---|---|---|
| 1 | `multiparcels-shipping-for-woocommerce` 1.30.36 (~4k) | REST route `custom/v1/shipment-status` registered `'permission_callback' => '__return_true', // make public (or secure later)`; no signature/secret/nonce | **Unauthenticated** | **5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` | Patchstack |
| 2 | `persian-woocommerce-shipping` 4.4.5 (~10k) | `wp_ajax_pws_install_cities` has **neither** `check_ajax_referer` **nor** `current_user_can`; one request drives ~1.4k `wp_insert_term` writes | **Subscriber+** | **5.4** `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` | Patchstack |

Both are modest — availability/integrity only, nothing readable back. Neither is worth overstating.

## CVE due diligence (protocol F-3 / F-3-R — reported whatever the verdict)

Both went through `cve_check.py` at **source level**, not listing level.

- **`multiparcels-shipping-for-woocommerce` → `new`.** NVD knows 7 CVEs for this plugin, so the search
  demonstrably works; the 4 conflict candidates were all other classes (CWE-79, CWE-352). Downloaded
  **1.15.4** and grepped: the strings `shipment-status` and `handle_shipment_status_webhook` do not exist,
  so the route postdates every published advisory.
- **`persian-woocommerce-shipping` → `new`.** NVD knows exactly **1** CVE:
  [CVE-2025-30898](https://nvd.nist.gov/vuln/detail/CVE-2025-30898) — CWE-79 stored XSS,
  `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:L`, "≤ 4.2.3". Different CWE, different vector, different S/UI, and
  zero conflict candidates for CWE-862. Then downloaded **4.2.3** (the last version that CVE covers) and
  read `includes/class-install.php` directly: line 15 registers `wp_ajax_pws_install_cities` identically
  and `install_cities()` already had no nonce and no capability check back then. The defect **predates**
  the only published advisory and is not what that advisory described — unreported, not a silent fix.

## 1 — MultiParcels: unauthenticated webhook, fatal on every call

`multiparcels-shipping-for-woocommerce.php`. The route is registered with `__return_true` and the vendor's
own comment `// make public (or secure later)`. There is no shared-secret or signature check anywhere on
the path (CWE-862). Independently, `$order_id` is read 7× inside `handle_shipment_status_webhook()` but is
never assigned — the assigning line is commented out.

Reproduced cookie-less: `POST /index.php?rest_route=/custom/v1/shipment-status` →
`HTTP 500 · Uncaught Error: Call to a member function get_meta() on false` at `:229`.
`debug.log` grew 19,736 → 28,101 bytes over 5 requests.

**Correction to my own earlier claim.** I first wrote that attacker JSON is logged unbounded via
`error_log(print_r($data, true))`. That is wrong — the fatal at `:229` precedes that call. Disproved by
sending 5 × 4 KB payloads and observing only fixed-size stack-trace growth. Impact is bounded to
error-log/CPU consumption per request, hence `A:L` and nothing more.

## 2 — Persian WooCommerce Shipping: Subscriber rebuilds the shipping taxonomy

`includes/class-install.php:15` registers `wp_ajax_pws_install_cities`; `install_cities()` (`:58`) starts
straight at its transient guard. The omission is specific to this one action — the plugin's sibling
handlers *do* check nonces (`class-notice.php:199`, `:216`).

Reproduced against WooCommerce 10.9.4 + pws 4.4.5:

| request | result |
|---|---|
| no session at all | `HTTP 400` body `0` — proves the action is `wp_ajax_` only, not `nopriv` |
| plain **Subscriber** cookie, **no nonce field at all** | `HTTP 200` body `true` |

State check (judged by state, not by response — protocol E-2): `state_city` went **0 → 1,425 terms** and
`pws_install_cities` was set to `1`. `user_can(32,'manage_options')` and `manage_woocommerce` were both
false.

**Honest impact bounds.** The loop is idempotent (`array_diff` against installed cities), so on a shop that
already installed the list the expensive path does not re-fire. The real effects are (a) **integrity** — any
province/city the owner deleted to restrict shipping coverage is silently restored, and (b)
**availability** — the first run costs ~1.4k term inserts under `set_time_limit(0)` from a single
low-privilege request. The 10-minute `pws_installing_cities` transient is **not** a rate limit: it is
deleted at the end of a successful run, so runs chain back to back. The missing nonce additionally makes
this CSRF-triggerable against an admin.

## Kept as annotated Candidates (real, below the submission bar)

- **`link-library` 7.9.3 — unauthenticated upload without `sanitize_file_name()`** (`usersubmission.php:471/537`).
  The upload itself is real and was reproduced cookie-less (3 files written into
  `wp-content/uploads/link-library-files/`). Every escalation was **measured** and failed:
  - `../../../rt_escape.pdf` landed **inside** the directory — PHP's own rfc1867 parser basenames
    `$_FILES[...]['name']` before the plugin sees it. Nothing was written outside.
  - the `linkfileallowedtypes` allowlist refused `.php` (message 28).
  - `rt_exec.php.pdf` is stored verbatim but **not executed** on stock `wordpress:apache` — `GET` returns
    literal `<?php …` source with `content-type: application/pdf`.
  - overwriting an existing file is refused (`:139`, message 29).

  Verdict: a real hardening defect with no crossable boundary in a vendor-supported configuration. It
  becomes a stored-XSS primitive only if the owner adds `svg`/`html` to the allowlist, and RCE only under
  an `AddHandler` multi-extension server misconfiguration — both operator configuration, not plugin defect.

- **`simple-social-buttons` — unauthenticated write to an arbitrary post's meta** (`:413`).
  `ssb_fetch_data` is `nopriv` with only a public front-end nonce, and `:717` runs
  `update_post_meta($post_id, 'ssb_cache_timestamp', …)` on any `(int)$_POST['postID']`. The key is
  plugin-owned and the value is a server-computed integer, so no boundary is crossed — recorded rather
  than dismissed because it is genuinely an unauthenticated write to an arbitrary object.

## Two self-corrections worth keeping

1. **`link-library` "not_confirmed" had the wrong reason.** My first pass concluded "the upload branch was
   never entered" and left the cause unknown. The real cause was mundane and **not a security control**:
   the handler needs `$validcat`, set only inside `foreach ($captureddata['link_category'] …)`
   (`usersubmission.php:288-314`). With `showaddlinkcat='hide'` the shortcode renders no category field, so
   my POST carried none. The handler still reads `$_POST['link_category']` unconditionally (`:26-34`) — **a
   hidden field is not a gate.** Adding `link_category[]=<id>` made the submission persist immediately.
   Lesson: when a probe "fails", find the line that rejected it before writing anything down.

2. **A buggy execution probe self-reported success.** My `.php.pdf` execution test searched the response for
   a marker string that also appears in the *un-executed source*, so raw source scored as `EXECUTED`.
   Re-tested with a marker that can only exist after evaluation: not executed. Any "confirmed RCE" that
   rests on a substring match must use a marker the source cannot contain.

## Chased and disproved

- **`link-library` stored SSRF via `?link_library_rss_preview=`.** The chain is real up to the sink: the
  dispatcher (`link-library.php:2288`) fires unauthenticated with no option check, `rsspreview.php:4` reads
  `link_rss` meta for any `$linkid` regardless of post status, and an unauthenticated visitor **can** store
  that meta (`usersubmission.php:485`, `esc_url` permits http/https). Verified end to end: a cookie-less
  POST stored `link_rss=http://internal-secret/` on pending post 100, and a cookie-less GET reached the
  branch. It stops at `fetch_feed()` → `wp_safe_remote_get()` → `wp_http_validate_url()`, which core
  returns **false** for on private hosts — confirmed directly, and the internal nginx logged **no**
  request. Not an SSRF finding.
- **`instawp-connect`** — all 35 `__return_true` routes are backed by bearer `hash_equals`; the standalone
  `iwp-serve` / `iwp-dest` endpoints require a per-connection migrate key + `api_signature`.
  *(A script I wrote flagged `set_config` / `auto_login` / `delete_events` as unvalidated — that was my
  script's false positive: it searched all files and took the first function-name match. All three validate.)*
- **`stylish-cost-calculator`** — every AJAX action is registered *inside*
  `if (current_user_can('manage_options'))`, so for a subscriber the action is never hooked at all.
- **`wdesignkit`** — single gated dispatcher (`wdkit_nonce` + `manage_options`) and the filter callbacks
  re-apply the same check; the deactivation-feedback nonce is minted only on `plugins.php`.
- **`motopress-hotel-booking-lite`** — the CSV download is capability- + nonce-gated *and* `realpath()`
  containment-checked; `delete-blocks` requires `MANAGE_RULES`.
- **`nelio-ab-testing`** — the `__return_true` proxy route is not registered unless an admin opts in, and
  its destination host is hardcoded; the caller's `path` is a path segment only.
- Also cleared: `advanced-301-and-302-redirect`, `yith-infinite-scrolling` (YITH `plugin-fw` vendor bundle),
  `gdpr-cookie-consent`, `axiachat-ai`, `wp-job-openings`, `softaculous`, `simple-restrict`,
  `woo-wholesale-pricing`, `wt-eu-withdrawal-button`.

## Hygiene

Test page, submitted link posts, uploaded probe files, the `state_city` terms (1,425), the
`pws_install_cities` option and the test subscriber were all removed; every plugin deactivated.
