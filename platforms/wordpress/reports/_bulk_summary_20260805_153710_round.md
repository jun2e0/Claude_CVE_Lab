# Round summary — 2026-08-05 (band 5,000–50,000, seed 805631)

Selection: `# 20/856 targets (installs 5000-50000, intake=all/browse=popular/band-scan, order=random)`.
No top-up: 856 unscanned plugins remained in the band. Same band as the previous round
(seed 731020), new seed, no overlap in targets.

## Coverage

```
Targets 20 / Candidates 47 / Confirmed 1 / Manual-FP 44 / UNREAD 0
진입점 스윕(§H-7c): 완주 20/20, 진입점 31, NO-GUARD 8, nopriv+논스만 1, 미가드∩민감객체 1
engine7 축(§H): authbypass 1/1, rce 1/1, xss 3/3
```

`GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=20/20)`

T1 8 / T2 0 / entry-point-sweep-only 12. NOT COVERED 0. engine 2 (semgrep) on, all backstops on.
Axes that ran and starred **nothing** this round: `sqli`, `upload`, `ssrf` — the axes ran; that is
not the same as "not looked at".

---

## Confirmed — `elegro-payment` 1.0.0: unauthenticated payment-IPN authentication bypass

**20,000 active installs. CVSS 8.2 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N`. CWE-287.**
PoC pack: `poc/wp_elegro-payment_1.0.0_unauth-payment-ipn-auth-bypass/`.

The gateway registers a public IPN route from its **constructor** (`elegro-payment.php:68`), so it
is live whenever the plugin is active — WooCommerce instantiates every registered gateway class
regardless of whether the gateway is enabled:

```php
add_action('woocommerce_api_wc_elegro_payment', array($this, 'check_ipn_response'));
```

Its only authentication (`:195-208`):

```php
$requestHeaders = getallheaders();
if (!isset($requestHeaders[AUTHHEADER])) { wp_die('Access denied!'); }
$private_api_key_client = $this->get_option('private_api_key');
if ($private_api_key_client !== $requestHeaders[AUTHHEADER]) { wp_die('Access denied!'); }
```

Two facts combine: `isset()` is true for an empty string, and `get_option('private_api_key')`
returns `''` when the gateway was never configured — the field's **declared default**
(`init_form_fields`, `:105-110`). The check collapses to `'' !== ''` and an **empty**
`Elegro-Authorization` header is accepted as a genuine payment callback.

**Confirmed dynamically**, unauthenticated and cookie-less, and reproduced a second time straight
from the browser with `fetch(..., {credentials:'omit'})`:

| request | result |
|---|---|
| no header | `Access denied!` |
| wrong key | `Access denied!` |
| **empty header** | **`{"status":"success"}`**, order 557 `pending → processing` |
| **negative control** — key configured, empty header | `Access denied!` (real key still works) |

The negative control is what fixes the precondition precisely: **the Secret API Key must never
have been entered**. That is the post-activation default, not a state the admin has to create.

### Chaining (§I)

| attempt | result |
|---|---|
| destroy orders knowing **nothing** | ✅ a wrong amount is an `else`, not a rejection → `update_status('failed')`. Order 558 (real total 77.77, sent 1.0) → `failed`. Walking ids destroys the whole order book |
| `status != 'success'` | ✅ `cancelled` (order 559) |
| mark paid | ✅ `processing` + the merchant's "New order" mail fires |
| **the "must know the total" limit** | ✅ **dissolves** — the attacker places their own order and reads the total off the screen. This is why it is a payment bypass, not just status tampering |
| order-total oracle | ⚠ works (`success` vs `insufficient_funds`) but each probe sets the order `failed` — a destructive read, so **C:L not C:H** |
| options/users/files/post-meta write, privesc, POI, RCE | ❌ none — the handler only calls `update_status()` and `add_order_note()` |

**Venue: WPScan only.** Patchstack OUT (payment bypass is mVDP-only). Wordfence OUT twice over —
20,000 < 50,000, *and* business-logic/payment-bypass flaws are explicitly out of scope.
CVE due diligence: `probably_new` (search depth; no advisory names this plugin or handler; no
release since 2019-11-22 that could have silently fixed it).

---

## The more important result: engine 8 reported **0 entry points** on that plugin

`elegro-payment` — the one target in the round with a confirmed unauthenticated vulnerability —
came back `engine8(sweep)=0 entry point(s)` and `engine4(authz)=0 candidates`. Had either been
trusted, the plugin would have closed as having nothing to read. Rule 0-b, on the round's only
finding. Three separate defects, all fixed and regression-tested:

| defect | why it was silent |
|---|---|
| `woocommerce_api_` absent from `guard_sweep.REG`/`REG_CLOSURE` | the `/?wc-api=` route was not an entry point at all |
| unauth-ness decided by `"nopriv" in prefix` | this prefix carries no such token, so even once matched it would have been filed as **authenticated** |
| `authz.NOPRIV_AJAX_RE` matches only `w[pc]_ajax_nopriv_` | engine 4 blind to the same family |
| `authz.SENSITIVE_WRITE` has no WooCommerce order ops | `->update_status()` never matched (the generic `->update(` alternative needs exactly `update(`), so a handler that marks orders **paid** scored as having no sensitive write |

After: `engine4=1`, `engine8=1 entry point, 1 NO-GUARD, 1 unguarded+sensitive → reaches credential option`.

This is the same family as the `wc_ajax_` blind spot found last round. Corpus-wide scope was **not
measured** — a `grep -r` over ~3,000 plugin trees exceeded 10 minutes on this filesystem and was
abandoned rather than guessed at.

---

## n-day — `manual-image-crop` ≤ 1.13 (BAC, subscriber+) — **CONFIRMED, PoC built**

**8,000 installs · CVSS 6.5 `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` · CWE-862 · WPScan only.**
PoC pack: `poc/wp_manual-image-crop_1.13_subscriber-arbitrary-attachment-image-overwrite/`.

Confirmed dynamically after the fixes below. Subscriber user 113 — for whom
`current_user_can('edit_post', 560)` is **false** — overwrote admin-owned attachment 560:

| | |
|---|---|
| unauthenticated | `0` (login genuinely required; `wp_ajax_` only) |
| subscriber cookie, **no nonce** | `{"status":"ok"}` |
| thumbnail on disk | **1090 B `126c0f5c…` → 348 B `69e29938…`** |

Chaining: walking ids × sizes destroyed every derivative of two attachments (non-existent ids
return an empty body, so no knowledge of the media library is needed). Does **not** work:
full-size original (`'full'` is not a registered intermediate size → "wrong dimensions"), path
traversal (same allowlist), arbitrary content/webshell (`WP_Image_Editor` re-encodes from the
source), memory DoS (dimensions `min()`'d), unauthenticated reach. Patchstack OUT twice — its
BAC entry requires reaching a *sensitive object* (this reaches image files) **and** it wants the
latest version, while this is fixed in 1.14.

### Original engine-5 note

engine 5 caught v1.14 **silently adding the entire authorization layer**. v1.13 was literally:

```php
add_action('wp_ajax_mic_editor_window', 'mic_ajax_editor_window');
add_action('wp_ajax_mic_crop_image',    'mic_ajax_crop_image');
```

No nonce, no capability check. v1.14 added `check_ajax_referer('mic_crop')` +
`current_user_can('edit_post', $attachment_id)` on priority-1 authorizers. Primitive in ≤1.13: any
logged-in user crops/overwrites **any** attachment's image file. `editedSize` is allowlisted, so no
traversal. I checked whether the v1.14 fix is complete — it is: the priority-5 handlers read the
same `attachmentId`, so there is no parameter-confusion gap. No CVE on record.
**8,000 installs → WPScan only** (Wordfence needs ≥50,000 for this type).

---

## Cleared, with the reason (not "0 candidates")

- **`wonderplugin-slider-lite`** (25.75, the round's top score) — every handler is nonce +
  `current_user_can($userrole)`, and `userrole` defaults to `manage_options`. Both starred axis
  rows are **tool artifacts**: `axes/rce` "variable function call" matched `INSERT INTO $table_name (`
  inside a SQL string (the plugin has no variable function call anywhere), and `axes/authbypass`
  "secret compared with `==`" matched `$key == $default_lang` where `$key` is a `foreach` loop
  variable. Both will recur on other plugins — **not yet fixed**.
- **`cf7-invisible-recaptcha`** (19.0, `unauth_critical=1`) — the "SSRF" is
  `wp_remote_get(add_query_arg(..., 'https://www.google.com/recaptcha/api/siteverify'))`: hardcoded
  host, attacker controls query params only. The `hardcoded_ssrf` suppressor missed it because the
  literal is the **2nd argument of a nested call** — a third precision gap, also not yet fixed.
  Stored-XSS rows are admin-only (`add_menu_page(..., 'manage_options', ...)`).
- **`remove-admin-menus-by-role`** (24.0) — `unserialize()` reads columns written only by an
  admin-gated, `check_admin_referer('rambr')`-protected path. Second-order, no boundary crossed.
- **`variation-price-display`** / **`email-customizer-for-woocommerce`** — subscriber-reachable
  AJAX, but one writes a **fixed** option name with a server timestamp and the other writes the
  caller's **own** user meta.
- **`themezee-toolkit`** — `$active_tab` is allowlisted via `array_key_exists` before the echo.

⚠ 8 targets reported **0 entry points**. Given what `elegro-payment` just demonstrated, that is
"the sweep saw nothing", not "there is nothing".

---

## Toolkit defects found and fixed this round

Four were found by the round failing honestly rather than by looking for them:

1. **`kb._disk_cache_path()` keyed the consolidated cache on the dir's basename.** `test_kb.py`
   redirects `FAILED_DIR` to a temp tree but leaves `config.WORKSPACE` alone, so a test writing
   **one** record overwrote the real 24,230-record cache. Nothing errored; every later round just
   paid a cold re-read of 24k shards — **>13 minutes before the first line of output**, which is
   exactly what this round paid. Redirected dirs now cache inside their own tree.
2. **`kb._entry_from()` silently discarded unknown `context` keys**, and **`_upsert()`'s refresh
   whitelist omitted `dynamic`/`cve_due_diligence`**, so evidence could only ever land at first
   insert. The elegro chaining conclusion and CVE verdict were gathered, passed in, and vanished —
   the gate correctly reported `CHAIN-MISSING` for work that had actually been done. Both fixed;
   unknown context keys now warn instead of disappearing.
3. **`coverage_reconcile.py --slugs-file` did not skip `#` comments** while `bulk_scan.py --file`
   does, so the picker's own header lines were counted as slugs: 42 targets instead of 20, and 22
   invented `SWEEP-MISSING` rows named after run-together comment text.
4. **No way to close a correct detection of an already-confirmed defect.** The only closer was
   `mark_manual_fp()`, so sibling rows got filed as **false** positives to make the gate green —
   actively harmful, because `failed/` is the RAG that suppresses patterns on the next run. Added
   `kb.mark_duplicate_of()`; the two elegro sibling rows are linked, not slandered.

New regression tests: `test_kb.py` (real cache untouched by a redirected dir),
`test_guard_sweep_blindspots.py` (`woocommerce_api_` resolves **and** is classified
unauthenticated, in both guard_sweep and engine 4, with negative controls). `run_all.py` → ALL
SUITES PASS.

## Precision defects — now FIXED (follow-up in the same session)

All three were fixed after the round closed, each with negative controls
(`scripts/tests/test_precision_fps.py`, wired into `run_all.py`):

1. **`strip_lit()` was per-line**, and its string patterns require the closing quote on the same
   line — so every continuation line of a multi-line string looked like bare code. That is what
   made `INSERT INTO $table_name (` a HIGH "variable function call". Replaced with
   `strip_lit_stream()`, which carries quote/comment/heredoc state across lines. This was the
   biggest of the three: **a `{` inside a multi-line string was corrupting the brace depth that
   decides where functions begin and end**, silently mis-attributing later lines to the wrong
   function for *every* axis.
2. **`foreach ($x as $key => $v)` binds an array key, not a credential.** The secret-name pattern
   matches substrings, so bare `$key` looked like a secret every time it was compared. Variables
   bound as a foreach key in the same function are now excluded — with a negative control proving
   a real `$token` comparison still fires when some *other* loop uses `$key`.
3. **`_SSRF_CALL` stopped at a nested call's open paren** and returned just the function name, so
   the literal host in `wp_remote_get(add_query_arg(..., 'https://…'))` was never seen. Now reads
   the balanced argument; suppresses only when it holds a literal host **and** carries no request
   source, so a tainted base URL still survives as a candidate.

Verified on the plugins that produced them: `wonderplugin-slider-lite` went from
`engine7(axes)=2 starred (authbypass=1, rce=1)` to **0**.

## Still open

- Corpus-wide scope of the `woocommerce_api_` blind spot is unmeasured.
- `bulk_scan.py` stdout buffering: the log stayed 0 bytes for 13 minutes, indistinguishable from a
  hang. `python -u` did not help because the first `print()` is preceded by `kb.summary()`.
