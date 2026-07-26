# Round 58 — widened pool (`--max 100000 --pages 200`) + engine2 · 1 confirmed

> **번호 주의:** `roundNN` 시리즈는 내 라운드다. 협업자는 `_bulk_summary_<타임스탬프>.md` 로 쓰고
> 커밋 메시지에서 이미 "R57" 을 사용했으므로, 공유 로그에서 번호가 겹치지 않도록 내 것은 **R58** 로 건너뛰었다.
> 라운드 번호는 단일 시퀀스가 아니다.

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 100000 --all --browse updated --random --pages 200 --seed 57`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 27 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — **1 Confirmed** · 27 manual-reviewed FP · 5 auto-FP spot-checked

## Outcome (first)

| Plugin | Defect | CVSS 3.1 | Venue |
|---|---|---|---|
| `robokassa` 1.8.8 | **Unauthenticated arbitrary WooCommerce order → `failed`**: the payment callback's *invalid-signature* branch still writes to the caller-named order | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` **7.5** | **WPScan** (`NO AUTHORISATION`, Unauthenticated) |

PoC package in `poc/wp_robokassa_1.8.8_unauth-arbitrary-order-status-manipulation/` (gitignored).
Built **against `POC_FORMAT.md` section by section** this time, and all four flows were exercised:
`poc.py` standalone, and the helper button page 🟢 → ① 공격 → 🔴 → 리셋 → 🟢.

## The finding

`robokassa_payment_wp_robokassa_checkPayment()` is hooked to **`parse_request`** (`wp_robokassa.php:405`),
so it runs unauthenticated on every front-end request. Entry gate is only
`$_REQUEST['robokassa'] === 'result'`. It computes an expected MD5 and compares with loose `==`
(`:818`). The bug is the **failure** branch (`:895-903`):

```php
} else {
    $returner = 'BAD SIGN';
    $order = new WC_Order($_REQUEST['InvId']);
    error_log('REQUEST: ' . print_r($_REQUEST, true));
    $order->add_order_note('Bad CRC '. $crc_confirm .' . '. $_REQUEST['SignatureValue']);
    $order->update_status('failed');
}
```

A failed authenticity check must abort. This one instead loads a caller-chosen order, **writes the
correct expected signature into an order note**, dumps the whole request to the error log, and sets the
order to `failed`.

**Dynamically confirmed.** Anonymous GET, no cookies, deliberately invalid signature →
HTTP 200 `BAD SIGN`, and `wp wc shop_order get 129 --field=status` went `processing` → **`failed`**.
Order notes then held `Bad CRC B8C82F9D682DCBEFBBEB4C1A80430E6B . DEADBEEFNOTAVALIDSIGNATURE`.

**Evidence asymmetry, stated rather than smoothed over.** Replaying that leaked CRC returned `OK129`
and moved the order `pending` → `processing`, i.e. the paid branch ran. But
`wp option get robokassa_payment_shoppass2` reported the option **does not exist** — the lab had the
plugin active but unconfigured, so the signature was computed over an *empty* secret. So:

- **Leg 1 (unconditional, any configuration, no secret):** force any order to `failed`. This is the finding.
- **Leg 2 (conditional):** mark an order paid — needs either an unconfigured `shoppass2` or the ability
  to read the order note that leg 1 writes. `add_order_note()` defaults to admin-visible.

The submission says exactly this; leg 2 is not presented as unconditional payment bypass.

**Venue** is WPScan because Patchstack's IDOR criteria explicitly exclude *"interactions with … orders"*
and their *Broken Access Control* category needs a **sensitive object** — the same rule `POC_FORMAT.md`
records from the R50 wp-helper-lite mistake.

## Chased and disproved

- **`aibuddy-openai-chatgpt`** — three `exec` sinks in `src/Rest.php` looked like command injection.
  They are `$this->ai->exec(...)`, a **method name** on the AI client — the G-3 artifact family again
  (R55's `$include`/`$echo`, R52's `$args['include']`). The real question, route authorisation, checks
  out: `/ai/generator/*` uses `AuthGate::authorized()` = `current_user_can('editor') ||
  current_user_can('administrator')`; settings routes use `manage_options`. Role-names-as-capabilities
  is crude but fails **closed**.
- **`tuxedo-big-file-uploads`** — `$_REQUEST['name']` reaches `chunk_path()` completely unsanitised,
  which reads like arbitrary-write. It is not: `chunk_path()` is
  `sprintf('%s/%d-%s.part', $temp_dir, get_current_blog_id(), sha1($file_name))` — the name is
  **hashed**, so it only influences the hash. Handler also requires `upload_files` +
  `check_admin_referer('media-form')`.
- **`wp-db-backup`** — whole backup surface is admin-only (`can_user_backup()` →
  `current_user_can('import')`). *Recorded as a pattern, not filed:* `validate_file()`'s traversal check
  calls `error(['kind'=>'fatal'])`, and `error()` contains no `die`/`exit` — so the check **does not
  halt execution**. A guard that doesn't guard; harmless here only because of the admin gate.
- **`media-cleaner`** — every REST route gated by `manage_options` via `can_access_settings` /
  `can_access_features`.
- **`kadence-woocommerce-email-designer`** — import/export hangs off `customize_register`, so the
  Customizer's `edit_theme_options` gate applies, plus per-action nonces.
- Also cleared: `slim-seo`, `press-this`, `pymntpl-paypal-woocommerce`, `block-editor-colors`,
  `draw-attention`, `envo-extra`, `infixs-correios-automatico`, and the 18 T3 plugins.

## Did widening the pool help?

Yes, on target quality; not on candidate volume.

| | R56 (pool exhausted) | R58 (widened) |
|---|---|---|
| Picker | `# 30/70 targets`, two 10-min timeouts | completed, no timeout |
| Candidates | 173 | 27 |
| Confirmed | 0 | **1** |
| High-prior classes drawn | few | backup, chunked upload, media deletion, auth, **3 payment gateways** |

Note the inversion worth remembering: **the round with 6× fewer candidates produced the finding.**
R56's 173 candidates were mostly notice-dismiss and vendor-SDK noise from large plugins; R58's pool
contained payment callbacks, and the confirmed bug came from one of them — a plugin engine0 scored at
only **2.0** surface. Candidate count is not a yield signal.

## Hygiene

Helper mu-plugin removed, test orders deleted, `rt_rk_victim_order` option deleted, `robokassa` and
WooCommerce deactivated and the plugin directory removed.
