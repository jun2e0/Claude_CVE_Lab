# Round 49 — standard pool (recently-updated / random) + engine2 · 2 confirmed

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 49`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 94 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 2 Confirmed · 85 manual-reviewed FP · 5 annotated as same-defect siblings · 2 kept as annotated
  Candidates · 12 auto-FP spot-checked

## Outcome (first)

| # | Plugin | Defect | Access | CVSS | Venue |
|---|---|---|---|---|---|
| 1 | `master-addons` 3.1.6 | Three `nopriv` popup handlers gated **only** by a nonce the plugin prints into the **public** front-end script; `disable_expired_popup` persistently switches off any popup | **Unauthenticated** | **5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | Patchstack (Settings Change) + WPScan |
| 2 | `real3d-flipbook-lite` 5.0.5 | `wp_ajax_nopriv_pdf` bound to a method that **does not exist** → fatal on every unauthenticated call | **Unauthenticated** | **5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` | WPScan (low value, stated as such) |

Both packaged in `poc/` (4 files each). Both carry a recorded engine-6 verdict of **`new`**.

## 1 — Master Addons: the nonce-is-not-authorization pattern, in its purest form

`inc/admin/popup-builder/class-popup-frontend.php`. Line `:33` hooks `enqueue_frontend_assets()` to
`wp_enqueue_scripts`, and `:49-51` localizes `wp_create_nonce('jltma_popup_frontend')` into the public
script — **every anonymous visitor is handed a valid token in the page source.** Lines `:34-39` then
register three handlers for `wp_ajax_nopriv_` whose only gate is that same nonce; **none** calls
`current_user_can()`.

A nonce is a CSRF control, not an authorization control. Because the endpoints are `nopriv`, the caller
was never expected to be authenticated — a capability check was the only thing that could have
restricted them, and there is none. (Protocol G-2; same shape as the R46 YITH finding.)

| action | handler | effect |
|---|---|---|
| `jltma_popup_disable_expired` | `:650` | `_jltma_popup_activation` → `'no'` + rewrites `_elementor_page_settings`. **Deliberately does not require `post_status === 'publish'`** (vendor comment `:662-664`) |
| `jltma_popup_track_view` | `:471` | `_jltma_popup_views` + 1 |
| `jltma_popup_track_conversion` | `:499` | `_jltma_popup_conversions` + 1 |

Reproduced end to end with a session that **never held a cookie** (verified empty before and after):
nonce `6cf8c830f2` harvested from the front page logged-out → cookie-less POST → HTTP 200
`{"success":true,...}` → **judged by state**: `_jltma_popup_activation` `yes` → `no`,
`popup_disable_automatic` `yes` → `no`. The sibling tracker also succeeded cookie-less.

Targets are not secret: `prepare_popups_data()` (`:452-453`) publishes `'id'` in the same localized
object and `render_popups()` emits `#jltma-popup-id-<ID>`. The handler is additionally a clean oracle —
`popup_id=105` succeeded while `1` and `999999` returned `"Invalid popup"`.

**Honest bounds:** `C:N` (only a status message is returned), `A:N` (the site stays up). `I:L` **not**
`I:H` — the loss is one plugin feature and an administrator can re-enable it, though it stays off until
someone notices.

## 2 — Real 3D FlipBook: an unauthenticated action pointing at nothing

`includes/Real3DFlipbook.php:500-501` registers `wp_ajax_pdf` / `wp_ajax_nopriv_pdf` → `serve_pdf()`,
which is **never defined**. Verified exhaustively rather than with one grep: those two lines are the only
occurrences in the plugin, the class has no `extends`, no traits and no `__call()`. Cookie-less
`POST action=pdf` → **HTTP 500**, `Uncaught Error: Call to undefined method ... serve_pdf` at
`class-wp-hook.php:341`.

Measured: 5 requests grew `debug.log` 40,701 → 43,576 bytes (~575 B/request); a 4 KB padded body did
**not** change the growth, so the logged content is the fixed-size trace, not attacker data.
`C:N`/`I:N`/`A:L`. Written up as the low-value finding it is.

## CVE due diligence (F-3 / F-3-R — reported whatever the verdict)

**`master-addons` → `new`.** 4 CVEs known. Only conflict candidate at the same access level is
CVE-2025-63053 (CWE-639, `PR:N` but `C:L/I:N` — the opposite impact vector). Source check: downloaded
**2.0.9.9.4** and **2.1.3** (the highest version *any* published master-addons CVE covers) — the entire
`inc/admin/popup-builder/` directory **does not exist** in either, and neither
`jltma_popup_disable_expired` nor `jltma_popup_frontend` appears. The popup builder is a later 3.x
feature.

**`real3d-flipbook-lite` → `new`, and this one required real work.** NVD lists a **CWE-862 Missing
Authorization for this exact plugin** — CVE-2026-25423, "≤ 4.19.1" — the same CWE as our finding.
Downloading 4.19.1 was **not** sufficient to clear it, because the defective registration already
exists there (`:498-499`, `serve_pdf` absent in 4.19.1 too). So I identified what CVE-2026-25423 actually
patched by **diffing 4.19.1 → 4.19.2**: the only security-relevant change in the whole release is the
admin menu — the Settings submenu went from
`$capability = get_option('real3dflipbook_capability','publish_posts')` (Author-level by default) to the
literal `'manage_options'`. That is the CVE, and its `PR:H` scoring fits a privileged settings page, not
an unauthenticated endpoint. The `nopriv` `pdf` action was untouched.

This is the R46 lesson applied: a matching CWE plus an overlapping version range is *not* clearable by
reading a database listing, and not even by confirming the code existed back then — it takes finding
the patch.

## Chased and disproved

- **`js-support-ticket` 3.1.6** — 9 SQL candidates, checked individually. Seven use `prepare()` with
  `%d`/`%s` behind `is_numeric()` guards. The one unprepared query (`user.php:180`,
  `WHERE socialid = '...'`) is not injectable: WP slashes `$_COOKIE`, and `JSST_sanitizeData()` is a
  thin `sanitize_text_field()` wrapper that does not unslash — the documented magic-quotes FP class. It
  is also dead: every writer in this release sets `socialid` to `null`.
- **`easy-facebook-likebox` 6.7.8** — all five AJAX actions call the shared gate
  `esf_check_ajax_referer()`, which requires nonce **AND** `manage_options` (F-1 sweep: every caller
  enumerated, none bypasses it).
- **`auto-install-free-ssl` 4.7.0** — 25 candidates, all on `manage_options` admin screens; the single
  AJAX action checks capability + nonce and namespaces the option key to `aifs_`.
- **`quick-interest-slider` 3.1.8** — kept as an annotated Candidate: `qis_process_form()` runs from the
  public shortcode with no nonce and reaches `wp_handle_upload()`, so unauthenticated upload is real —
  but the name is stripped by `preg_replace('/[^A-Za-z0-9. ]/','',$name)` (no traversal) and no `mimes`
  override exists anywhere in the plugin, so core's allow-list applies. Same conclusion as R47's
  link-library.
- **`fastpixel-website-accelerator` 1.9.0** — kept as an annotated Candidate: `run_action()` on
  `admin_init` instantiates `FASTPIXEL_Action_{sanitize_key($_REQUEST[...])}` and its action classes gate
  inconsistently (three check `manage_options`, two check only a nonce). Not crossable: those two nonces
  are minted only on the `manage_options` settings screen and WP nonces bind to the user.
- **`the-courier-guy`** — nopriv handler writes only to the caller's **own** WooCommerce session.
- **`responsive-block-editor-addons`** — nopriv `cf7_shortcode` interpolates `intval($_POST['formId'])`
  only.
- **`hashbar`** (`get_pages_posts` starts with `manage_options` despite the nopriv registration; the
  analytics insert is `prepare()`d), **`holler-box`** (EDD updater SDK), **`surecookie`** /
  **`designsetgo`** (`call_user_func` on the plugin's own registry callbacks), **`master-addons` kit
  importer** (nonce + `manage_options`/`import`), plus the 15 T3 plugins.

## Hygiene

Lab popup post deleted, `debug.log` truncated, every plugin deactivated.
