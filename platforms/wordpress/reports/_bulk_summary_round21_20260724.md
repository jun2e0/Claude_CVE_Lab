# Round 21 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,460 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 42 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**
- **Recon-priority tweak (user request, deliberately moderate):** `rt/triage.py` gained an **additive**
  `_B_UNAUTH = 1.5` bonus for candidates that `precision.py` resolved to `entry=unauth` / `entry=rest-open`.
  Existing weights (authz 3.0 / dataflow 2.5 / high-risk sink 2.0 / other 0.5) unchanged, so authenticated
  classes — which produced nearly every confirmed finding in rounds 6–20 — are not displaced. T3 spot-check list
  now also includes unauth-entry hits. **Target selection stayed uniformly random on purpose**: the bias is on
  *where to read deeply*, never on *what to look at*.

## Outcome (first) — after engine3 dynamic verification

- **4 NEW CONFIRMED findings, all in `solace-extra` v1.6.0** (~10,000 installs). One PoC package **per
  vulnerability** (standing rule):
  1. **`poc/wp_solace-extra_1.6.0_subscriber-destructive-demo-import/`** — Subscriber → wipes `theme_mods_*`
     (`remove_theme_mods()`) and `sidebars_widgets`, deletes nav menus and all Elementor templates.
     **CVSS ~7.1.** Strongest of the round.
  2. **`poc/wp_solace-extra_1.6.0_subscriber-theme-install-switch/`** — Subscriber → `switch_theme()` site-wide,
     **but only where the site is not already on the Solace theme** (see the corrected venue section).
     **CVSS ~6.4** (revised down from 8.1).
  3. **`poc/wp_solace-extra_1.6.0_subscriber-missing-auth-sitebuilder-status/`** — Subscriber → arbitrary
     `_solace_<part>_status` post-meta write on any post + bulk-deactivation of live templates, **no nonce at
     all**. **CVSS ~5.4.**
  4. **`poc/wp_solace-extra_1.6.0_unauth-unpublished-content-disclosure/`** — **unauthenticated** read of
     draft/private Site Builder content. **CVSS ~5.3.** The only unauth finding.
- **1 open low finding (code-verified, not dynamically reproduced):** `visual-form-builder` 3.1
  `sort_field()` — `wp_ajax_` with no nonce and no capability; a Subscriber can reorder/reparent any form's
  fields. No SQLi (`$wpdb->update` is prepared). Impact genuinely **Low**; recorded honestly, not packaged.
- **38 pipeline candidates → manual false positive**, each with a written reason in the KB.

## The finding behind TWO of the four: a leaked privileged nonce

`Solace_Extra_Admin::enqueue_scripts()` is hooked to `admin_enqueue_scripts` **with no `$hook` filter**
(`includes/class-solace-extra.php:178`), so `wp_localize_script(..., 'ajax_object', ['nonce' =>
wp_create_nonce('ajax-nonce')])` prints that token on **every** wp-admin page — including `profile.php`, which
any Subscriber can load. Several handlers use that nonce as their **only** gate, with no `current_user_can()`.

**Correction (2026-07-24):** an earlier version of this report said "three of the four". That was wrong — F3
(`solace_update_sitebuilder_status`) has **no nonce at all** and does not involve the leak; it is an independent
defect. The leak explains **F1 and F2 only**.

**Scope of the leak is wider than F1+F2.** Auditing all 20 `'ajax-nonce'` verification sites, **five**
state-changing handlers are nonce-only with no capability check — and the read-only ones make nine:

| AJAX action | Persistent effect | Extra precondition |
|---|---|---|
| `action-import-zip` | `remove_theme_mods()` + `update_option('sidebars_widgets', array())` + deletes all Elementor templates | Elementor active |
| `update_logo2` | `set_theme_mod('logo_logo'/'logo-footer_logo')` — **lab-confirmed**, and the stored value is malformed JSON (unquoted string concat), so the logo setting is corrupted outright | **none** |
| `update_solace_font_and_color` | `set_theme_mod()` ×11 + `solace_global_colors` — **lab-confirmed** (returns HTTP 500, but the fatal is thrown *after* the writes land) | Elementor active |
| `action-install-activate-theme` | `switch_theme('solace')` | only where the site is **not** on the Solace theme |
| `remove-cookie-continue-page-access` | clears the plugin's page-access cookie state | none |

Sibling handlers in the same files (`call_ajax_import_customizer`, `import_widgets`, `call_ajax_import_widget`,
`call_ajax_import_menu`, `call_ajax_import_site_builder`, `delete_previously_imported`) all check
`manage_options`, and `install_and_activate_plugins()` checks `install_plugins` — so this is an omission, not a
design decision.

**Submission unit: one report, not five.** Same enabling condition, same defect pattern, one patch. F1 and F2
were therefore merged into `poc/wp_solace-extra_1.6.0_subscriber-multiple-missing-authorization/`; the separate
`..._subscriber-theme-install-switch/` and `..._subscriber-destructive-demo-import/` folders were removed. F3 and
F4 stay separate — they are genuinely different defects. So the round produced **three submittable units**, not
four.

**Lab-proven, not assumed:** Subscriber `rtsub21` GET `/wp-admin/profile.php` → `ajax_object.nonce` extracted.
Differential control on every such handler: the identical request **without** the nonce → `{"error":"Invalid
nonce!"}` — proving the nonce is the sole gate rather than one guard among several.

This is the exact inverse of this project's most common false-positive class ("nonce-gated admin AJAX"). The
discriminator has always been *where the nonce is printed* — here it is printed everywhere, so the class flips
from FP to finding.

## Findings in detail

### F1 — Subscriber → site-wide `switch_theme()` (CVSS ~6.4, revised down from 8.1)
`install_and_activate_theme()` `admin/import.php:2211`, action `action-install-activate-theme`. Nonce-only, no
capability. Downloads + extracts a theme, then `switch_theme('solace')`.
**Confirmed:** `stylesheet` and `template` both went `twentytwentyfive` → `solace`.
*Honesty:* the theme slug is **hardcoded** and fetched from the official wordpress.org API — this is **not**
arbitrary theme upload and **not** RCE. The `nopriv` registration does **not** make it unauthenticated (a
logged-out caller cannot obtain the nonce). Minimum realistic privilege = **Subscriber**.
*Gotcha:* the plugin's success/failure strings are **inverted** — judge by `get_option('stylesheet')`.
*Correction (same day):* the switch block is guarded by
`if (!(get_option('template') === 'solace' || get_option('stylesheet') === 'solace'))`, and the README FAQ says
the plugin only runs properly with the Solace theme — so on the supported install it does nothing. Our lab was
on `twentytwentyfive`, which is why it fired. Severity and venue corrected below.

### F2 — Subscriber → mass content deletion (CVSS ~7.1)
`import_zip()` `admin/import.php:2382`, action `action-import-zip`. Nonce-only, no capability. Body deletes nav
menus, all Elementor templates, sidebar widgets and customizer settings, then dispatches a demo import.
**Confirmed:** handler executed for a Subscriber (theme mod `solace_extra_import_zip_complete`, written on the
first line after the nonce check, appeared); no-nonce control rejected.
*Honesty:* the deletions were **no-ops in our lab** (no nav menus existed, Elementor inactive at that moment).
What is dynamically proven is gate-passage and body execution; the destructive calls are from source review.
*Corroboration:* sibling handlers in the same file (`call_ajax_import_customizer/widget/menu`,
`delete_previously_imported`) all **do** check `manage_options` — the check was simply omitted here.

### F3 — Subscriber → arbitrary post-meta write, no nonce at all (CVSS ~5.4)
`solace_update_sitebuilder_status()`, registered `sitebuilder/sitebuilder.php:1851`. **No
`check_ajax_referer`, no `wp_verify_nonce`, no `current_user_can` anywhere in the function.**
**Confirmed:** Subscriber wrote `_solace_rtpwn21_status = RT_R21_PWNED` on an **administrator-owned** post with
no nonce → `{"success":true,"data":"Status updated."}`. When `part` ∉ {header, footer} the handler also resets
every active template's status to `0`. Also CSRF-able.
*Corroboration:* the sibling `solace_update_sitebuilder_all_status()` (`:1953`) **does** verify a nonce.

### F4 — Unauthenticated disclosure of unpublished content (CVSS ~5.3)
`solace_get_elementor_content_via_ajax()` `sitebuilder/sitebuilder.php:2773`, registered `nopriv` at `:2771`.
Validates **post type only** — never post status, capability or nonce.
**Confirmed:** cookie-less GET returned a **draft** part's rendered Elementor content (marker present, HTTP 200,
95,598 bytes) while the front-end control for the same post returned **HTTP 404**.
*Honesty:* limited to the `solace-sitebuilder` post type — not arbitrary private-post disclosure.
*Lab trap worth remembering:* Elementor renders `_elementor_data`, **not** `post_content`. A draft seeded with
body text only leaks nothing and reads as a false negative — seed `_elementor_data`.

## Automation blind spot found this round

**F1 and F2 were invisible to every engine.** They are registered as
`$this->loader->add_action('wp_ajax_...', $plugin_admin, 'handler')` — a plugin-internal loader — which
engine4's `add_action(` regex does not match. They came out of **engine-1 manual reading only**, and they are
the two highest-severity findings of the round. Concrete evidence for the CLAUDE.md principle that *a quiet
automated result is not a safe result*.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `solace-extra` (surface 34.0), `wordpress-simple-paypal-shopping-cart` (24.0),
  `adrotate` (15.5), `visual-form-builder` (14.5), `wp-database-backup` (13.0)
- **T2 (flow-slice, 2):** `ultimate-post-kit` (10.0), `facebook-page-feed-graph-api` (3.0)
- **T3 (recon + spot-check, 23):** all auto-suppressed to FP; spot-checked `ezcache` (REST) and `furgonetka`
  (store-api trait) by hand — both FP.

## Near-miss worth recording — `wp-database-backup` 7.12

`wpdbbkp_upload_site_chunk()` (`includes/features.php:37`) has **no capability check** and writes
`$_FILES['file']` content to `uploads/wpdbbkp/temp/<sanitize_file_name($_POST['fileName'])>` — and
`sanitize_file_name()` does **not** strip `.php`. That is a genuine arbitrary-PHP-file-write primitive.
**It is not a vulnerability** only because its nonce (`wpdbbkp_ajax_check_nonce`) is minted solely at
`class-wpdb-admin.php:3238/3277`, both gated on `$hook_suffix === 'tools_page_wp-database-backup' ||
'toplevel_page_wp-database-backup'`, and that menu page requires `manage_options`. Only an admin who can
already install plugins can reach it. **Re-check this if the vendor ever widens where that nonce is printed** —
it is one `enqueue` mistake away from being the solace-extra bug with an RCE payload.

## Why the 38 were FP (representative classes)

- **Nonce-gated admin-screen action (solace ×6, VFB ×2, WPSC ×1, wp-database-backup ×4):** the required nonce is
  minted only on a capability-gated admin page. The dominant class again — and the one that flipped for
  solace-extra's `ajax-nonce`.
- **By-design public endpoint (adrotate `adrotate_click` ×2, WPSC anonymous checkout ×2, solace Elementor form
  handler):** the anonymous caller is the intended user; `is_numeric()` guards prevent SQLi in adrotate.
- **Developer-registered callback DI (WPSC `PayPal_PPCP_Config::$log_*_method` ×2):** `call_user_func` on a
  static config property, never request input.
- **Self-scoped write (VFB `form_settings`):** writes only the caller's own user meta (UI state).
- **Intentional admin feature (ultimate-post-kit custom CSS/JS ×4):** `manage_options` + nonce; an admin who can
  already inject site-wide JS is not a privilege boundary.
- **Admin-only maintenance paths (adrotate asset cleanup ×3, WPSC debug log ×3, admin settings echo):** not
  reachable below the capability gate.
- **Scanner mis-anchor / own-data unserialize (solace `:221`, `:2021`; WPSC cart):** no attacker-controlled
  serialized blob or include path crosses the boundary.
- **Upload `tmp_name` read / `php://input` read (wp-database-backup `:60`, furgonetka ×3):** recurring FP class.
- **Admin-notice dismissal only (facebook-page-feed-graph-api):** technically a missing check, impact nil.

## Venue guidance for these findings (per POC_FORMAT.md §3-3)

**Corrected 2026-07-24 after re-examining the "Arbitrary settings change — must involve WordPress options or
settings with significant impact on the site" condition. The first version of this table had F1 and F2 the wrong
way round.**

| Finding | Role | Patchstack paid? | Route |
|---|---|---|---|
| **F2 mass deletion** | Subscriber ✓ | **worth attempting** — `remove_theme_mods()` + `update_option('sidebars_widgets', array())` are **core WordPress options**, wiped unconditionally on the plugin's intended setup | **Patchstack + WPScan** |
| F1 theme switch | Subscriber ✓ | ✗ value is hardcoded (not "arbitrary") **and** the write is skipped on the supported configuration → effectively AC:H, an explicit Patchstack reject | WPScan |
| F3 meta write | Subscriber ✓ | ✗ non-sensitive object | WPScan |
| F4 unauth disclosure | Unauth ✓ | ✗ not "sensitive objects (API keys/secrets)" | WPScan |

**Why F1 was demoted (and its CVSS cut 8.1 → 6.4, `AC:L/S:C` → `AC:H/S:U`).** The whole
download/`switch_theme()` body sits inside
`if (!(get_option('template') === 'solace' || get_option('stylesheet') === 'solace'))`, and the plugin's README
FAQ says it "will run properly only with the Solace Theme". So on the vendor's intended installation the active
theme already *is* `solace`, the `else` branch runs, and the only residue is two meaningless bookkeeping flags.
It bites only where Solace Extra is active under some *other* theme — which is how our lab happened to be
configured (`twentytwentyfive`). The missing capability check is still a genuine bug worth a CVE; the severity
and the venue were overstated.

**Why F2 is the real candidate.** `delete_customizers()` is `remove_theme_mods()` — it deletes the entire
`theme_mods_<theme>` option (logo, colours, header/footer config, `nav_menu_locations`) — and
`delete_sidebars_widgets()` is `update_option('sidebars_widgets', array())`, clearing every widget assignment.
Both are core WordPress options, neither depends on which theme is active, and the enclosing
`class_exists('Elementor\Plugin')` is the plugin's *intended* state (it exists to import Elementor templates and
its own installer pulls Elementor in). Its Patchstack type is therefore `Settings Change`, not
`Arbitrary Content Deletion`.

Lesson for future rounds: for "significant impact" claims, check whether the impactful branch is **reachable in
the vendor's supported configuration**, not merely in whatever configuration the lab happened to have.

## Lab hygiene

Theme restored to `twentytwentyfive`; test posts 70/71 and user `rtsub21` deleted; `solace-extra` plugin and the
downloaded `solace` theme removed; `rt_r21_seed.php` removed; **leftover mu-plugins from the round-20 webpushr
session (`rt_webpushr_stub.php`, `rt_webpushr_xss_verify_helper.php`) also removed** — `mu-plugins/` is now
empty. `active_plugins` verified byte-identical to the pre-round baseline; front-end HTTP 200.

## Cumulative

KB after round 21: **5,695 findings · 336 confirmed · 4,338 false positives.** ~480 plugins reviewed across
rounds 6–21.
