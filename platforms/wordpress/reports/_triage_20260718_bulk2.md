# Manual Deep-Review — Round #2 2026-07-18 (Claude = engine1, hybrid)

First round run under [DIAGNOSIS_PROTOCOL.md](../DIAGNOSIS_PROTOCOL.md): scripts = engine0 recon + engine2/4 backstop; **Claude deep-reviews the top-N by attack surface** as the primary diagnosis.

- Targets: `pick_targets.py --min 100` → 28 unscanned, 300–400 installs.
- engine0 recon (`bulk_scan.py`): 54 candidates / 37 x-verified FP.
- **Prioritized by attack surface (not candidate count)** — unauthenticated exposure first:

| deep-reviewed | nopriv-ajax | why |
|---|---|---|
| mycred-toolkit | 19 | huge unauth surface + 8 authz flags |
| videowhisper | 14 | streaming, shortcodes, uploads |
| mapifylite | 6 | only 2-engine-agreement candidate |
| gatewayapi | 1 (44 ajax) | SMS/2FA auth flow |
| ithemeland-woo-bulk-orders | 1 (52 ajax) | bulk order writes |
| webshipper | 1 | unauth drop-point lookup |

N(deep-reviewed) = 6. Shallow (engine0 map only) = 22.

---

## Primary finding — Unauthenticated Missing Authorization (CWE-862) — ✅ DYNAMICALLY CONFIRMED

> **Confirmed in local Docker lab (2026-07-18):** myCred 3.2.1 + GamiPress 7.9.9.1 + mycred-toolkit
> 1.4.6, "GamiPress Importer" add-on enabled. Unauthenticated GET (no cookies/nonce) to
> `admin-ajax.php?action=mycred_gi_import_data&check=gi_import_types` returned HTTP 200 and
> **overwrote the `mycred_types` option** → `{"coins":"coins","mycred_default":"myCRED"}`;
> `check=gi_import_points` wrote the `gi_import_points` option (absent → today). Control (bogus
> action) → `0`. KB promoted to Confirmed (id 2a5bae9ababb85a5). PoC: `poc/mycred_toolkit_unauth_import_poc.py`.

**myCred Toolkit (myCred Addons – Ultimate myCred Modules) ≤ 1.4.6 — GamiPress Importer addon.**

`includes/addons/mycred-gamipress-importer/mycred-gamipress-importer.php`
```php
add_action('wp_ajax_mycred_gi_import_data',        array($this,'mycred_gi_import_data'));
add_action('wp_ajax_nopriv_mycred_gi_import_data', array($this,'mycred_gi_import_data')); // line 47
...
public function mycred_gi_import_data() {          // line 277 — NO check_ajax_referer, NO current_user_can
    if ($_REQUEST['check']=='gi_import_types')  { ... mycred_update_option('mycred_types',$types); update_option(...); }
    if ($_REQUEST['check']=='gi_import_points') { ... $mycred->add_creds($ref,$user_id,$creds,...); }   // award points
    if ($_REQUEST['check']=='gi_import_badgs')  { ... wp_insert_post($my_post /* mycred_badge */); }     // create posts
    if ($_REQUEST['check']=='gi_import_ranks')  { ... }
}
```

- **Unauthenticated** (`wp_ajax_nopriv_`), **no nonce, no capability check** in the handler (verified: no guard anywhere in the file).
- **Reachability:** addons load via `foreach($enabled_addons as $s){ include addons/$s/$s.php }` (`includes/controllers/mycred_rest_api.php:233`). The class self-instantiates (`new MYCRED_Toolkit_GI_IMPORTER();` line 503) → the nopriv action is registered whenever the **GamiPress Importer addon is enabled** (its intended use). GamiPress must also be active for impact (branches call `gamipress_*`); otherwise a fatal error — which still proves the missing auth guard.
- **Impact (unauth attacker via `admin-ajax.php?action=mycred_gi_import_data&check=…`):** overwrite the site's `mycred_types` option (resets the myCred point-type config), mass-award points to users (`add_creds`), create `mycred_badge` posts, overwrite import-timestamp options. No arbitrary-data injection (imports existing GamiPress data), but a state-changing admin-only operation exposed to anyone.
- **Root cause:** `wp_ajax_nopriv_` registration for an admin import action + no auth check.
- **Fix:** drop the `nopriv` registration; add `current_user_can('manage_options')` + `check_ajax_referer('mycred_gi_import','_wpnonce')`.
- **Severity:** unauth, but limited to triggering predefined imports; requires the addon enabled + GamiPress active → ~Medium (CVSS ~5–6).
- **CVE due-diligence:** no existing CVE for this addon's unauth import. (Main myCred plugin has unrelated CVE-2026-42676 XSS; GamiPress core had a separate unauth SQLi ≤2.5.7.) → **candidate for responsible disclosure to myCred / Patchstack.**

## Secondary findings (real but lower value)

- **mapifylite 5.2.1 — `modules/og-meta.php:39-40`:** `$url = home_url('?'.$_SERVER['QUERY_STRING'])` echoed raw into `content="…"` / `href='…'` on `wp_head` (frontend, unauth, when `?mpfy-pin=` set). Genuine missing `esc_url()`, but reliable browser XSS is limited (browsers percent-encode `"`/`<`/`>`; only `'` passes, landing in a non-interactive `<link>`/`<meta>`). Existing CVE-2020-36715 covers a *different* (authenticated stored) XSS ≤3.3. Report as missing-output-escaping.
- **gatewayapi 2.1.4 — `inc/two-fa.php:268`:** `$redirect_to = $_REQUEST['redirect_to']; wp_redirect($redirect_to);` (not `wp_safe_redirect`) after 2FA success → open redirect. Low severity (victim must complete login). GatewayAPI 2.0 was externally audited; likely known/accepted.

## Verified false positives recorded (12 → failed.json)
- gatewayapi: reCAPTCHA hardcoded-host "SSRF" (shortcodes:89), `count()` XSS (992), fixed-action redirect (two-fa:181).
- mapifylite: vendored ACF libs (`lib/acf-mapifylite/*`, `lib/advanced-custom-fields/*`).
- mycred-toolkit badgr: `save_logins`/`user_sync` nopriv are **self-scoped to `get_current_user_id()`** (unauth => user 0 no-op) — not cross-user BAC.
- videowhisper: `inc/options.php:2890` LFI is admin-gated + `$stream`=post title (not arbitrary path).

## Not fully reviewed (honest coverage gaps)
- videowhisper's 14 nopriv streaming handlers (vwls_*, vw_restream_*) — flagged candidates were admin-gated/JSON-encoded; the nopriv token/stream handlers not deep-audited.
- mycred-toolkit github handlers (`mg_refresh_repositories`, `mg_disconnect`) + `mycred-square:233` SSRF + several videowhisper semgrep XSS — left as candidates, not yet source-verified.
- webshipper `wp_ajax_nopriv_get_shops` → `locate_drop_points` (public shipping lookup) — not audited.

## Round Summary
```
Targets:            28   N(deep-reviewed): 6   Shallow(map-only): 22
Candidates(engine0):54   x-verified FP: 37   Manual-FP recorded: 12
Primary finding:    mycred-toolkit ≤1.4.6 GamiPress Importer — UNAUTH Missing Authorization (CWE-862)
Secondary:          mapifylite og-meta missing-escaping; gatewayapi 2FA open redirect
VDP-submittable:    1 (mycred-toolkit unauth BAC) — no existing CVE
CVE due-diligence:  none for the primary; mapifylite CVE-2020-36715 is a different bug
Next step:          responsible disclosure (developer/Patchstack) + optional local dynamic PoC
```
