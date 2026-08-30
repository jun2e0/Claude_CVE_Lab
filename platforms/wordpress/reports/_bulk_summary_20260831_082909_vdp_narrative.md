# VDP Round — narrative summary (band 1k–30k, seed 8985972)

- Date: 2026-08-31
- Mode: **VDP** (`--count 10 --vdp`, 3-year freshness filter)
- Band: active installs **1,000–30,000** (user-specified)
- Seed: 8985972 · order=random · intake=band-scan (popular sort, early-terminate)
- Freshness `[VDP]`: `--max-age-years 3` → kept last_updated ≥ 2023-08-31; **dropped 522 stale + 0 unknown-age** from the band pool
- Pool: 10 / 1041 targets
- Machine coverage line: `Targets 10 / Candidates 44 / Confirmed 0 / Manual-FP 44 / UNREAD 0`
- Result: **0 confirmed · 0 VDP-submittable · 1 reviewed-real code weakness (not default-reachable)**
- Companion auto-report: `_bulk_summary_20260831_080644.md`

## Method

1. `pick_targets.py --auto --vdp` (band-scan) selected 10 targets.
2. `bulk_scan.py` ran engine 0/1b/2/4/7/8 (recon map + semgrep + authz + VDP-class axes + entry-point sweep) and downloaded each latest release.
3. **VDP fan-out (multi-agent):** a Workflow of **14 agents, 0 errors, ~1.30M subagent tokens, ~13 min** — 10 read agents (one per plugin, `grep -rn` source review targeting VDP classes §H/§H-7, each self-refuting its own candidates) + 4 adversarial verify agents on the surviving/qualifying candidates.
4. I independently re-traced the highest-value lead (wpadverts unauth file-delete) in the main loop.
5. Coverage gate `coverage_reconcile.py` → **GATE: PASS** after closing all engine candidates with per-class reasons.

## Targets & verdicts

| Plugin | Ver | Installs | Static surface | Deep-read verdict |
|---|---|---|---|---|
| wpadverts | 2.3.3 | 4k | 160.5 (T1) | 3 candidates, **all refuted** (see below) |
| portfolio-wp | 2.2.2 | 6k | 1.5 (T1) | clean — die() XSS flags are static literals (nonce checks, never echoed) |
| dd-post-carousel | 1.4.12 | 2k | 0.0 | 1 Editor-gated stored XSS — **VDP-ineligible** (Editor holds `unfiltered_html` on single-site; no boundary crossing) |
| leadster-marketing-conversacional | 1.3.2 | 4k | 0.0 | 1 missing-cap option_write — **not a vuln** (compensated by admin-only, uid-bound nonce emitted only on the manage_options page) |
| acf-hide-layout | 1.2.1 | 2k | 0.0 | clean |
| gradient-starter-templates | 1.2.13 | 3k | 0.0 | clean (template importer — import endpoints checked, no unauth SSRF/RCE/option-write) |
| indexmenow | 1.2.4 | 2k | 0.0 | clean (outbound HTTP to fixed API host; API-key handling safe; no unauth webhook) |
| json-ld-breadcrumbs | 1.0.5 | 1k | 0.0 | clean (JSON-LD output escaped) |
| disable-flamingo-addressbook | 1.0 | 4k | 0.0 | clean — 73 LOC, **zero entrypoints** (one filter callback that ignores its arg) |
| post-admin-word-count | 2.0 | 2k | 0.0 | clean — 114 LOC admin column |

## The three wpadverts candidates (all refuted — honesty notes)

1. **Authenticated user enumeration** — `includes/ajax.php:24` (`adverts_author_suggest`, `wp_ajax_` only, no cap/nonce). Any logged-in user (subscriber+) enumerates display_name + numeric ID via `$_GET['q']`; emails/logins are search columns only, never echoed. Low-impact info disclosure / existence oracle, **not IDOR-to-a-protected-resource**. Patchstack OUT, WPScan informational. **Refuted.**

2. **Arbitrary option NAME write** — `includes/admin-pages.php:483` → `functions.php:208` `update_option($_POST['taxonomy'], …)`. Reached only via the `edited_advert_category` term hook = **edit_terms/manage_categories (editor+)** + term-edit CSRF nonce, and the value is forced into a `term_id`-keyed nested array (no scalar overwrite of `default_role`/`users_can_register`). Trusted-role, shape-bounded, no gadget. **Refuted.**

3. ⭐ **Unauthenticated arbitrary file delete via `{uniqid}` path traversal** — `includes/ajax.php:359` (`adverts_gallery_delete_file`) and `:1103` (`adverts_delete_tmp_files`), both `wp_ajax_nopriv_`. `$_REQUEST['uniqid']` gets **no sanitization** (only `stripslashes_deep`) and flows into `Adverts_Upload_Helper::get_path()` `str_replace('{uniqid}', $uniqid, $field['save']['path'])`, then `glob()` + `wp_delete_file()`/`rmdir()` with a `dirname()` up-walk that deletes empty parents. **The taint is real.** But it is **not reachable on any shipped/default configuration**, verified three independent ways (fan-out reader + adversarial verifier + my own trace):
   - the default `advert` gallery field is `save.method == 'media-library'` with **no `save.path` key** → `get_path()` returns `''`, so the `{uniqid}` traversal is never constructed;
   - `adverts_delete_tmp_files` returns `-1` and exits unless a field is `save.method == 'file'` (ajax.php:1123/1128) — the default gallery is not;
   - a full-tree `grep` for `{uniqid}` finds it **only inside the helper's substitution arrays** — no field definition anywhere in the free plugin uses a `{uniqid}` `save.path`.
   
   Reaching the sink requires an admin (or a premium addon such as WPAdverts Custom Fields) to define a custom **file-storage** gallery field with a `{uniqid}` path template. ⇒ **Vendor hardening candidate** (sanitize `uniqid` / reject path separators in `get_path()`), **not a VDP-submittable vulnerability against 2.3.3 as distributed.** Both Patchstack and Wordfence reject findings that need a non-default config the plugin doesn't ship.

## Class coverage (§H) — "0 candidates" ≠ "not looked at"

- **SQLi:** axis ran, **0** — all `$wpdb->get_*` use `prepare()` or integer sources.
- **XSS:** 4/4 axis rows closed — outputs escaped (`get_avatar`, `esc_html`, `(float)` cast); 3 dataflow "hits" are WP-core `touch_time`/`post_date_column_time` copies rendering the post's own date on admin screens.
- **File upload:** 2/2 — `wp_handle_upload(test_form=true)` uses WP default MIME whitelist; no executable-extension write.
- **RCE:** 1/1 — `uksort` with a fixed class/method; `$images_order` is constructor data, not a callable.
- **SSRF:** axis ran, **0** — only outbound HTTP is `wp_remote_post()` to a fixed `wpadverts.com` URL.
- **POI:** 12/12 — all `maybe_unserialize` hits are WP-core `get_post_meta` auto-unserialize of plugin-written scalars/ints; no attacker-controlled serialized write + gadget.
- **BAC/IDOR:** gallery/payment/tmp nopriv handlers are checksum + uid-bound per-post-nonce gated; no unauth write to a victim's resource.

Machine lines (verbatim):
```
Targets 10 / Candidates 44 / Confirmed 0 / Manual-FP 44 / UNREAD 0
진입점 스윕(§H-7c): 완주 10/10, 진입점 52, NO-GUARD 7, nopriv+논스만 3, 미가드∩민감객체 0
engine7 축(§H): nonce 6/6, poi 12/12, rce 1/1, upload 2/2, xss 4/4
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)
```

Note on the sweep's "0 entry-points" for 4 targets (disable-flamingo-addressbook, acf-hide-layout, json-ld-breadcrumbs, post-admin-word-count): the gate warns this could be a sweep blind spot (rule 0-b), but here it is genuine — each was **read in full** by its fan-out agent (73/738/419/114 LOC) and confirmed to register no ajax/REST/shortcode/admin-post handler.

## Chaining / CVE / Venue / Cleanup

- **Chaining (§I):** N/A — 0 confirmed findings, nothing to trace to a read/impact.
- **CVE due diligence (engine 6):** N/A — 0 confirmed.
- **Venue:** 0 submittable (no `venue.py` header generated; nothing crossed a privilege boundary with measurable impact).
- **Dynamic verification (engine 3):** not run — no candidate survived static/reachability review to warrant Docker confirmation. Lab left untouched (all plugins remained inactive; no target activated; no PoC/mu-plugin created).
