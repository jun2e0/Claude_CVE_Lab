# mVDP Round — 2026-09-01 07:48:12 (mVDP mode)

**Mode:** mVDP (targets from Patchstack managed-VDP directory, `mvdp_scope.json` fetched 2026-08-28)
**Selection:** `pick_targets.py --count 10 --random --mvdp --auto` → **pool near-exhausted**: every seed returned the same 5 downloadable(installs≥1) unscanned slugs, one of which (`taina`) was already audited in the 07:31:58 round. **4 genuinely-new targets** audited this round. (Near-exhaustion is not permanent — ~130 mVDP programs refresh upstream weekly.)
**Targets:** book-review-library, yith-custom-login, ivyforms, blocks-for-civicrm — engine1 fanned out to 4 parallel subagents (mVDP opt-in).
**Result:** 4 audited, **0 confirmed**, 1 manual candidate raised then **refuted by engine3 dynamic verification**.

## Per-target verdicts (engine1 manual, subagent fan-out)

| Target | Ver | installs | Verdict | Basis |
|--------|-----|---------|---------|-------|
| book-review-library | 1.4.23 | 200 | NO CANDIDATE | ISBN-search `posts_where` SQLi defended by core `get_search_query()` `esc_attr` (no raw quote reaches `'%...%'`); `award_image` unescaped output defanged by `wp_kses_post` on save; save path nonce+`edit_post`. No AJAX/REST/nopriv/$_FILES. |
| yith-custom-login | 1.7.7 | 5,000 | NO CANDIDATE | Real defect: login-page options echoed unescaped (`class.yith-login-frontend.php:117,131,175,236`) + no-op sanitize filter. But only write path is core Settings API (`options.php` → `manage_options`+nonce). Admin-only self-stored-XSS on login page → no privilege boundary crossing → Patchstack/Wordfence reject. No AJAX/REST/upload. |
| ivyforms | 1.4 | 900 | NO CANDIDATE | Mature form builder (~533 own files, ~657 vendor scoped out). 2 unauth REST routes (submit/validate) fully sanitized (`Sanitizer::sanitizeFormSubmissionData`); all $wpdb via `prepare`+whitelisted identifiers; IDOR prevented server-side (`PermissionResourceResolver` resolves owning form, ignores client formId); no reachable `unserialize` (serializable-closure present but unused). SVG upload only via author opt-in. |
| blocks-for-civicrm | 1.5.0 | 70 | **CANDIDATE → REFUTED (engine3)** | See below. |

## blocks-for-civicrm — candidate raised and refuted

**Static claim (subagent):** Contributor Stored XSS. `inc/block_civicrm.php:240` builds `$shortcode_atts .= ' '.$key.'="'.$value.'"'` with **raw** `$value`; `:302` returns `'<div class="block-civicrm '.esc_attr($class_name).'">'.$shortcode.'</div>'` with `$shortcode` unescaped. Block attributes are free-form strings per `build/civicrm/block.json` (no enum/pattern). Looked like a classic contributor-level breakout via `mode="live\"><script>…"`.

**engine3 dynamic verification (WP 7.0.1, lab):**
- **Sink IS unescaped** — direct frontend invocation `block_civicrm(['mode'=>'live"><script>alert(document.cookie)</script>'])` returned `<div class="block-civicrm ">[civicrm mode="live"><script>alert(document.cookie)</script>"]</div>` (raw `<script>` present). Confirmed the code defect. This path is CiviCRM-independent (default render at :302 calls no Civi function between the attr loop and return).
- **But payload delivery is blocked by WP core.** Saving the block as the Contributor (id 56, `unfiltered_html`=NO) stripped the entire attribute JSON: stored content became `<!-- wp:blocks-for-civicrm/civicrm /-->`. Control test isolated the cause — WordPress core **block-attribute KSES**:
  - benign `mode:"live"` → **survives** (block round-trips normally),
  - `mode:"live" onmouseover=alert(1) x="` (attribute-injection, no `<>`) → **JSON stripped**,
  - `mode:"live"><script>…"` → **JSON stripped**,
  - same payload saved as Admin (id 1, `unfiltered_html`=YES) → **survives**.
- **Conclusion: NOT CONFIRMED / NOT VDP-eligible.** The only sub-admin role able to place the block (Contributor) cannot deliver any breakout payload — core strips block-attribute values containing `"`/`<`/`>`. Payload only persists for `unfiltered_html` holders (Administrator/Editor single-site) = admin self-XSS, no boundary crossing (same disposition as yith-custom-login).
- **Vendor hardening note (not a vuln submission):** `$value` at `inc/block_civicrm.php:240` should be `esc_attr()`-escaped defense-in-depth; today it relies entirely on core KSES upstream.
- Secondary subagent lead (missing permission check on CiviCRM `page_callback` render, `:181-220`) — not statically confirmable without CiviCRM core; noted to vendor, not pursued.

## VDP-class coverage (all five read per target)
- **SQLi:** looked — book-review search filter (core-defended), ivyforms fully parameterized, others no `$wpdb` from request.
- **RCE/POI:** looked — no reachable `unserialize`/`eval`/dynamic include of user input anywhere.
- **SSRF:** looked — no attacker-controlled outbound URL.
- **XSS:** looked — yith (admin-gated), book-review (kses-defanged), blocks-for-civicrm (core-KSES-gated, refuted). No unauth/low-priv persistable vector.
- **BAC (A/B):** looked — no B-type. yith settings admin-only; ivyforms IDOR server-side-resolved.

## Hygiene
- engine3 artifacts removed: contributor_poc user (id 56) deleted, test posts force-deleted, `blocks-for-civicrm` deactivated + removed from `plugins/`, `rt_poc_civicrm*.php` removed from container. Active-plugin baseline (0) restored. No mu-plugin helpers or `/etc/hosts` pins used.
- Note: `rt_wordpress_wpcli` had exited (255) and was restarted this session.
