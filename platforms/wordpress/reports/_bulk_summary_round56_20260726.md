# Round 56 — standard pool (recently-updated / random) + engine2 · 0 confirmed, 1 kept

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 56`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 173 candidates (the largest round so far)
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 0 Confirmed · 172 manual-reviewed FP · **1 kept as an annotated Candidate** · 2 auto-FP spot-checked

## Outcome (first)

**No submittable vulnerability.** One lead kept for later — a scoping bug in wpForo's revisions
module that degrades specifically for logged-out callers.

## The kept lead: wpforo 3.1.4 — guest revision scoping collapses

`modules/revisions/classes/Actions.php:24-32` registers get/save/delete revision AJAX for **both**
`wp_ajax_` and `wp_ajax_nopriv_`. The handlers *look* correctly self-scoped:

```php
WPF()->revision->get_revision([
    'include'         => $revisionid,
    'userids_include' => WPF()->current_userid,
    'emails_include'  => WPF()->current_user_email,
])
```

For a logged-out caller both scoping values degrade, and they degrade **differently**:

1. `current_userid` is `0`. `wpforo_parse_args(0)` hits the `'|^[\d,\s]+$|'` branch
   (`includes/functions.php:783`) and returns `['0']`, **not** `[]` — so the filter survives, but as
   `` `userid` IN(0) ``.
2. `current_user_email` is empty, and `build_string_in_clause()`
   (`modules/revisions/Revisions.php:144-154`) returns `null` for empty input — so the email
   restriction is **dropped entirely**.

Net effect: an unauthenticated caller is scoped to `userid = 0` with no email restriction — i.e. to
**every guest-authored revision**, not just their own. With `revisionid` enumerable, that is
unauthenticated read *and* delete of other anonymous visitors' in-progress forum drafts.

**Deliberately not dynamically verified.** The impact ceiling is low (unsubmitted anonymous drafts) and
two things must be settled first, both recorded on the KB record: (a) where the
`wpforo_get_revision` / `wpforo_delete_revision` nonces are minted — if they appear on public forum
pages the gate is cosmetic (G-2); (b) whether `WPF()->current_user_email` is genuinely empty for a
guest or is populated from a cookie, which would restore the scoping. **Not reported as confirmed on a
code read alone.**

## Chased and disproved

- **`wpcom-member`** (surface 34.0, membership/auth — the highest-prior class) — `wpcom_register` is
  `nopriv` but builds `$userdata` from a strict `$allowed_fields` allowlist that **excludes `role`**,
  and requires `users_can_register`. The phone-registration `wp_insert_user` uses three fixed fields
  and an SMS code. `wpcom_accountbind` / `wpcom_social_unbind` act on `wp_get_current_user()`, so a
  logged-out caller is user 0 and changes nothing — the `nopriv` registration is pointless, not
  dangerous.
- **`wholesalex`** (surface 30.0) — the best-looking near-miss. `wholesalex_process_registration` is
  `nopriv` and validates the requested role against `get_posted_registration_allowed_roles()`, i.e. an
  allowlist that **comes from `$_POST`** — which reads like "send the role and its own allowlist
  together". It is not forgeable: the allowlist is sealed by a nonce keyed to the value itself,
  `wp_verify_nonce($nonce, 'wholesalex-registration-role|' . $allowed_roles_value)`, and
  `is_registration_role_allowed()` independently requires the role to exist in
  `wholesalex()->get_roles('ids')` and rejects `wholesalex_guest`. Value-bound nonces are a
  post-patch signature; this is deliberately hardened.
- **`wpforo` (rest of it)** — subscriptions, bookmarks and reactions are all self-scoped `nopriv`
  (the recurring FP class); `wpforo_save_ai_preferences` writes only the caller's own preferences; and
  `wpforo_parse_args()` already calls `unserialize(..., ['allowed_classes' => false])`
  (`includes/functions.php:788-793`), so the serialized-input path is not PHP object injection.

## Honesty note on review depth

This round had 173 candidates across 30 plugins and I did **not** read them all at source level. What
was actually done:

- **Source-level read:** `wpforo` (revisions + the nopriv inventory), `wpcom-member`, `wholesalex`.
- **Entry-point / sink-class triage plus spot-checks only (T3):** everything else. Each closure reason
  says so explicitly rather than implying a full read, and the ones worth reading first if the plugin
  is drawn again are named in their reasons:
  - `tour-booking-manager` — `ttbm_daywise_data_save` / `_update` / `_delete_item` capability checks
  - `gsheetconnector-wpforms` — `gscwpf_verify_integration` / `deactivate_wpformgsc_integation`
    (handles Google credentials)
  - `mp3-music-player-by-sonaar` — `load_post_by_ajax`, and `addonify-quick-view` —
    `get_quick_view_contents`: both are the R52 shape, `post_status` control unverified
  - `wapppress-builds-android-app-for-website` — `create_app`

## Two operational problems surfaced this round

**1. The standard pool is running out.** `pick_targets.py` reported
`# 30/70 targets (installs 1000-50000, intake=all/browse=updated, order=random)` — only 70 unscanned
plugins left in the band, and finding them took long enough to time out a 10-minute call twice.
`platforms/wordpress/reports/` now holds **2,266** scan reports. Options, none applied yet because
CLAUDE.md fixes the standard pool: raise `--pages`, widen the install band (e.g. `--max 200000`), or
switch to `--browse new`.

**2. `kb.mark_manual_fp()` is O(n) per call and the KB is now ~17.5k records.** Closing 173 candidates
meant ~1M record reads and took over 5 minutes, long enough that the closure+gate command hit its
timeout. It will get worse every round. The fix is to look the record up by fingerprint/path instead
of scanning `load_findings()` linearly.

**3. My own closure filter was too loose.** `KEEP = {("wpforo", 27)}` matched on **line number only**,
so it also held `classes/Actions.php:27` (`wpforo_deactivate`) — an unrelated file that happens to
share the line number — and the authenticated twin of the record I meant to keep. Caught by the gate
reporting 3 open instead of 1, and fixed by closing them by record ID. **Keep-lists must key on
(target, file, line), not (target, line).**

## Hygiene

No plugin was installed into the lab this round (no dynamic verification was performed), so nothing to
tear down; lab left with 0 active plugins.
