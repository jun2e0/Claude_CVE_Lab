# Bulk Scan Summary — R56

- Date: 2026-07-26
- Seed: 20260726
- Pool: `--count 30 --min 1000 --max 50000 --all --browse updated --random`
- Slugs file: `scripts/_round56_slugs.txt`

## Results

| Metric | Count |
|---|---|
| Plugins scanned | 30 |
| Total candidates | 95 |
| Confirmed | 4 (1 plugin, 1 defect across 4 handlers) |
| False positives | 91 |
| Unread | 0 |

## Confirmed Finding

**tour-booking-manager v2.1.9** -- Contributor+ Missing Authorization on 4 Itinerary AJAX Handlers
- CWE-862, CVSS 4.3, incomplete fix of CVE-2026-39565
- Handlers: `ttbm_daywise_data_save`, `_update`, `_delete_item`, `sort_daywise`
- Root cause: nonce-only guard, no `current_user_can('edit_post', $post_id)`
- FAQ sibling handlers have the cap check; itinerary handlers were missed in hardening pass
- Dynamic PoC confirmed: Contributor wrote to admin's tour post meta

## Plugins with Candidates (6 of 30)

| Plugin | Candidates | Confirmed | FP | Notes |
|---|---|---|---|---|
| wpschoolpress | 63 | 0 | 63 | All handlers have in-body role gates (wpsp_*Authenticate); engine4 flagged registrations only |
| tour-booking-manager | 12 | 4 | 8 | Itinerary BAC confirmed; hotel/enquiry/setup FP |
| mp3-music-player-by-sonaar | 9 | 0 | 9 | Nonce-gated, admin-authored meta, fixed URLs |
| wpzoom-forms | 5 | 0 | 5 | Nonce + typed sanitization on submit; fixed recaptcha/turnstile URLs |
| faz-cookie-manager | 3 | 0 | 3 | Server-constructed paths, no request-controlled traversal |
| text-to-audio | 3 | 0 | 3 | Notice-dismiss housekeeping, no sensitive action |

## Coverage Reconcile

```
GATE: PASS (UNREAD=0, CVE-DD=0)
```

All 4 confirmed findings resolved as `incomplete_fix` of CVE-2026-39565 (depth: source).

## PoC Package

`poc/wp_tour-booking-manager_2.1.9_contributor-broken-access-control/` (4 files, local only)
