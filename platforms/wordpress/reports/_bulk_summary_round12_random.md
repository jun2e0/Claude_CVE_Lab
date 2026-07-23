# Round 12 — Diagnosis Summary (30 RANDOM plugins from the 5k–50k band, draw #2)

- Date: 2026-07-22
- Cohort: random sample of 30 from a pool of **2,338** unscanned in-band plugins (5k–50k). Spread across 5k–50k (mostly 6k–20k).
- Method: engine0/1b/4 recon → **broad nopriv/public-REST/raw-SQL enumeration across all 30** → engine1 manual review of every flagged handler + the top-surface plugins.

## Outcome
**0 cleanly-exploitable findings.** One low/informational protection weakness (content-protector CAPTCHA static cookie).

## Real unauth/injection surface found — every one manually traced to FP
| Plugin | Signal | Verdict |
|---|---|---|
| **blog2social** | 34 raw-SQL-with-`$_POST` lines | all `$wpdb->prepare()` with `%d/%s` + `(int)` casts → parameterized (FP) |
| **democracy-poll** | nopriv `dem_ajax` voting | answer_ids int-cast at `prepare_voted_for` (`(int)`/`intval`) AND `increment_votes` (`%d`/intval IN-list) → no SQLi (FP) |
| **sf-move-login** | `admin_post_nopriv` unlock/**deactivate security module** | deactivate needs `hash_equals` vs a transient secret emailed to admin; unlock emails the admin's OWN address → no unauth disable (FP) |
| **wc-shipstation** | nopriv `save_field_value` | WC `update-order-review` nonce, per-session checkout field (FP) |
| **content-protector** | 5 public REST (unlock/hash) | password unlock = `hash_hmac`+`hash_equals`, strict `===`/`in_array(...,true)`; /hash oracle needs the password. **Low note:** CAPTCHA-only areas bypassable via static `Cookie: passster=captcha` |
| **wp-ultimate-csv-importer** | authz=8, upload/traversal | all `wp_ajax_` (no nopriv) + `smack-ultimate-csv-importer` nonce + `create_users`/`manage_options`; admin import tool (FP) |
| **invoicing (GetPaid)** | nopriv getpaid/wpinv | standard `$ajax_events` guest-checkout flow, per-session (FP) |
| **powerpress** (surface 52) | XSS/SSRF/LFI | all in `powerpressadmin*`/episode metabox, `manage_options`, no nopriv (FP) |

## Observation
This second random low-band draw reinforces round 11: the plugins that DO expose unauth/injection surface (a poll voter, a bulk social-poster with 34 SQL calls, a login-security plugin's unlock flow) have consistently applied the right primitives — `(int)`/`intval`, `$wpdb->prepare` with placeholders, `hash_equals`, per-session scoping, emailed secret tokens. The only blemish is a low-severity CAPTCHA-gate bypass. Real exploitable bugs remain rare even at the 5k–20k floor; the confirmed ones from early rounds (metasync BAC) came from a specific taint-invisible pattern, not from any install-count band.
