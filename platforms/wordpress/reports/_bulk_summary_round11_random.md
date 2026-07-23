# Round 11 — Diagnosis Summary (30 RANDOM plugins from the 5k–50k band)

- Date: 2026-07-22
- Cohort: **random sample** of 30 from a pool of **2,368** unscanned in-band plugins (5,000–50,000 installs). Spread: 5k(2) 6k(5) 7k(3) 8k(2) 9k(2) 10k(9) 20k(4) 30k(2) 40k(1) — i.e. mostly the genuine 5k–20k floor, not the top of the band.
- Pipeline: engine0/1b/4 recon → **broad nopriv/public-REST/raw-SQL enumeration across all 30** (the right method here — small single-author plugins hide bugs in one unguarded handler, not in high-surface files) → engine1 manual review of every flagged handler.

## Outcome
**0 exploitable findings.** Surface scores were far lower than the popular tier (top 16.5 vs 47–100), as expected for small plugins; the unauth handlers that existed were all internally gated.

## The unauth surface that actually existed (all manually verified → FP)
| Plugin | nopriv / public surface | Why FP |
|---|---|---|
| **awesome-support** | 9 nopriv (load_replies, edit_ticket, **gdpr_export**, …) | every handler ownership-gated: `wpas_can_view_ticket`, `current_user_can('edit_ticket',$id)`, GDPR export only `(int)$user==get_current_user_id()` (no IDOR). Hardened after old CVEs. |
| **fuse-social** | nopriv redux_download_options + analytics | Redux download needs the admin-page `redux_io_` nonce; analytics unserializes the plugin's own click-counter, public nonce, counter-only |
| **catch-gallery** | nopriv attachment comments | `sanitize_textarea_field` + `comments_open` + WP comment system |
| **ultimate-bootstrap** | nopriv search box | `WP_Query(['s'=>...,'post_status'=>'publish'])`, no reflection/SQLi |
| **simplybook** | 1 public REST | token-URL webhook that authenticates with the **admin's stored** creds, not attacker input |

## Method note (this round's improvement)
Switched selection from "popular-first 5000+" (which drifted to 300k+) to **random sampling across the whole 5k–50k band**. This correctly hit the low-audit floor. The batch is still clean — notably, the plugin with the largest unauth surface (awesome-support) has been explicitly hardened with per-ticket ownership checks on every nopriv handler.

## Trend (rounds 6–11, 180 plugins)
Rounds 6–10 (300k–1M + 50k top): 0 cleanly-exploitable (1 low-neutralized, 1 dead-code). Round 11 (random 5k–20k floor): also 0. This is a 30/2368 sample — a different random draw may differ — but the recurring lesson holds: **the WordPress.org popular/established surface is broadly hardened**, and real bugs (like the confirmed metasync BAC from early rounds) are the exception, concentrated in specific taint-invisible patterns rather than any install-count band.
