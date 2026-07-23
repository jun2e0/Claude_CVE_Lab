# Round 9 — Diagnosis Summary (30 plugins, ~300k–400k installs)

- Date: 2026-07-22
- Cohort: fresh popular slugs (5000+ filter; landed in the 300k–400k tier), not previously scanned
- Pipeline: engine0 recon + engine1b dataflow + engine4 authz (no semgrep) → **engine1 = Claude manual review** (T1 full / T2 flow-slice / T3 spot-check + recon)

## Outcome
**0 exploitable findings.** All 30 resolved to FP / well-defended. (4th consecutive clean round in the 300k–1M tier.)

| Tier | Plugins | Result |
|---|---|---|
| T1 (full) | nextgen-gallery(49.5), chaty(24.5), post-smtp(22.5), templately(18.5), so-widgets-bundle(14) | all FP |
| T2 (flow-slice) | jeg-elementor-kit, webp-express, breeze, surerank, admin-menu-editor, shortcodes-ultimate, woocommerce-pdf-invoices, contact-form-7-honeypot, template-kit-import, wp-mail-logging | all FP |
| T3 (spot-check+recon) | blocksy-companion, translatepress, happy-elementor-addons, woocommerce-legacy-rest-api, amp, gutenberg, megamenu, cookieadmin, honeypot, ga-google-analytics + 5 more | all FP |

## Notable defenses
- **nextgen-gallery** (surface 49.5, 15 dataflow traversals) — every REST DataMapper gated by NextGEN custom caps (`NextGEN Manage gallery`/`Change options`, Administrator-default) **+ object ownership** (`current_user_owns_image`, gallery `author`) **+ image-extension allowlist**. NextGEN 4.x hardened rewrite.
- **post-smtp** — `unserialize` is the admin resend feature (`manage_options`) on the plugin's own stored log headers (old CVE-2023-6875 was the separate mobile-app token API).
- **blocksy-companion** — nopriv registration is a standard `users_can_register`-gated Woo/WP wrapper; `$_POST['role']==='seller'` only toggles auto-login, does NOT assign a role → no privilege escalation.
- **webp-express** — unauth webp-on-demand serving uses `realpath()` containment; admin WCFMApi behind a nonce.
- **admin-menu-editor / template-kit-import / surerank** — `call_user_func` on developer-defined parser/router/resolver callbacks (DI), not user-controlled.
- **templately / chaty** — importers `install_plugins`/`install_themes` gated; lead export `manage_options`+nonce.

## Trend (rounds 6–9, 300k–1M tier, 120 plugins)
| Round | Tier | Real exploitable |
|---|---|---|
| 6 | 1M | 1 low, neutralized by core `redirect_canonical` (autoptimize) |
| 7 | 600–800k | 1 sink-confirmed but **dead code / unreachable** (coming-soon) |
| 8 | 400–600k | **0** |
| 9 | 300–400k | **0** |

**Conclusion:** the popular tier (300k+ installs) is saturated with mature, well-audited code. Across 120 plugins, zero cleanly-exploitable vulnerabilities. Real bug density should be materially higher in the **1k–5k install band** (less-audited, single-author, fewer eyes) — recommended next direction.
