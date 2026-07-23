# Round 10 — Diagnosis Summary (30 plugins, 50k install bucket)

- Date: 2026-07-22
- Cohort: **corrected targeting** — plugins in the 5,000–50,000 install band (all landed at the 50,000 bucket, the top of that band). Selection now bounds install count instead of "5000+ popular-first" (which had drifted to 300k+).
- Pipeline: engine0 recon + engine1b dataflow + engine4 authz (no semgrep) → **engine1 = Claude manual review** (T1 full / T2 flow-slice / T3 spot-check + nopriv recon)

## Outcome
**0 exploitable findings.** All 30 resolved to FP / well-defended.

| Tier | Plugins | Result |
|---|---|---|
| T1 (full) | seraphinite-accelerator(63), wp-recipe-maker(39), user-registration(36), email-subscribers(21), if-menu(20.5) | all FP |
| T2 (flow-slice) | print-invoices-woo, contextual-related-posts, filter-everything, button-contact-vr, colorlib-login-customizer, modern-cart, anti-spam, exclusive-addons-for-elementor, contact-form-7-multi-step, when-last-login | all FP |
| T3 (spot+nopriv recon) | zarinpal-woocommerce-payment-gateway, export-all-urls, postmark, smart-custom-fields, addons-for-divi + 10 more | all FP |

## Notable defenses (auth/RCE-adjacent, so specifically checked)
- **user-registration** — the `$wpdb->prepare()`-with-no-placeholder SQLi functions are genuinely unsafe, BUT every one of ~10 call sites gates the arg with `is_numeric()` / `absint()` / option-int. Not reachable with injection.
- **email-subscribers** — `call_user_func([ES_*_Controller,$method])` dispatch is authed-only + nonce + `ig_es_can_access` = `manage_options` (Lite). Admin dispatch.
- **zarinpal payment gateway** — the two `nopriv` handlers are standard WC checkout AJAX on the visitor's OWN `WC()->session` (payment-method fee recalc), `update_order_review` nonce; no cross-user/payment-bypass.
- **if-menu / contextual-related-posts / wp-recipe-maker** — `call_user_func` on condition/sanitizer DI callbacks; deserialize on other plugins' stored meta during admin import.

## Method correction this round
Earlier rounds interpreted "5000+" as a floor and pulled **popular-first**, which kept landing on 300k+ plugins (rounds 6–9). This round bounds installs to 5k–50k. Result at the **50k bucket** is still 0 — 50k-install plugins here (user-registration, email-subscribers, seraphinite, wp-recipe-maker) are still actively-maintained, real vendors.

**To truly test the "less-audited = more bugs" hypothesis, the next step is the 5k–10k floor** (single-author, rarely-updated), which requires paging deeper. Recommended next.
