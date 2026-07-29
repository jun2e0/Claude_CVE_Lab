# Vulnerability Scan Report — `woo-guaranteed-reviews-company` v1.3.0

- Generated: 2026-07-29 05:43:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `665f56b64955e82d8b1bb16344e96fa8dbfc5ca2f134ea97f25396bb5651982e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-sag.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcsag_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wc-sag-shortcode-reviews.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcsag_more_reviews`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_more_review() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-guaranteed-reviews-company
Version:         1.3.0
Finding:         broken_access_control via authed-ajax:wcsag_dismiss_notice
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcsag_dismiss_notice -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
