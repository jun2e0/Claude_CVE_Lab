# Vulnerability Scan Report — `ultimate-lightbox` v1.1.12

- Generated: 2026-08-06 04:09:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a35f820bc0e17b53cea6210fff5304f1f3d71c50fdd548ecc0d30a0233e05157`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/InstallationWalkthrough.class.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulb_welcome_set_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax set_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ReviewAsk.class.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ulb_hide_review_ask`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_review_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ultimate-lightbox
Version:         1.1.12
Finding:         broken_access_control via authed-ajax:ulb_welcome_set_options
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ulb_welcome_set_options -> set_options()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
