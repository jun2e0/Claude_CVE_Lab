# Vulnerability Scan Report — `complianz-terms-conditions` v1.4.0

- Generated: 2026-07-29 07:02:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54bea273e91119a00524fc8f996cc4cac45807c9b0b9532fad0a682624fc1823`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `class-review.php:92` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_review_notice_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          complianz-terms-conditions
Version:         1.4.0
Finding:         broken_access_control via authed-ajax:dismiss_review_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_review_notice -> dismiss_review_notice_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
